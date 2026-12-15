#include "config.h"

#include "certificate.hpp"
#include "certs_manager.hpp"
#include "csr.hpp"
#include "watch.hpp"
#include "x509_utils.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <unistd.h>

#include <sdbusplus/bus.hpp>
#include <sdeventplus/event.hpp>
#include <xyz/openbmc_project/Certs/error.hpp>
#include <xyz/openbmc_project/Common/error.hpp>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

namespace phosphor::certs
{
namespace
{
namespace fs = std::filesystem;
using ::sdbusplus::xyz::openbmc_project::Certs::Error::CertificateFileExpired;
using ::sdbusplus::xyz::openbmc_project::Certs::Error::
    CertificateFileSizeExceeded;
using ::sdbusplus::xyz::openbmc_project::Certs::Error::
    CertificateKeyLengthTooSmall;
using ::sdbusplus::xyz::openbmc_project::Certs::Error::InvalidCertificate;
using ::sdbusplus::xyz::openbmc_project::Certs::Error::
    PrivateKeyCertificateFileNotMatch;
using ::sdbusplus::xyz::openbmc_project::Certs::Error::PrivateKeyNotFound;
using ::sdbusplus::xyz::openbmc_project::Certs::Error::
    VerifyCertificateFileFailed;
using ::sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure;
using ::sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument;
using ::sdbusplus::xyz::openbmc_project::Common::Error::NotAllowed;
using ::testing::NiceMock;

constexpr const char* kRichSubject =
    "/C=US/ST=TX/L=Austin/O=Org/OU=Unit/CN=host.example/"
    "emailAddress=a@b.com/GN=Given/SN=Sur";
constexpr const char* kUnit = "xyz.openbmc_project.awesome-service";

class ManagerInTest : public phosphor::certs::Manager
{
  public:
    ManagerInTest(sdbusplus::bus_t& bus, sdeventplus::Event& event,
                  const char* path, CertificateType type,
                  const std::string& unit, const std::string& installPath) :
        Manager(bus, event, path, type, unit, installPath)
    {}

    MOCK_METHOD(void, reloadOrReset, (const std::string&), (override));
};

struct CsrInfo
{
    std::string subject;
    int keyType = 0;
};

class ExtraFixture : public ::testing::Test
{
  protected:
    ExtraFixture() : bus(sdbusplus::bus::new_default()) {}

    void SetUp() override
    {
        char tmpl[] = "/tmp/CertExtra.XXXXXX";
        char* dir = mkdtemp(tmpl);
        ASSERT_NE(dir, nullptr);
        root = dir;
        certDir = root / "certs";
        srcDir = root / "src";
        fs::create_directories(certDir);
        fs::create_directories(srcDir);
    }

    void TearDown() override
    {
        std::error_code ec;
        fs::remove_all(root, ec);
    }

    static bool runCmd(const std::string& cmd)
    {
        std::string full = cmd + " >/dev/null 2>&1";
        return std::system(full.c_str()) == 0;
    }

    // Creates a self-signed certificate; the private key lands in keyOut or,
    // when empty, in the same file as the certificate.
    static bool makeCert(const fs::path& certOut, const std::string& subj,
                         const std::string& keySpec = "rsa:2048",
                         const fs::path& keyOut = fs::path(),
                         const std::string& extra = "")
    {
        fs::path key = keyOut.empty() ? certOut : keyOut;
        std::string cmd =
            "openssl req -x509 -newkey " + keySpec + " -keyout '" +
            key.string() + "' -out '" + certOut.string() +
            "' -days 3650 -nodes -subj '" + subj + "' " + extra;
        return runCmd(cmd);
    }

    // Creates a self-signed certificate with an explicit validity window.
    bool makeDatedCert(const fs::path& certOut, const std::string& start,
                       const std::string& end)
    {
        fs::path work = root / "dated";
        fs::create_directories(work);
        std::string cmd =
            "cd '" + work.string() +
            "' && mkdir -p demoCA/newcerts demoCA/private && "
            "touch demoCA/index.txt && echo 1000 > demoCA/serial && "
            "openssl req -new -newkey rsa:2048 -nodes -keyout "
            "demoCA/private/cakey.pem -out ca.csr -subj "
            "/C=US/ST=CA/O=Org/CN=dated && "
            "openssl ca -batch -notext -selfsign -keyfile "
            "demoCA/private/cakey.pem -startdate " +
            start + " -enddate " + end + " -in ca.csr -out '" +
            certOut.string() + "'";
        return runCmd(cmd);
    }

    static std::string readFile(const fs::path& path)
    {
        std::ifstream in(path, std::ios::binary);
        std::stringstream ss;
        ss << in.rdbuf();
        return ss.str();
    }

    static void writeFile(const fs::path& path, const std::string& content)
    {
        std::ofstream out(path, std::ios::binary);
        out << content;
    }

    // Returns only the certificate blocks of a PEM file.
    static std::string certOnly(const std::string& pem)
    {
        const std::string begin = "-----BEGIN CERTIFICATE-----";
        const std::string end = "-----END CERTIFICATE-----";
        std::string out;
        size_t pos = 0;
        while ((pos = pem.find(begin, pos)) != std::string::npos)
        {
            size_t stop = pem.find(end, pos);
            if (stop == std::string::npos)
            {
                break;
            }
            stop += end.size();
            out += pem.substr(pos, stop - pos) + "\n";
            pos = stop;
        }
        return out;
    }

    static bool readCsr(const fs::path& path, CsrInfo& info)
    {
        FILE* fp = std::fopen(path.c_str(), "r");
        if (fp == nullptr)
        {
            return false;
        }
        X509_REQ* req = PEM_read_X509_REQ(fp, nullptr, nullptr, nullptr);
        std::fclose(fp);
        if (req == nullptr)
        {
            return false;
        }
        char* line =
            X509_NAME_oneline(X509_REQ_get_subject_name(req), nullptr, 0);
        info.subject = line != nullptr ? line : "";
        OPENSSL_free(line);
        EVP_PKEY* key = X509_REQ_get0_pubkey(req);
        info.keyType = key != nullptr ? EVP_PKEY_id(key) : 0;
        X509_REQ_free(req);
        return true;
    }

    static void pump(sdeventplus::Event& event, int iterations)
    {
        for (int i = 0; i < iterations; ++i)
        {
            event.run(std::chrono::milliseconds(50));
        }
    }

    static bool pumpUntil(sdeventplus::Event& event,
                          const std::function<bool()>& done)
    {
        for (int i = 0; i < 200; ++i)
        {
            if (done())
            {
                return true;
            }
            event.run(std::chrono::milliseconds(50));
        }
        return done();
    }

    // Drives the event loop until the forked CSR generator finished writing.
    bool waitForCsr(sdeventplus::Event& event, const fs::path& csrFile)
    {
        bool ok = pumpUntil(event, [&]() {
            return readFile(csrFile).find("END CERTIFICATE REQUEST") !=
                   std::string::npos;
        });
        if (ok)
        {
            pump(event, 3);
        }
        return ok;
    }

    static std::string objFor(const std::string& type)
    {
        return std::string(objectNamePrefix) + '/' + type + "/https";
    }

    sdbusplus::bus_t bus;
    fs::path root;
    fs::path certDir;
    fs::path srcDir;
};

// ---------------------------------------------------------------------------
// x509_utils
// ---------------------------------------------------------------------------
class X509UtilsTest : public ExtraFixture
{};

TEST_F(X509UtilsTest, GetStoreMissingFileThrowsInvalidCertificate)
{
    EXPECT_THROW(getX509Store((srcDir / "missing.pem").string()),
                 InvalidCertificate);
}

TEST_F(X509UtilsTest, GetStoreValidCertificateSucceeds)
{
    fs::path cert = srcDir / "ok.pem";
    ASSERT_TRUE(makeCert(cert, "/O=Org/CN=ok"));
    auto store = getX509Store(cert.string());
    EXPECT_TRUE(store != nullptr);
}

TEST_F(X509UtilsTest, LoadCertMissingFileThrowsInternalFailure)
{
    EXPECT_THROW(loadCert((srcDir / "missing.pem").string()), InternalFailure);
}

TEST_F(X509UtilsTest, LoadCertGarbageThrowsInternalFailure)
{
    fs::path junk = srcDir / "junk.pem";
    writeFile(junk, "this is not a certificate\n");
    EXPECT_THROW(loadCert(junk.string()), InternalFailure);
}

TEST_F(X509UtilsTest, ParseCertGarbageThrowsInternalFailure)
{
    EXPECT_THROW(parseCert("not a pem"), InternalFailure);
}

TEST_F(X509UtilsTest, ParseCertAndLoadCertGiveSameCertId)
{
    fs::path cert = srcDir / "id.pem";
    ASSERT_TRUE(makeCert(cert, "/O=Org/CN=id"));
    auto loaded = loadCert(cert.string());
    auto parsed = parseCert(certOnly(readFile(cert)));
    std::string idLoaded = generateCertId(*loaded);
    std::string idParsed = generateCertId(*parsed);
    EXPECT_EQ(idLoaded.size(), 16u);
    EXPECT_EQ(idLoaded, idParsed);
}

TEST_F(X509UtilsTest, CertIdDiffersBetweenCertificates)
{
    fs::path a = srcDir / "a.pem";
    fs::path b = srcDir / "b.pem";
    ASSERT_TRUE(makeCert(a, "/O=Org/CN=a"));
    ASSERT_TRUE(makeCert(b, "/O=Org/CN=b"));
    EXPECT_NE(generateCertId(*loadCert(a.string())),
              generateCertId(*loadCert(b.string())));
}

TEST_F(X509UtilsTest, KeyLengthRsa2048IsAccepted)
{
    fs::path cert = srcDir / "rsa.pem";
    ASSERT_TRUE(makeCert(cert, "/O=Org/CN=rsa"));
    auto x509 = loadCert(cert.string());
    EXPECT_NO_THROW(validateCertificateKeyLength(*x509));
}

TEST_F(X509UtilsTest, KeyLengthEc384IsAccepted)
{
    fs::path cert = srcDir / "ec384.pem";
    ASSERT_TRUE(makeCert(cert, "/O=Org/CN=ec",
                         "ec -pkeyopt ec_paramgen_curve:secp384r1"));
    auto x509 = loadCert(cert.string());
    EXPECT_NO_THROW(validateCertificateKeyLength(*x509));
}

TEST_F(X509UtilsTest, KeyLengthEc256IsTooSmall)
{
    fs::path cert = srcDir / "ec256.pem";
    ASSERT_TRUE(makeCert(cert, "/O=Org/CN=ec",
                         "ec -pkeyopt ec_paramgen_curve:prime256v1"));
    auto x509 = loadCert(cert.string());
    EXPECT_THROW(validateCertificateKeyLength(*x509),
                 CertificateKeyLengthTooSmall);
}

TEST_F(X509UtilsTest, KeyLengthEc521IsTooLarge)
{
    fs::path cert = srcDir / "ec521.pem";
    ASSERT_TRUE(makeCert(cert, "/O=Org/CN=ec",
                         "ec -pkeyopt ec_paramgen_curve:secp521r1"));
    auto x509 = loadCert(cert.string());
    EXPECT_THROW(validateCertificateKeyLength(*x509),
                 CertificateFileSizeExceeded);
}

TEST_F(X509UtilsTest, KeyLengthUnsupportedKeyTypeIsRejected)
{
    fs::path cert = srcDir / "ed.pem";
    if (!makeCert(cert, "/O=Org/CN=ed", "ed25519"))
    {
        GTEST_SKIP() << "openssl cannot generate ed25519 keys";
    }
    auto x509 = loadCert(cert.string());
    EXPECT_THROW(validateCertificateKeyLength(*x509), InvalidCertificate);
}

TEST_F(X509UtilsTest, StartDateOfFreshCertificateIsAccepted)
{
    fs::path cert = srcDir / "fresh.pem";
    ASSERT_TRUE(makeCert(cert, "/O=Org/CN=fresh"));
    auto x509 = loadCert(cert.string());
    EXPECT_NO_THROW(validateCertificateStartDate(*x509));
}

TEST_F(X509UtilsTest, StartDateBeforeEpochIsRejected)
{
    fs::path cert = srcDir / "old.pem";
    if (!makeDatedCert(cert, "19600101000000Z", "20990101000000Z"))
    {
        GTEST_SKIP() << "openssl ca could not create a pre-1970 certificate";
    }
    auto x509 = loadCert(cert.string());
    EXPECT_THROW(validateCertificateStartDate(*x509),
                 VerifyCertificateFileFailed);
}

TEST_F(X509UtilsTest, ExpiredCertificateFollowsAllowExpiredSetting)
{
    fs::path cert = srcDir / "expired.pem";
    if (!makeDatedCert(cert, "20000101000000Z", "20010101000000Z"))
    {
        GTEST_SKIP() << "openssl ca could not create an expired certificate";
    }
    auto store = getX509Store(cert.string());
    auto x509 = loadCert(cert.string());
    if (allowExpired)
    {
        EXPECT_NO_THROW(validateCertificateAgainstStore(*store, *x509));
    }
    else
    {
        EXPECT_THROW(validateCertificateAgainstStore(*store, *x509),
                     CertificateFileExpired);
    }
}

TEST_F(X509UtilsTest, NotYetValidCertificateIsAccepted)
{
    fs::path cert = srcDir / "future.pem";
    if (!makeDatedCert(cert, "20500101000000Z", "20600101000000Z"))
    {
        GTEST_SKIP() << "openssl ca could not create a future certificate";
    }
    auto store = getX509Store(cert.string());
    auto x509 = loadCert(cert.string());
    EXPECT_NO_THROW(validateCertificateAgainstStore(*store, *x509));
}

TEST_F(X509UtilsTest, SelfSignedCertificateValidatesAgainstOwnStore)
{
    fs::path cert = srcDir / "self.pem";
    ASSERT_TRUE(makeCert(cert, "/O=Org/CN=self"));
    auto store = getX509Store(cert.string());
    auto x509 = loadCert(cert.string());
    EXPECT_NO_THROW(validateCertificateAgainstStore(*store, *x509));
    EXPECT_NO_THROW(validateCertificateInSSLContext(*x509));
}

TEST_F(X509UtilsTest, UnknownIssuerIsTreatedAsTrustChainError)
{
    fs::path certA = srcDir / "a.pem";
    fs::path certB = srcDir / "b.pem";
    ASSERT_TRUE(makeCert(certA, "/O=Org/CN=a"));
    ASSERT_TRUE(makeCert(certB, "/O=Org/CN=b"));
    auto store = getX509Store(certA.string());
    auto x509 = loadCert(certB.string());
    EXPECT_NO_THROW(validateCertificateAgainstStore(*store, *x509));
}

// ---------------------------------------------------------------------------
// Watch
// ---------------------------------------------------------------------------
class WatchExtraTest : public ExtraFixture
{};

TEST_F(WatchExtraTest, CreatesMissingWatchDirectory)
{
    auto event = sdeventplus::Event::get_default();
    std::string certFile = (root / "newdir" / "nested" / "cert.pem").string();
    int calls = 0;
    Watch watch(event, certFile, [&calls]() { ++calls; });
    EXPECT_TRUE(fs::is_directory(root / "newdir" / "nested"));
    EXPECT_EQ(calls, 0);
}

TEST_F(WatchExtraTest, ConstructorThrowsWhenDirectoryCannotBeCreated)
{
    fs::path blocker = root / "blocker";
    writeFile(blocker, "x");
    auto event = sdeventplus::Event::get_default();
    std::string certFile = (blocker / "sub" / "cert.pem").string();
    EXPECT_THROW({ Watch watch(event, certFile, []() {}); }, InternalFailure);
}

// ---------------------------------------------------------------------------
// CSR
// ---------------------------------------------------------------------------
class CsrExtraTest : public ExtraFixture
{};

TEST_F(CsrExtraTest, FailureStatusThrowsInternalFailure)
{
    CSR csr(bus, "/xyz/openbmc_project/certs/csrtest/failure",
            (certDir / "cert.pem").string(), Status::failure);
    EXPECT_THROW(csr.csr(), InternalFailure);
}

TEST_F(CsrExtraTest, MissingCsrFileThrowsInternalFailure)
{
    CSR csr(bus, "/xyz/openbmc_project/certs/csrtest/missing",
            (certDir / "cert.pem").string(), Status::success);
    EXPECT_THROW(csr.csr(), InternalFailure);
}

TEST_F(CsrExtraTest, UnparsableCsrFileThrowsInternalFailure)
{
    writeFile(certDir / defaultCSRFileName, "garbage, not a CSR\n");
    CSR csr(bus, "/xyz/openbmc_project/certs/csrtest/garbage",
            (certDir / "cert.pem").string(), Status::success);
    EXPECT_THROW(csr.csr(), InternalFailure);
}

TEST_F(CsrExtraTest, ValidCsrFileIsReturnedAsPem)
{
    fs::path csrFile = certDir / defaultCSRFileName;
    ASSERT_TRUE(runCmd("openssl req -new -newkey rsa:2048 -nodes -keyout '" +
                       (srcDir / "k.pem").string() + "' -out '" +
                       csrFile.string() + "' -subj /CN=csr.example"));
    CSR csr(bus, "/xyz/openbmc_project/certs/csrtest/valid",
            (certDir / "cert.pem").string(), Status::success);
    std::string pem = csr.csr();
    EXPECT_NE(pem.find("-----BEGIN CERTIFICATE REQUEST-----"),
              std::string::npos);
    EXPECT_NE(pem.find("-----END CERTIFICATE REQUEST-----"), std::string::npos);
}

// ---------------------------------------------------------------------------
// Certificate (static helpers and direct construction)
// ---------------------------------------------------------------------------
class CertificateExtraTest : public ExtraFixture
{};

TEST_F(CertificateExtraTest, GenerateUniqueFilePathStaysInDirectory)
{
    std::string first = Certificate::generateUniqueFilePath(certDir.string());
    std::string second = Certificate::generateUniqueFilePath(certDir.string());
    EXPECT_EQ(fs::path(first).parent_path().string(), certDir.string());
    EXPECT_NE(first, second);
}

TEST_F(CertificateExtraTest, CopyCertificateCopiesContent)
{
    fs::path src = srcDir / "src.pem";
    fs::path dst = certDir / "dst.pem";
    writeFile(src, "payload");
    Certificate::copyCertificate(src.string(), dst.string());
    EXPECT_EQ(readFile(dst), "payload");
}

TEST_F(CertificateExtraTest, CopyCertificateToSamePathIsNoop)
{
    std::string same = (srcDir / "missing.pem").string();
    EXPECT_NO_THROW(Certificate::copyCertificate(same, same));
}

TEST_F(CertificateExtraTest, CopyCertificateMissingSourceThrows)
{
    EXPECT_THROW(Certificate::copyCertificate((srcDir / "none.pem").string(),
                                              (certDir / "dst.pem").string()),
                 InternalFailure);
}

TEST_F(CertificateExtraTest, AuthorityInstallFailsWhenAllHashSlotsAreTaken)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    certDir.string());
    fs::path cert = srcDir / "slots.pem";
    ASSERT_TRUE(makeCert(cert, "/O=Org/CN=slots"));
    unsigned long hash = X509_subject_name_hash(loadCert(cert.string()).get());
    char hashBuf[9];
    std::snprintf(hashBuf, sizeof(hashBuf), "%08lx", hash);
    for (int i = 0; i < 10; ++i)
    {
        writeFile(certDir / (std::string(hashBuf) + "." + std::to_string(i)),
                  "occupied");
    }
    EXPECT_ANY_THROW(manager.install(cert.string()));
    EXPECT_TRUE(manager.getCertificates().empty());
}

TEST_F(CertificateExtraTest, BulkInstallRejectsNonAuthorityType)
{
    auto event = sdeventplus::Event::get_default();
    std::string installPath = (certDir / "cert.pem").string();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    installPath);
    fs::path cert = srcDir / "bulk.pem";
    ASSERT_TRUE(makeCert(cert, "/O=Org/CN=bulk"));
    auto store = getX509Store(cert.string());
    std::string pem = certOnly(readFile(cert));
    EXPECT_THROW(
        {
            Certificate certificate(bus, objFor("server") + "/50",
                                    CertificateType::server, certDir.string(),
                                    *store, pem, nullptr, manager, false);
        },
        InternalFailure);
}

TEST_F(CertificateExtraTest, BulkInstallRejectsUnparsablePem)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    certDir.string());
    fs::path cert = srcDir / "bulk.pem";
    ASSERT_TRUE(makeCert(cert, "/O=Org/CN=bulk"));
    auto store = getX509Store(cert.string());
    EXPECT_THROW(
        {
            Certificate certificate(
                bus, objFor("authority") + "/50", CertificateType::authority,
                certDir.string(), *store, "not a pem", nullptr, manager, false);
        },
        InternalFailure);
}

TEST_F(CertificateExtraTest, InstalledCertificateExposesParsedProperties)
{
    auto event = sdeventplus::Event::get_default();
    std::string installPath = (certDir / "cert.pem").string();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    installPath);
    fs::path src = srcDir / "in.pem";
    ASSERT_TRUE(makeCert(src, "/O=openbmc-project.xyz/CN=localhost", "rsa:2048",
                         fs::path(),
                         "-addext keyUsage=digitalSignature,keyEncipherment"));
    std::string objectPath = manager.install(src.string());
    EXPECT_EQ(objectPath, objFor("server") + "/1");
    ASSERT_EQ(manager.getCertificates().size(), 1u);
    auto& cert = *manager.getCertificates()[0];
    EXPECT_EQ(cert.getObjectPath(), objectPath);
    EXPECT_EQ(cert.getCertFilePath(), installPath);
    EXPECT_EQ(cert.subject(), "O=openbmc-project.xyz,CN=localhost");
    EXPECT_EQ(cert.issuer(), "O=openbmc-project.xyz,CN=localhost");
    EXPECT_EQ(cert.certificateVersion(), "3");
    EXPECT_EQ(cert.publicKey(), 2048);
    EXPECT_EQ(cert.signatureAlgorithm(), "sha256WithRSAEncryption");
    EXPECT_FALSE(cert.serialNumber().empty());
    EXPECT_GT(cert.validNotAfter(), cert.validNotBefore());
    EXPECT_FALSE(cert.keyUsage().empty());
    EXPECT_EQ(cert.getCertId().size(), 16u);
    EXPECT_TRUE(cert.isSame(installPath));
    EXPECT_NE(cert.certificateString().find("BEGIN CERTIFICATE"),
              std::string::npos);

    fs::path other = srcDir / "other.pem";
    ASSERT_TRUE(makeCert(other, "/O=Org/CN=other"));
    EXPECT_FALSE(cert.isSame(other.string()));

    EXPECT_NO_THROW(cert.populateProperties());
    cert.setCertFilePath("/some/where");
    EXPECT_EQ(cert.getCertFilePath(), "/some/where");
    cert.setCertFilePath(installPath);
}

TEST_F(CertificateExtraTest, InstallGarbageFileThrowsInvalidCertificate)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    fs::path junk = srcDir / "junk.pem";
    writeFile(junk, "definitely not PEM\n");
    EXPECT_THROW(manager.install(junk.string()), InvalidCertificate);
    EXPECT_TRUE(manager.getCertificates().empty());
}

TEST_F(CertificateExtraTest, InstallWithMismatchedPrivateKeyIsRejected)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    ASSERT_TRUE(makeCert(srcDir / "a_cert.pem", "/O=Org/CN=a", "rsa:2048",
                         srcDir / "a_key.pem"));
    ASSERT_TRUE(makeCert(srcDir / "b_cert.pem", "/O=Org/CN=b", "rsa:2048",
                         srcDir / "b_key.pem"));
    fs::path mixed = srcDir / "mixed.pem";
    writeFile(mixed, certOnly(readFile(srcDir / "a_cert.pem")) + "\n" +
                         readFile(srcDir / "b_key.pem"));
    EXPECT_THROW(manager.install(mixed.string()),
                 PrivateKeyCertificateFileNotMatch);
}

TEST_F(CertificateExtraTest, InstallWithoutAnyPrivateKeyIsRejected)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    ASSERT_TRUE(makeCert(srcDir / "a_cert.pem", "/O=Org/CN=a", "rsa:2048",
                         srcDir / "a_key.pem"));
    fs::path certOnlyFile = srcDir / "a_only.pem";
    writeFile(certOnlyFile, certOnly(readFile(srcDir / "a_cert.pem")));
    EXPECT_THROW(manager.install(certOnlyFile.string()), PrivateKeyNotFound);
}

TEST_F(CertificateExtraTest, InstallAppendsPrivateKeyFromKeyFileInInstallDir)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    ASSERT_TRUE(makeCert(srcDir / "a_cert.pem", "/O=Org/CN=a", "rsa:2048",
                         srcDir / "a_key.pem"));
    fs::copy_file(srcDir / "a_key.pem", certDir / defaultPrivateKeyFileName);
    fs::path certOnlyFile = srcDir / "a_only.pem";
    writeFile(certOnlyFile, certOnly(readFile(srcDir / "a_cert.pem")));
    EXPECT_NO_THROW(manager.install(certOnlyFile.string()));
    EXPECT_EQ(manager.getCertificates().size(), 1u);
    EXPECT_NE(readFile(certDir / "cert.pem").find("PRIVATE KEY"),
              std::string::npos);
}

// ---------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------
class ManagerExtraTest : public ExtraFixture
{
  protected:
    void reNewWithKey(const std::string& keySpec, int expectedKeyType)
    {
        fs::path certFile = certDir / "cert.pem";
        ASSERT_TRUE(makeCert(certFile, kRichSubject, keySpec));
        auto event = sdeventplus::Event::get_default();
        std::string obj = objFor("server");
        NiceMock<ManagerInTest> manager(bus, event, obj.c_str(),
                                        CertificateType::server, kUnit,
                                        certFile.string());
        std::string csrPath = manager.reNew();
        EXPECT_EQ(csrPath, obj + "/csr");
        ASSERT_TRUE(waitForCsr(event, certDir / defaultCSRFileName));
        CsrInfo info;
        ASSERT_TRUE(readCsr(certDir / defaultCSRFileName, info));
        EXPECT_EQ(info.keyType, expectedKeyType);
        EXPECT_NE(info.subject.find("CN=host.example"), std::string::npos);
        EXPECT_NE(info.subject.find("O=Org"), std::string::npos);
        EXPECT_NE(info.subject.find("L=Austin"), std::string::npos);
        EXPECT_NE(info.subject.find("ST=TX"), std::string::npos);
        EXPECT_NE(info.subject.find("emailAddress=a@b.com"), std::string::npos);
    }
};

TEST_F(ManagerExtraTest, ReKeyRejectsUnsupportedCurve)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    EXPECT_THROW(manager.reKey(0, "brainpoolP512r1", "EC"), InvalidArgument);
}

TEST_F(ManagerExtraTest, ReKeyRejectsUnsupportedAlgorithm)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    EXPECT_THROW(manager.reKey(2048, "", "DSA"), InvalidArgument);
}

TEST_F(ManagerExtraTest, ReNewUnsupportedCurveReturnsEmpty)
{
    fs::path certFile = certDir / "cert.pem";
    ASSERT_TRUE(makeCert(certFile, kRichSubject,
                         "ec -pkeyopt ec_paramgen_curve:secp256k1"));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    EXPECT_TRUE(manager.reNew().empty());
    EXPECT_FALSE(fs::exists(certDir / defaultCSRFileName));
}

TEST_F(ManagerExtraTest, ReNewUnsupportedKeyTypeReturnsEmpty)
{
    fs::path certFile = certDir / "cert.pem";
    if (!makeCert(certFile, kRichSubject, "ed25519"))
    {
        GTEST_SKIP() << "openssl cannot generate ed25519 keys";
    }
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    EXPECT_TRUE(manager.reNew().empty());
}

TEST_F(ManagerExtraTest, ReNewWithoutCertificateReturnsEmpty)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    EXPECT_TRUE(manager.reNew().empty());
}

TEST_F(ManagerExtraTest, ConstructorLoadsHttpsChainAsPemChain)
{
    fs::path certFile = certDir / "cert.pem";
    ASSERT_TRUE(makeCert(certFile, "/O=Org/CN=one"));
    ASSERT_TRUE(makeCert(srcDir / "two.pem", "/O=Org/CN=two"));
    writeFile(certDir / defaultHttpsChainListFileName,
              certOnly(readFile(certFile)) +
                  certOnly(readFile(srcDir / "two.pem")));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    ASSERT_EQ(manager.getCertificates().size(), 1u);
    auto& cert = *manager.getCertificates()[0];
    EXPECT_EQ(cert.getCertificateType(), CertsTypes::PEMchain);
    EXPECT_NE(cert.getCertificate().find("BEGIN CERTIFICATE"),
              std::string::npos);
}

TEST_F(ManagerExtraTest, ConstructorTreatsSingleCertChainAsPem)
{
    fs::path certFile = certDir / "cert.pem";
    ASSERT_TRUE(makeCert(certFile, "/O=Org/CN=one"));
    writeFile(certDir / defaultHttpsChainListFileName,
              certOnly(readFile(certFile)));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    ASSERT_EQ(manager.getCertificates().size(), 1u);
    EXPECT_EQ(manager.getCertificates()[0]->getCertificateType(),
              CertsTypes::PEM);
}

TEST_F(ManagerExtraTest, ConstructorWithoutChainFileKeepsPem)
{
    fs::path certFile = certDir / "cert.pem";
    ASSERT_TRUE(makeCert(certFile, "/O=Org/CN=one"));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    ASSERT_EQ(manager.getCertificates().size(), 1u);
    EXPECT_EQ(manager.getCertificates()[0]->getCertificateType(),
              CertsTypes::PEM);
}

TEST_F(ManagerExtraTest, AuthorityConstructorWithFileAsInstallPath)
{
    fs::path notDir = root / "afile";
    writeFile(notDir, "plain file");
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    notDir.string());
    EXPECT_TRUE(manager.getCertificates().empty());
}

TEST_F(ManagerExtraTest, AuthorityConstructorSkipsCorruptFilesAndStaleLinks)
{
    writeFile(certDir / "junk", "this is not a certificate");
    writeFile(certDir / "empty", "");
    fs::create_symlink("/nonexistent/target", certDir / "stale.0");
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    certDir.string());
    EXPECT_TRUE(manager.getCertificates().empty());
    EXPECT_FALSE(fs::exists(fs::symlink_status(certDir / "stale.0")));
}

TEST_F(ManagerExtraTest, InstallChainCertStoresChainAndUpdatesCertificate)
{
    fs::path certFile = certDir / "cert.pem";
    ASSERT_TRUE(makeCert(certFile, "/O=Org/CN=one"));
    ASSERT_TRUE(makeCert(srcDir / "two.pem", "/O=Org/CN=two"));
    fs::path chain = srcDir / "chain.pem";
    writeFile(chain, certOnly(readFile(certFile)) +
                         certOnly(readFile(srcDir / "two.pem")));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    ASSERT_EQ(manager.getCertificates().size(), 1u);
    manager.installChain_Cert(chain.string());
    fs::path stored = certDir / defaultHttpsChainListFileName;
    ASSERT_TRUE(fs::exists(stored));
    EXPECT_EQ(readFile(stored), readFile(chain));
    EXPECT_NE(manager.getCertificates()[0]->getCertificate().find(
                  "BEGIN CERTIFICATE"),
              std::string::npos);
}

TEST_F(ManagerExtraTest, InstallChainCertMissingFileThrows)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    EXPECT_THROW(manager.installChain_Cert((srcDir / "none.pem").string()),
                 InternalFailure);
}

TEST_F(ManagerExtraTest, InstallChainCertTooManyCertificatesIsNotAllowed)
{
    fs::path one = srcDir / "one.pem";
    ASSERT_TRUE(makeCert(one, "/O=Org/CN=one"));
    std::string single = certOnly(readFile(one));
    fs::path chain = srcDir / "long_chain.pem";
    writeFile(chain, single + single + single + single + single + single);
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    EXPECT_THROW(manager.installChain_Cert(chain.string()), NotAllowed);
}

TEST_F(ManagerExtraTest, InstallChainCertUnterminatedPemIsInvalid)
{
    fs::path chain = srcDir / "broken_chain.pem";
    writeFile(chain, "-----BEGIN CERTIFICATE-----\nabcdef\n");
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    EXPECT_THROW(manager.installChain_Cert(chain.string()), InvalidCertificate);
}

TEST_F(ManagerExtraTest, ReplacePemChainCertificateInstallsNewChain)
{
    fs::path certFile = certDir / "cert.pem";
    ASSERT_TRUE(makeCert(certFile, "/O=Org/CN=one"));
    ASSERT_TRUE(makeCert(srcDir / "two.pem", "/O=Org/CN=two"));
    fs::path chain = srcDir / "chain.pem";
    writeFile(chain, certOnly(readFile(srcDir / "two.pem")) +
                         certOnly(readFile(certFile)));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    ASSERT_EQ(manager.getCertificates().size(), 1u);
    auto& cert = *manager.getCertificates()[0];
    cert.setCertificateType(CertsTypes::PEMchain);
    fs::path stored = certDir / defaultHttpsChainListFileName;
    writeFile(stored, "old chain");
    cert.replace(chain.string());
    EXPECT_EQ(readFile(stored), readFile(chain));
    EXPECT_NE(cert.subject().find("CN=two"), std::string::npos);
}

TEST_F(ManagerExtraTest, ReplaceWithAlreadyInstalledAuthorityIsNotAllowed)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    certDir.string());
    fs::path a = srcDir / "a.pem";
    fs::path b = srcDir / "b.pem";
    ASSERT_TRUE(makeCert(a, "/O=Org/CN=a"));
    ASSERT_TRUE(makeCert(b, "/O=Org/CN=b"));
    manager.install(a.string());
    manager.install(b.string());
    ASSERT_EQ(manager.getCertificates().size(), 2u);
    EXPECT_THROW(manager.getCertificates()[0]->replace(b.string()), NotAllowed);
}

TEST_F(ManagerExtraTest, DeleteServerCertificateRemovesHttpsChain)
{
    fs::path certFile = certDir / "cert.pem";
    ASSERT_TRUE(makeCert(certFile, "/O=Org/CN=one"));
    fs::path chain = certDir / defaultHttpsChainListFileName;
    writeFile(chain, certOnly(readFile(certFile)));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    ASSERT_EQ(manager.getCertificates().size(), 1u);
    EXPECT_CALL(manager, reloadOrReset(std::string(kUnit))).Times(1);
    manager.getCertificates()[0]->delete_();
    EXPECT_TRUE(manager.getCertificates().empty());
    EXPECT_FALSE(fs::exists(chain));
}

TEST_F(ManagerExtraTest, DeleteAllRemovesAuthoritiesListAndCertificates)
{
    ASSERT_TRUE(makeCert(srcDir / "r0.pem", "/O=Org/CN=r0"));
    ASSERT_TRUE(makeCert(srcDir / "r1.pem", "/O=Org/CN=r1"));
    fs::path list = srcDir / "list.pem";
    writeFile(list, certOnly(readFile(srcDir / "r0.pem")) +
                        certOnly(readFile(srcDir / "r1.pem")));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    certDir.string());
    auto objects = manager.installAll(list.string());
    EXPECT_EQ(objects.size(), 2u);
    fs::path stored = certDir / defaultAuthoritiesListFileName;
    ASSERT_TRUE(fs::exists(stored));
    manager.deleteAll();
    EXPECT_TRUE(manager.getCertificates().empty());
    EXPECT_FALSE(fs::exists(stored));
}

TEST_F(ManagerExtraTest, ReloadOrResetWithEmptyUnitDoesNothing)
{
    auto event = sdeventplus::Event::get_default();
    Manager manager(bus, event, objFor("server").c_str(),
                    CertificateType::server, "",
                    (certDir / "cert.pem").string());
    EXPECT_NO_THROW(manager.reloadOrReset(""));
}

TEST_F(ManagerExtraTest, ReloadOrResetUnknownUnitThrowsInternalFailure)
{
    auto event = sdeventplus::Event::get_default();
    Manager manager(bus, event, objFor("server").c_str(),
                    CertificateType::server, "",
                    (certDir / "cert.pem").string());
    EXPECT_THROW(manager.reloadOrReset("phosphor-cert-test-missing.service"),
                 InternalFailure);
}

// ---------------------------------------------------------------------------
// Event-loop driven tests (inotify watch, forked CSR generation)
// ---------------------------------------------------------------------------
TEST_F(WatchExtraTest, CallbackRunsWhenWatchedFileIsWritten)
{
    auto event = sdeventplus::Event::get_default();
    std::string certFile = (certDir / "cert.pem").string();
    int calls = 0;
    Watch watch(event, certFile, [&calls]() { ++calls; });
    writeFile(certFile, "data");
    EXPECT_TRUE(pumpUntil(event, [&calls]() { return calls > 0; }));
    EXPECT_EQ(calls, 1);
}

TEST_F(WatchExtraTest, OtherFilesInWatchedDirectoryAreIgnored)
{
    auto event = sdeventplus::Event::get_default();
    std::string certFile = (certDir / "cert.pem").string();
    int calls = 0;
    Watch watch(event, certFile, [&calls]() { ++calls; });
    writeFile(certDir / "other.txt", "x");
    pump(event, 4);
    EXPECT_EQ(calls, 0);
    writeFile(certFile, "data");
    EXPECT_TRUE(pumpUntil(event, [&calls]() { return calls > 0; }));
    EXPECT_EQ(calls, 1);
}

TEST_F(ManagerExtraTest, WatchRefreshesPropertiesWhenFileIsRewritten)
{
    fs::path certFile = certDir / "cert.pem";
    ASSERT_TRUE(makeCert(certFile, "/O=Org/CN=before"));
    ASSERT_TRUE(makeCert(srcDir / "after.pem", "/O=Org/CN=after"));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    ASSERT_EQ(manager.getCertificates().size(), 1u);
    writeFile(certFile, readFile(srcDir / "after.pem"));
    EXPECT_TRUE(pumpUntil(event, [&manager]() {
        return manager.getCertificates()[0]->subject().find("CN=after") !=
               std::string::npos;
    }));
}

TEST_F(ManagerExtraTest, WatchReportsGarbageRewriteWithoutDroppingCertificate)
{
    fs::path certFile = certDir / "cert.pem";
    ASSERT_TRUE(makeCert(certFile, "/O=Org/CN=keep"));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    ASSERT_EQ(manager.getCertificates().size(), 1u);
    writeFile(certFile, "not a certificate anymore\n");
    pump(event, 6);
    EXPECT_EQ(manager.getCertificates().size(), 1u);
}

TEST_F(ManagerExtraTest, WatchIgnoresGarbageWhenNoCertificateInstalled)
{
    fs::path certFile = certDir / "cert.pem";
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    writeFile(certFile, "garbage\n");
    pump(event, 6);
    EXPECT_TRUE(manager.getCertificates().empty());
}

TEST_F(ManagerExtraTest, ReKeyRsaKeepsCurrentSubject)
{
    fs::path certFile = certDir / "cert.pem";
    ASSERT_TRUE(makeCert(certFile, kRichSubject));
    auto event = sdeventplus::Event::get_default();
    std::string obj = objFor("server");
    NiceMock<ManagerInTest> manager(bus, event, obj.c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    EXPECT_EQ(manager.reKey(2048, "", "RSA"), obj + "/csr");
    ASSERT_TRUE(waitForCsr(event, certDir / defaultCSRFileName));
    CsrInfo info;
    ASSERT_TRUE(readCsr(certDir / defaultCSRFileName, info));
    EXPECT_EQ(info.keyType, EVP_PKEY_RSA);
    EXPECT_NE(info.subject.find("CN=host.example"), std::string::npos);
    EXPECT_TRUE(fs::exists(certDir / defaultPrivateKeyFileName));
}

TEST_F(ManagerExtraTest, ReKeyWithEmptyAlgorithmUsesEcKey)
{
    fs::path certFile = certDir / "cert.pem";
    ASSERT_TRUE(makeCert(certFile, kRichSubject));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    EXPECT_FALSE(manager.reKey(0, "prime256v1", "").empty());
    ASSERT_TRUE(waitForCsr(event, certDir / defaultCSRFileName));
    CsrInfo info;
    ASSERT_TRUE(readCsr(certDir / defaultCSRFileName, info));
    EXPECT_EQ(info.keyType, EVP_PKEY_EC);
}

TEST_F(ManagerExtraTest, ReNewRsaCertificate)
{
    reNewWithKey("rsa:2048", EVP_PKEY_RSA);
}

TEST_F(ManagerExtraTest, ReNewEc384Certificate)
{
    reNewWithKey("ec -pkeyopt ec_paramgen_curve:secp384r1", EVP_PKEY_EC);
}

TEST_F(ManagerExtraTest, ReNewEc521Certificate)
{
    reNewWithKey("ec -pkeyopt ec_paramgen_curve:secp521r1", EVP_PKEY_EC);
}

TEST_F(ManagerExtraTest, ReNewEc256Certificate)
{
    reNewWithKey("ec -pkeyopt ec_paramgen_curve:prime256v1", EVP_PKEY_EC);
}

TEST_F(ManagerExtraTest, GenerateCsrOverwritesExistingFileAndWritesKey)
{
    writeFile(certDir / defaultCSRFileName, "stale csr contents");
    auto event = sdeventplus::Event::get_default();
    std::string obj = objFor("server");
    NiceMock<ManagerInTest> manager(bus, event, obj.c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    std::string path = manager.generateCSR(
        {"alt1.example"}, "secret", "Austin", "csr.example", "Admin", "US",
        "admin@example.com", "Given", "G", 2048, "", "RSA",
        {"ServerAuthentication", "DigitalSignature"}, "Org", "Unit", "TX",
        "Sur", "unstructured");
    EXPECT_EQ(path, obj + "/csr");
    ASSERT_TRUE(waitForCsr(event, certDir / defaultCSRFileName));
    CsrInfo info;
    ASSERT_TRUE(readCsr(certDir / defaultCSRFileName, info));
    EXPECT_EQ(info.keyType, EVP_PKEY_RSA);
    EXPECT_NE(info.subject.find("CN=csr.example"), std::string::npos);
    EXPECT_TRUE(fs::exists(certDir / defaultPrivateKeyFileName));
}

TEST_F(ManagerExtraTest, GenerateCsrWithEcCurveProducesEcRequest)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    manager.generateCSR({}, "", "", "ec.example", "", "", "", "", "", 0,
                        "secp521r1", "EC", {}, "", "", "", "", "");
    ASSERT_TRUE(waitForCsr(event, certDir / defaultCSRFileName));
    CsrInfo info;
    ASSERT_TRUE(readCsr(certDir / defaultCSRFileName, info));
    EXPECT_EQ(info.keyType, EVP_PKEY_EC);
    EXPECT_NE(info.subject.find("CN=ec.example"), std::string::npos);
}

TEST_F(ManagerExtraTest, GenerateCsrWithUnknownCurveProducesNoCsrFile)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    manager.generateCSR({}, "", "", "bad.example", "", "", "", "", "", 0,
                        "no_such_curve", "EC", {}, "", "", "", "", "");
    pump(event, 20);
    EXPECT_FALSE(fs::exists(certDir / defaultCSRFileName));
}

TEST_F(ManagerExtraTest, GenerateCsrWithUnsupportedAlgorithmProducesNoCsrFile)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    manager.generateCSR({}, "", "", "dsa.example", "", "", "", "", "", 2048, "",
                        "DSA", {}, "", "", "", "", "");
    pump(event, 20);
    EXPECT_FALSE(fs::exists(certDir / defaultCSRFileName));
}

// ---------------------------------------------------------------------------
// Additional batch: installAll/replaceAll, restore from list, CSR variants
// ---------------------------------------------------------------------------
class ManagerBatchTest : public ManagerExtraTest
{
  protected:
    // Writes two authority certificates and returns the path of the list.
    fs::path makeAuthorityList(const std::string& name = "list.pem")
    {
        EXPECT_TRUE(makeCert(srcDir / (name + "_0.pem"), "/O=Org/CN=r0"));
        EXPECT_TRUE(makeCert(srcDir / (name + "_1.pem"), "/O=Org/CN=r1"));
        fs::path list = srcDir / name;
        writeFile(list, certOnly(readFile(srcDir / (name + "_0.pem"))) +
                            certOnly(readFile(srcDir / (name + "_1.pem"))));
        return list;
    }
};

TEST_F(ManagerBatchTest, InstallAllRejectsNonAuthorityManager)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    fs::path list = makeAuthorityList();
    EXPECT_THROW(manager.installAll(list.string()), NotAllowed);
}

TEST_F(ManagerBatchTest, InstallAllMissingFileThrowsInternalFailure)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    certDir.string());
    EXPECT_THROW(manager.installAll((srcDir / "none.pem").string()),
                 InternalFailure);
}

TEST_F(ManagerBatchTest, InstallAllTwiceIsNotAllowed)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    certDir.string());
    fs::path list = makeAuthorityList();
    EXPECT_EQ(manager.installAll(list.string()).size(), 2u);
    EXPECT_THROW(manager.installAll(list.string()), NotAllowed);
    EXPECT_EQ(manager.getCertificates().size(), 2u);
}

TEST_F(ManagerBatchTest, InstallAllTooManyCertificatesIsNotAllowed)
{
    ASSERT_TRUE(makeCert(srcDir / "one.pem", "/O=Org/CN=one"));
    std::string single = certOnly(readFile(srcDir / "one.pem"));
    std::string many;
    for (int i = 0; i < 1000; ++i)
    {
        many += single;
    }
    fs::path list = srcDir / "many.pem";
    writeFile(list, many);
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    certDir.string());
    EXPECT_THROW(manager.installAll(list.string()), NotAllowed);
    EXPECT_TRUE(manager.getCertificates().empty());
}

TEST_F(ManagerBatchTest, InstallAllCopiesListAndCreatesHashLinks)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    certDir.string());
    fs::path list = makeAuthorityList();
    EXPECT_CALL(manager, reloadOrReset(std::string(kUnit))).Times(1);
    auto objects = manager.installAll(list.string());
    ASSERT_EQ(objects.size(), 2u);
    EXPECT_EQ(std::string(objects[0]), objFor("authority") + "/1");
    EXPECT_EQ(std::string(objects[1]), objFor("authority") + "/2");
    EXPECT_EQ(readFile(certDir / defaultAuthoritiesListFileName),
              readFile(list));
    size_t links = 0;
    for (const auto& entry : fs::directory_iterator(certDir))
    {
        if (fs::is_symlink(entry.symlink_status()))
        {
            ++links;
        }
    }
    EXPECT_EQ(links, 2u);
}

TEST_F(ManagerBatchTest, ReplaceAllReplacesInstalledAuthorities)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    certDir.string());
    fs::path first = makeAuthorityList("first.pem");
    ASSERT_EQ(manager.installAll(first.string()).size(), 2u);
    ASSERT_TRUE(makeCert(srcDir / "third.pem", "/O=Org/CN=third"));
    fs::path second = srcDir / "second.pem";
    writeFile(second, certOnly(readFile(srcDir / "third.pem")));
    auto objects = manager.replaceAll(second.string());
    ASSERT_EQ(objects.size(), 1u);
    ASSERT_EQ(manager.getCertificates().size(), 1u);
    EXPECT_NE(manager.getCertificates()[0]->subject().find("CN=third"),
              std::string::npos);
    EXPECT_EQ(readFile(certDir / defaultAuthoritiesListFileName),
              readFile(second));
}

TEST_F(ManagerBatchTest, ServerInstallWhenCertificateExistsIsRejected)
{
    fs::path certFile = certDir / "cert.pem";
    ASSERT_TRUE(makeCert(certFile, "/O=Org/CN=one"));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    ASSERT_EQ(manager.getCertificates().size(), 1u);
    fs::path other = srcDir / "other.pem";
    ASSERT_TRUE(makeCert(other, "/O=Org/CN=other"));
    EXPECT_THROW(
        manager.install(other.string()),
        sdbusplus::xyz::openbmc_project::Certs::Error::CertificateExists);
}

TEST_F(ManagerBatchTest, AuthorityInstallSameCertificateTwiceIsRejected)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    certDir.string());
    fs::path a = srcDir / "a.pem";
    ASSERT_TRUE(makeCert(a, "/O=Org/CN=a"));
    manager.install(a.string());
    EXPECT_THROW(
        manager.install(a.string()),
        sdbusplus::xyz::openbmc_project::Certs::Error::CertificateExists);
    EXPECT_EQ(manager.getCertificates().size(), 1u);
}

TEST_F(ManagerBatchTest, AuthorityInstallBeyondLimitIsNotAllowed)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    certDir.string());
    for (int i = 0; i < 10; ++i)
    {
        fs::path c = srcDir / ("c" + std::to_string(i) + ".pem");
        ASSERT_TRUE(makeCert(c, "/O=Org/CN=c" + std::to_string(i)));
        manager.install(c.string());
    }
    fs::path extra = srcDir / "extra.pem";
    ASSERT_TRUE(makeCert(extra, "/O=Org/CN=extra"));
    EXPECT_THROW(manager.install(extra.string()), NotAllowed);
    EXPECT_EQ(manager.getCertificates().size(), 10u);
}

TEST_F(ManagerBatchTest, ReplaceServerPemCertificateWithNewOne)
{
    fs::path certFile = certDir / "cert.pem";
    ASSERT_TRUE(makeCert(certFile, "/O=Org/CN=old"));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    ASSERT_EQ(manager.getCertificates().size(), 1u);
    fs::path next = srcDir / "new.pem";
    ASSERT_TRUE(makeCert(next, "/O=Org/CN=new"));
    EXPECT_CALL(manager, reloadOrReset(std::string(kUnit))).Times(1);
    manager.getCertificates()[0]->replace(next.string());
    EXPECT_NE(manager.getCertificates()[0]->subject().find("CN=new"),
              std::string::npos);
}

TEST_F(ManagerBatchTest, ReplacePemChainWithMissingFileThrows)
{
    fs::path certFile = certDir / "cert.pem";
    ASSERT_TRUE(makeCert(certFile, "/O=Org/CN=one"));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    ASSERT_EQ(manager.getCertificates().size(), 1u);
    auto& cert = *manager.getCertificates()[0];
    cert.setCertificateType(CertsTypes::PEMchain);
    EXPECT_THROW(cert.replace((srcDir / "none.pem").string()), InternalFailure);
}

TEST_F(ManagerBatchTest, DeleteAuthorityCertificateRemovesOnlyThatOne)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    certDir.string());
    fs::path a = srcDir / "a.pem";
    fs::path b = srcDir / "b.pem";
    ASSERT_TRUE(makeCert(a, "/O=Org/CN=a"));
    ASSERT_TRUE(makeCert(b, "/O=Org/CN=b"));
    manager.install(a.string());
    manager.install(b.string());
    ASSERT_EQ(manager.getCertificates().size(), 2u);
    EXPECT_CALL(manager, reloadOrReset(std::string(kUnit))).Times(1);
    manager.getCertificates()[0]->delete_();
    ASSERT_EQ(manager.getCertificates().size(), 1u);
    EXPECT_NE(manager.getCertificates()[0]->subject().find("CN=b"),
              std::string::npos);
}

TEST_F(ManagerBatchTest, ReKeyWithoutCertificateThrows)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    EXPECT_THROW(manager.reKey(2048, "", "RSA"), InternalFailure);
}

TEST_F(ManagerBatchTest, GenerateCsrRsaWithDefaultBitLength)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    manager.generateCSR({}, "", "", "rsa.example", "", "", "", "", "", 0, "",
                        "RSA", {}, "", "", "", "", "");
    ASSERT_TRUE(waitForCsr(event, certDir / defaultCSRFileName));
    CsrInfo info;
    ASSERT_TRUE(readCsr(certDir / defaultCSRFileName, info));
    EXPECT_EQ(info.keyType, EVP_PKEY_RSA);
}

TEST_F(ManagerBatchTest, GenerateCsrEcWithDefaultCurve)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    manager.generateCSR({}, "", "", "ecdef.example", "", "", "", "", "", 0, "",
                        "", {}, "", "", "", "", "");
    ASSERT_TRUE(waitForCsr(event, certDir / defaultCSRFileName));
    CsrInfo info;
    ASSERT_TRUE(readCsr(certDir / defaultCSRFileName, info));
    EXPECT_EQ(info.keyType, EVP_PKEY_EC);
}

TEST_F(ManagerBatchTest, GenerateCsrReplacesPreviousCsrObject)
{
    auto event = sdeventplus::Event::get_default();
    std::string obj = objFor("server");
    NiceMock<ManagerInTest> manager(bus, event, obj.c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    EXPECT_EQ(manager.generateCSR({}, "", "", "one.example", "", "", "", "", "",
                                  0, "", "EC", {}, "", "", "", "", ""),
              obj + "/csr");
    ASSERT_TRUE(waitForCsr(event, certDir / defaultCSRFileName));
    EXPECT_EQ(manager.generateCSR({}, "", "", "two.example", "", "", "", "", "",
                                  0, "", "EC", {}, "", "", "", "", ""),
              obj + "/csr");
    ASSERT_TRUE(pumpUntil(event, [&]() {
        CsrInfo i;
        return readCsr(certDir / defaultCSRFileName, i) &&
               i.subject.find("CN=two.example") != std::string::npos;
    }));
}

TEST_F(ManagerBatchTest, ConstructorWithMissingParentDirectoryCreatesIt)
{
    fs::path nested = root / "a" / "b" / "cert.pem";
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    nested.string());
    EXPECT_TRUE(fs::is_directory(nested.parent_path()));
    EXPECT_TRUE(
        fs::exists(nested.parent_path() / defaultRSAPrivateKeyFileName));
    EXPECT_TRUE(manager.getCertificates().empty());
}

TEST_F(ManagerBatchTest, ConstructorWithUnreadableCertificateSkipsIt)
{
    fs::path certFile = certDir / "cert.pem";
    writeFile(certFile, "garbage that is not a certificate");
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    EXPECT_TRUE(manager.getCertificates().empty());
}

TEST_F(ManagerBatchTest, ConstructorKeepsExistingRsaPrivateKeyFile)
{
    fs::path key = certDir / defaultRSAPrivateKeyFileName;
    writeFile(key, "pre-existing");
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    EXPECT_EQ(readFile(key), "pre-existing");
}

// ---------------------------------------------------------------------------
// Certificate direct construction and x509 key-length boundaries
// ---------------------------------------------------------------------------
TEST_F(CertificateExtraTest, DirectInstallOfMissingFileThrowsInternalFailure)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    EXPECT_THROW(
        {
            Certificate certificate(
                bus, objFor("server") + "/60", CertificateType::server,
                (certDir / "cert.pem").string(), (srcDir / "none.pem").string(),
                nullptr, manager, false);
        },
        InternalFailure);
}

TEST_F(CertificateExtraTest, DirectInstallOfEmptyFileThrowsInvalidCertificate)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    fs::path empty = srcDir / "empty.pem";
    writeFile(empty, "");
    EXPECT_THROW(
        {
            Certificate certificate(bus, objFor("server") + "/61",
                                    CertificateType::server,
                                    (certDir / "cert.pem").string(),
                                    empty.string(), nullptr, manager, false);
        },
        InvalidCertificate);
}

TEST_F(CertificateExtraTest, AuthorityCertificateInCertDirIsReusedInPlace)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("authority").c_str(),
                                    CertificateType::authority, kUnit,
                                    certDir.string());
    fs::path inDir = certDir / "inplace_cert";
    ASSERT_TRUE(makeCert(inDir, "/O=Org/CN=inplace"));
    Certificate certificate(bus, objFor("authority") + "/62",
                            CertificateType::authority, certDir.string(),
                            inDir.string(), nullptr, manager, true);
    EXPECT_EQ(certificate.getCertFilePath(), inDir.string());
    EXPECT_NE(certificate.subject().find("CN=inplace"), std::string::npos);
}

TEST_F(CertificateExtraTest, DirectInstallWithCombinedKeyFileSucceeds)
{
    auto event = sdeventplus::Event::get_default();
    fs::path installPath = certDir / "cert.pem";
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    installPath.string());
    fs::path combined = srcDir / "combined.pem";
    ASSERT_TRUE(makeCert(combined, "/O=Org/CN=combined"));
    Certificate certificate(bus, objFor("server") + "/63",
                            CertificateType::server, installPath.string(),
                            combined.string(), nullptr, manager, false);
    EXPECT_EQ(readFile(installPath), readFile(combined));
    EXPECT_NE(certificate.subject().find("CN=combined"), std::string::npos);
}

TEST_F(X509UtilsTest, KeyLengthRsa1024IsTooSmall)
{
    fs::path cert = srcDir / "rsa1024.pem";
    ASSERT_TRUE(makeCert(cert, "/O=Org/CN=rsa", "rsa:1024"));
    auto x509 = loadCert(cert.string());
    EXPECT_THROW(validateCertificateKeyLength(*x509),
                 CertificateKeyLengthTooSmall);
}

TEST_F(X509UtilsTest, KeyLengthRsa4608IsTooLarge)
{
    fs::path cert = srcDir / "rsa4608.pem";
    ASSERT_TRUE(makeCert(cert, "/O=Org/CN=rsa", "rsa:4608"));
    auto x509 = loadCert(cert.string());
    EXPECT_THROW(validateCertificateKeyLength(*x509),
                 CertificateFileSizeExceeded);
}

TEST_F(X509UtilsTest, KeyLengthRsa4096IsAccepted)
{
    fs::path cert = srcDir / "rsa4096.pem";
    ASSERT_TRUE(makeCert(cert, "/O=Org/CN=rsa", "rsa:4096"));
    auto x509 = loadCert(cert.string());
    EXPECT_NO_THROW(validateCertificateKeyLength(*x509));
}

// ---------------------------------------------------------------------------
// Batch 2: watch restart failure, CSR child failures, manager tolerance
// ---------------------------------------------------------------------------
TEST_F(WatchExtraTest, StartWatchFailsWhenWatchedDirectoryIsGone)
{
    auto event = sdeventplus::Event::get_default();
    fs::path dir = root / "vanishing";
    std::string certFile = (dir / "cert.pem").string();
    Watch watch(event, certFile, []() {});
    ASSERT_TRUE(fs::is_directory(dir));
    fs::remove_all(dir);
    EXPECT_THROW(watch.startWatch(), InternalFailure);
}

TEST_F(ManagerBatchTest, GenerateCsrWithOverlongCountryProducesNoCsrFile)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    manager.generateCSR({}, "", "", "long.example", "", "USA", "", "", "", 0,
                        "", "EC", {}, "", "", "", "", "");
    pump(event, 20);
    EXPECT_FALSE(fs::exists(certDir / defaultCSRFileName));
}

TEST_F(ManagerBatchTest, GenerateCsrWithBlockedPrivateKeyPathProducesNoCsrFile)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    fs::create_directory(certDir / defaultPrivateKeyFileName);
    manager.generateCSR({}, "", "", "blocked.example", "", "", "", "", "", 0,
                        "", "EC", {}, "", "", "", "", "");
    pump(event, 20);
    EXPECT_FALSE(fs::exists(certDir / defaultCSRFileName));
}

TEST_F(ManagerBatchTest, ConstructorToleratesUncreatableInstallDirectory)
{
    fs::path blocker = root / "blocker";
    writeFile(blocker, "x");
    auto event = sdeventplus::Event::get_default();
    std::string installPath = (blocker / "sub" / "cert.pem").string();
    EXPECT_NO_THROW({
        NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                        CertificateType::server, kUnit,
                                        installPath);
        EXPECT_TRUE(manager.getCertificates().empty());
    });
}

// ---------------------------------------------------------------------------
// Batch 3: reKey EC curves and renew without a private key
// ---------------------------------------------------------------------------
TEST_F(ManagerBatchTest, ReKeyEcCurvesProduceEcRequests)
{
    for (const char* curve : {"secp384r1", "secp521r1", "prime256v1"})
    {
        fs::remove(certDir / defaultCSRFileName);
        fs::path certFile = certDir / "cert.pem";
        ASSERT_TRUE(makeCert(certFile, kRichSubject));
        auto event = sdeventplus::Event::get_default();
        NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                        CertificateType::server, kUnit,
                                        certFile.string());
        EXPECT_FALSE(manager.reKey(0, curve, "EC").empty());
        ASSERT_TRUE(waitForCsr(event, certDir / defaultCSRFileName));
        CsrInfo info;
        ASSERT_TRUE(readCsr(certDir / defaultCSRFileName, info));
        EXPECT_EQ(info.keyType, EVP_PKEY_EC);
        EXPECT_NE(info.subject.find("CN=host.example"), std::string::npos);
    }
}

TEST_F(ManagerBatchTest, ReNewWithCertificateLackingPrivateKeyProducesNoCsr)
{
    fs::path combined = srcDir / "combined.pem";
    ASSERT_TRUE(makeCert(combined, "/O=Org/CN=nokey"));
    fs::path certFile = certDir / "cert.pem";
    writeFile(certFile, certOnly(readFile(combined)));
    auto event = sdeventplus::Event::get_default();
    std::string obj = objFor("server");
    NiceMock<ManagerInTest> manager(bus, event, obj.c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    EXPECT_EQ(manager.reNew(), obj + "/csr");
    pump(event, 20);
    EXPECT_FALSE(fs::exists(certDir / defaultCSRFileName));
}

// ---------------------------------------------------------------------------
// Batch 4: constructor rejection of unusable certificates, late file arrival
// ---------------------------------------------------------------------------
TEST_F(ManagerBatchTest, ConstructorWithCertificateLackingKeyLoadsNothing)
{
    fs::path combined = srcDir / "combined.pem";
    ASSERT_TRUE(makeCert(combined, "/O=Org/CN=nokey"));
    fs::path certFile = certDir / "cert.pem";
    writeFile(certFile, certOnly(readFile(combined)));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    EXPECT_TRUE(manager.getCertificates().empty());
}

TEST_F(ManagerBatchTest, ConstructorWithMismatchedKeyLoadsNothing)
{
    ASSERT_TRUE(makeCert(srcDir / "a_cert.pem", "/O=Org/CN=a", "rsa:2048",
                         srcDir / "a_key.pem"));
    ASSERT_TRUE(makeCert(srcDir / "b_cert.pem", "/O=Org/CN=b", "rsa:2048",
                         srcDir / "b_key.pem"));
    fs::path certFile = certDir / "cert.pem";
    writeFile(certFile, certOnly(readFile(srcDir / "a_cert.pem")) + "\n" +
                            readFile(srcDir / "b_key.pem"));
    auto event = sdeventplus::Event::get_default();
    NiceMock<ManagerInTest> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    certFile.string());
    EXPECT_TRUE(manager.getCertificates().empty());
}

} // namespace
} // namespace phosphor::certs
