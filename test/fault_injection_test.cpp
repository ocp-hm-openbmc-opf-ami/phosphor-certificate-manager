// Exercises error handling that real inputs cannot reach: OpenSSL, fork() and
// signal calls are made to fail on demand (see fault_injection.hpp), and the
// real daemon binaries are started and stopped so their main() is covered.
#include "config.h"

#include "certificate.hpp"
#include "certs_manager.hpp"
#include "fault_injection.hpp"
#include "x509_utils.hpp"

#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <sdbusplus/bus.hpp>
#include <sdeventplus/event.hpp>
#include <xyz/openbmc_project/Certs/error.hpp>
#include <xyz/openbmc_project/Common/error.hpp>

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

namespace phosphor::certs
{
namespace
{

namespace fs = std::filesystem;
using ::sdbusplus::xyz::openbmc_project::Certs::Error::InvalidCertificate;
using ::testing::NiceMock;

constexpr const char* kUnit = "xyz.openbmc_project.awesome-service";

class MockedManager : public Manager
{
  public:
    MockedManager(sdbusplus::bus_t& bus, sdeventplus::Event& event,
                  const char* path, CertificateType type,
                  const std::string& unit, const std::string& installPath) :
        Manager(bus, event, path, type, unit, installPath)
    {}

    MOCK_METHOD(void, reloadOrReset, (const std::string&), (override));
};

class FaultFixture : public ::testing::Test
{
  protected:
    FaultFixture() : bus(sdbusplus::bus::new_default()) {}

    void SetUp() override
    {
        if (!fault::works())
        {
            GTEST_SKIP() << "fault injection is not effective here";
        }

        char tmpl[] = "/tmp/CertFault.XXXXXX";
        char* dir = mkdtemp(tmpl);
        ASSERT_NE(dir, nullptr);
        root = dir;
        certDir = root / "certs";
        fs::create_directories(certDir);

        leafPath = (root / "leaf.pem").string();
        if (!makeCert(leafPath, "/CN=FaultLeaf"))
        {
            GTEST_SKIP() << "openssl could not build the certificate";
        }
        leafPem = certOnly(readFile(leafPath));
    }

    void TearDown() override
    {
        fault::clear();
        std::error_code ec;
        fs::remove_all(root, ec);
    }

    static bool makeCert(const std::string& out, const std::string& subj)
    {
        std::string cmd =
            "openssl req -x509 -newkey rsa:2048 -keyout '" + out + "' -out '" +
            out + "' -days 3650 -nodes -subj '" + subj + "' >/dev/null 2>&1";
        return std::system(cmd.c_str()) == 0;
    }

    static std::string readFile(const fs::path& path)
    {
        std::ifstream in(path, std::ios::binary);
        std::stringstream ss;
        ss << in.rdbuf();
        return ss.str();
    }

    static std::string certOnly(const std::string& pem)
    {
        const std::string begin = "-----BEGIN CERTIFICATE-----";
        const std::string end = "-----END CERTIFICATE-----";
        size_t pos = pem.find(begin);
        size_t stop = pem.find(end);
        if (pos == std::string::npos || stop == std::string::npos)
        {
            return "";
        }
        return pem.substr(pos, stop + end.size() - pos) + "\n";
    }

    static std::string objFor(const std::string& type)
    {
        return std::string(objectNamePrefix) + '/' + type + "/https";
    }

    // Runs the event loop for a while so child process exits are handled.
    static void pump(sdeventplus::Event& event, int ms)
    {
        for (int i = 0; i < ms / 50; i++)
        {
            event.run(std::chrono::milliseconds(50));
        }
    }

    void resetCertDir()
    {
        std::error_code ec;
        fs::remove_all(certDir, ec);
        fs::create_directories(certDir);
    }

    // Runs 'step' once for every combination of faulted call and call number.
    static void sweep(const std::vector<std::string>& functions, int calls,
                      const std::function<void()>& step)
    {
        for (const auto& fn : functions)
        {
            for (int n = 0; n < calls; n++)
            {
                fault::arm(fn, n);
                try
                {
                    step();
                }
                catch (...)
                {
                    // Failures are expected; only a crash would be a bug.
                }
                fault::clear();
            }
        }
    }

    sdbusplus::bus_t bus;
    fs::path root;
    fs::path certDir;
    std::string leafPath;
    std::string leafPem;
};

TEST_F(FaultFixture, CertificateHelpersReportOpenSSLFailures)
{
    auto loaded = loadCert(leafPath);
    auto store = getX509Store(leafPath);

    const std::vector<std::function<void()>> steps{
        [&] { getX509Store(leafPath); },
        [&] { loadCert(leafPath); },
        [&] { parseCert(leafPem); },
        [&] { validateCertificateStartDate(*loaded); },
        [&] { validateCertificateKeyLength(*loaded); },
        [&] { validateCertificateAgainstStore(*store, *loaded); },
        [&] { validateCertificateInSSLContext(*loaded); },
        [&] { generateCertId(*loaded); },
    };

    const std::vector<std::string> functions{
        "X509_STORE_new",   "X509_STORE_add_lookup",   "X509_new",
        "X509_get_pubkey",  "X509_STORE_CTX_new",      "X509_STORE_CTX_init",
        "X509_verify_cert", "SSL_CTX_use_certificate", "BIO_new_file"};

    for (const auto& step : steps)
    {
        sweep(functions, 3, step);
    }
    SUCCEED();
}

TEST_F(FaultFixture, VerificationErrorsOtherThanTrustChainAreRejected)
{
    const std::string plain = (root / "plain.cnf").string();
    {
        std::ofstream out(plain);
        out << "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=PlainCA\n";
    }
    const std::string r = root.string();
    const std::string cmd =
        "cd '" + r +
        "' && "
        "openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -config plain.cnf "
        "-keyout ca1.key -out ca1.pem && "
        "openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -config plain.cnf "
        "-keyout ca2.key -out ca2.pem && "
        "openssl req -new -newkey rsa:2048 -nodes -subj /CN=leaf "
        "-keyout leaf2.key -out leaf2.csr && "
        "openssl x509 -req -in leaf2.csr -CA ca1.pem -CAkey ca1.key "
        "-CAcreateserial -days 365 -out leaf2.pem >/dev/null 2>&1";
    if (std::system(cmd.c_str()) != 0)
    {
        GTEST_SKIP() << "openssl could not build the CA fixtures";
    }

    auto store = getX509Store((root / "ca2.pem").string());
    auto leaf = loadCert((root / "leaf2.pem").string());

    // The verification fails (wrong issuer key); report it as a revocation so
    // it is not one of the tolerated trust chain errors.
    fault::overrideVerifyError(X509_V_ERR_CERT_REVOKED);
    EXPECT_THROW(validateCertificateAgainstStore(*store, *leaf),
                 InvalidCertificate);

    // An expired result is only tolerated when the build allows it.
    fault::overrideVerifyError(X509_V_ERR_CERT_HAS_EXPIRED);
    try
    {
        validateCertificateAgainstStore(*store, *leaf);
    }
    catch (...)
    {}
    fault::clear();
}

TEST_F(FaultFixture, InstallSurvivesOpenSSLFailures)
{
    auto event = sdeventplus::Event::get_default();
    const std::vector<std::string> functions{
        "X509_new",
        "X509_get_pubkey",
        "BIO_new_file",
        "BIO_new",
        "PEM_read_bio_PrivateKey",
        "X509_STORE_new",
        "X509_STORE_add_lookup",
        "X509_STORE_CTX_new",
        "X509_STORE_CTX_init",
        "X509_verify_cert",
        "SSL_CTX_use_certificate"};

    // Installing into an empty directory.
    sweep(functions, 4, [&] {
        resetCertDir();
        NiceMock<MockedManager> manager(bus, event, objFor("server").c_str(),
                                        CertificateType::server, kUnit,
                                        (certDir / "cert.pem").string());
        manager.install(leafPath);
    });

    // Starting a manager that has to restore an installed certificate.
    {
        resetCertDir();
        NiceMock<MockedManager> manager(bus, event, objFor("server").c_str(),
                                        CertificateType::server, kUnit,
                                        (certDir / "cert.pem").string());
        manager.install(leafPath);
    }
    sweep(functions, 4, [&] {
        NiceMock<MockedManager> manager(bus, event, objFor("server").c_str(),
                                        CertificateType::server, kUnit,
                                        (certDir / "cert.pem").string());
    });
    SUCCEED();
}

TEST_F(FaultFixture, CsrGenerationSurvivesOpenSSLFailures)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<MockedManager> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());

    const std::vector<std::string> functions{
        "X509_REQ_set_pubkey", "X509_REQ_sign",
        "EVP_PKEY_CTX_new_id", "EVP_PKEY_keygen_init",
        "EVP_PKEY_keygen",     "EVP_PKEY_paramgen_init",
        "EVP_PKEY_paramgen",   "EVP_PKEY_CTX_new_from_pkey",
        "PEM_write_PrivateKey"};

    for (const std::string algorithm : {"RSA", "EC"})
    {
        sweep(functions, 2, [&] {
            manager.generateCSR({}, "", "", "cn.example", "", "", "", "", "",
                                algorithm == "RSA" ? 2048 : 0,
                                algorithm == "RSA" ? "" : "prime256v1",
                                algorithm, {}, "", "", "", "", "");
            pump(event, 600);
        });
    }
    SUCCEED();
}

TEST_F(FaultFixture, CsrGenerationReportsSystemCallFailures)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<MockedManager> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());

    sweep({"fork", "sigemptyset", "sigaddset", "sigprocmask"}, 1, [&] {
        manager.generateCSR({}, "", "", "cn.example", "", "", "", "", "", 0,
                            "prime256v1", "EC", {}, "", "", "", "", "");
        pump(event, 400);
    });
    SUCCEED();
}

// ---------------------------------------------------------------------------
// The daemon binaries
// ---------------------------------------------------------------------------

std::string buildPath(const std::string& relative)
{
    auto self = fs::read_symlink("/proc/self/exe");
    auto path = self.parent_path().parent_path() / relative;
    return fs::exists(path) ? path.string() : std::string{};
}

std::string preloadPath()
{
    auto self = fs::read_symlink("/proc/self/exe");
    auto path = self.parent_path() / "libsigexit.so";
    return fs::exists(path) ? path.string() : std::string{};
}

// Starts a program; if runMs > 0, lets it run that long and then stops it with
// SIGTERM.  Returns the wait status, or -1 if it could not be started.
int runProgram(const std::string& program, const std::vector<std::string>& args,
               const std::string& preload, int runMs)
{
    pid_t pid = fork();
    if (pid < 0)
    {
        return -1;
    }
    if (pid == 0)
    {
        if (!preload.empty())
        {
            setenv("LD_PRELOAD", preload.c_str(), 1);
        }
        std::vector<char*> argv;
        argv.push_back(const_cast<char*>(program.c_str()));
        for (const auto& a : args)
        {
            argv.push_back(const_cast<char*>(a.c_str()));
        }
        argv.push_back(nullptr);
        execv(program.c_str(), argv.data());
        _exit(127);
    }

    if (runMs > 0)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(runMs));
        kill(pid, SIGTERM);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return status;
}

TEST_F(FaultFixture, DaemonRejectsMissingArguments)
{
    auto bin = buildPath("phosphor-certificate-manager");
    if (bin.empty())
    {
        GTEST_SKIP() << "the daemon is not built";
    }

    auto status = runProgram(bin, {}, "", 0);
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_NE(WEXITSTATUS(status), 0);
}

TEST_F(FaultFixture, DaemonRejectsUnknownCertificateType)
{
    auto bin = buildPath("phosphor-certificate-manager");
    if (bin.empty())
    {
        GTEST_SKIP() << "the daemon is not built";
    }

    auto status = runProgram(bin,
                             {"-t", "bogus", "-e", "mainapptest", "-p",
                              (certDir / "cert.pem").string()},
                             "", 0);
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 1);
}

TEST_F(FaultFixture, DaemonServesUntilTerminated)
{
    auto bin = buildPath("phosphor-certificate-manager");
    auto preload = preloadPath();
    if (bin.empty() || preload.empty())
    {
        GTEST_SKIP() << "the daemon or the preload helper is not built";
    }

    auto status = runProgram(bin,
                             {"-t", "server", "-e", "mainapptest", "-p",
                              (certDir / "cert.pem").string(), "-u", kUnit},
                             preload, 2500);
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);
}

TEST_F(FaultFixture, CACertificateDaemonServesUntilTerminated)
{
    auto bin = buildPath("bmc-vmi-ca/bmc-vmi-ca");
    auto preload = preloadPath();
    if (bin.empty() || preload.empty())
    {
        GTEST_SKIP() << "the CA daemon or the preload helper is not built";
    }

    auto status = runProgram(bin, {}, preload, 2500);
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);
}

} // namespace
} // namespace phosphor::certs
