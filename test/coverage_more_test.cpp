#include "config.h"

#include "certificate.hpp"
#include "certs_manager.hpp"
#include "x509_utils.hpp"

#include <unistd.h>

#include <sdbusplus/bus.hpp>
#include <sdeventplus/event.hpp>
#include <xyz/openbmc_project/Certs/error.hpp>
#include <xyz/openbmc_project/Common/error.hpp>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

namespace phosphor::certs
{
namespace
{
namespace fs = std::filesystem;
using ::sdbusplus::xyz::openbmc_project::Common::Error::InternalFailure;
using ::sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument;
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

class MoreFixture : public ::testing::Test
{
  protected:
    MoreFixture() : bus(sdbusplus::bus::new_default()) {}

    void SetUp() override
    {
        char tmpl[] = "/tmp/CertMore.XXXXXX";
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

    static bool makeCert(const fs::path& certOut, const std::string& subj)
    {
        std::string cmd =
            "openssl req -x509 -newkey rsa:2048 -keyout '" + certOut.string() +
            "' -out '" + certOut.string() + "' -days 3650 -nodes -subj '" +
            subj + "' >/dev/null 2>&1";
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

    sdbusplus::bus_t bus;
    fs::path root;
    fs::path certDir;
    fs::path srcDir;
};

TEST_F(MoreFixture,
       CertificateSignedByDifferentKeyOfSameIssuerIsAcceptedAsTrustChainError)
{
    fs::path conf = root / "plain.cnf";
    {
        std::ofstream out(conf);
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
        "-keyout leaf.key -out leaf.csr && "
        "openssl x509 -req -in leaf.csr -CA ca1.pem -CAkey ca1.key "
        "-CAcreateserial -days 365 -out leaf.pem >/dev/null 2>&1";
    if (std::system(cmd.c_str()) != 0)
    {
        GTEST_SKIP() << "openssl could not build the CA fixtures";
    }
    auto store = getX509Store((root / "ca2.pem").string());
    auto leaf = loadCert((root / "leaf.pem").string());
    // Trust chain problems (unknown issuer, bad signature) are deliberately
    // tolerated so that a certificate can be uploaded before its authority.
    EXPECT_NO_THROW(validateCertificateAgainstStore(*store, *leaf));
}

TEST_F(MoreFixture, ReKeyEcWithUnsupportedCurveThrowsInvalidArgument)
{
    auto event = sdeventplus::Event::get_default();
    NiceMock<MockedManager> manager(bus, event, objFor("server").c_str(),
                                    CertificateType::server, kUnit,
                                    (certDir / "cert.pem").string());
    EXPECT_THROW(manager.reKey(0, "secp112r1", ""), InvalidArgument);
}

} // namespace
} // namespace phosphor::certs
