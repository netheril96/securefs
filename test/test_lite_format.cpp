#include "exceptions.h"
#include "internal_mount.h"
#include "lite_format.h"
#include "mystring.h"
#include "myutils.h"
#include "params.pb.h"
#include "platform.h"
#include "tags.h"
#include "test_common.h"

#include <absl/strings/match.h>
#include <absl/strings/str_cat.h>
#include <absl/strings/str_join.h>
#include <absl/strings/str_split.h>
#include <absl/utility/utility.h>
#include <cryptopp/sha.h>
#include <doctest/doctest.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace securefs::lite_format
{
namespace
{
    std::string hash(std::string_view view)
    {
        CryptoPP::SHA256 sha;
        sha.Update(reinterpret_cast<const byte*>(view.data()), view.size());
        std::array<byte, 32> h;
        sha.TruncatedFinal(h.data(), h.size());
        return hexify(h);
    }

    TEST_CASE("component manipulation")
    {
        CHECK(NameTranslator::get_last_component("abcde") == "abcde");
        CHECK(NameTranslator::get_last_component("/abcde") == "abcde");
        CHECK(NameTranslator::get_last_component("/ccc/abcde") == "abcde");
        CHECK(NameTranslator::remove_last_component("abcde") == "");
        CHECK(NameTranslator::remove_last_component("/abcde") == "/");
        CHECK(NameTranslator::remove_last_component("/cc/abcde") == "/cc/");
    }

    TEST_CASE("case folding name translator")
    {
        auto case_fold_flags = std::make_shared<NameNormalizationFlags>();
        case_fold_flags->should_case_fold = true;

        auto t = make_name_translator(*case_fold_flags,
                                      StrongType<key_type, tNameMasterKey>(key_type(-1)));
        CHECK(t->encrypt_full_path(u8"/abCDe/ß", nullptr)
              == t->encrypt_full_path(u8"/ABCde/ss", nullptr));
    }

    TEST_CASE("Unicode normalizing name translator")
    {
        auto normalize_nfc_flags = std::make_shared<NameNormalizationFlags>();
        normalize_nfc_flags->should_normalize_nfc = true;
        auto t = make_name_translator(*normalize_nfc_flags,
                                      StrongType<key_type, tNameMasterKey>(key_type(-1)));
        CHECK(t->encrypt_full_path("/aaa/\xc3\x84\xc3\x84\xc3\x84", nullptr)
              == t->encrypt_full_path("/aaa/A\xcc\x88"
                                      "A\xcc\x88"
                                      "\xc3\x84",
                                      nullptr));
    }

    TEST_CASE("Lite FuseHighLevelOps")
    {
        testing::TempDir temp_dir("securefs_lite_");
        auto root = temp_dir.os_service();

        DecryptedSecurefsParams params;
        params.mutable_size_params()->set_block_size(4096);
        params.mutable_size_params()->set_iv_size(16);
        params.mutable_size_params()->set_max_padding_size(0);
        params.mutable_lite_format_params()->set_content_key("12345678901234567890123456789012");
        params.mutable_lite_format_params()->set_padding_key("12345678901234567890123456789012");
        params.mutable_lite_format_params()->set_name_key("12345678901234567890123456789012");
        params.mutable_lite_format_params()->set_xattr_key("12345678901234567890123456789012");
        params.mutable_lite_format_params()->set_long_name_threshold(9);

        MountOptions mount_options;
        mount_options.set_enable_xattr(true);
        testing::test_fuse_ops(*make_lite_format_fuse_high_level_ops(root, params, mount_options),
                               *root);
    }

    key_type make_lite_test_key(byte seed = 1)
    {
        key_type key{};
        for (size_t i = 0; i < key.size(); ++i)
        {
            key.data()[i] = static_cast<byte>((seed * 43 + i * 19 + 5) & 0xFF);
        }
        return key;
    }

    TEST_CASE("Lite XattrCryptor round-trip, buffer bounds, truncation, and tamper detection")
    {
        constexpr unsigned kIvSize = 16;
        const auto key = StrongType<key_type, tXattrMasterKey>(make_lite_test_key(1));
        XattrCryptor cryptor(
            key, StrongType<unsigned, tIvSize>(kIvSize), StrongType<bool, tVerify>(true));
        XattrCryptor unverified(
            key, StrongType<unsigned, tIvSize>(kIvSize), StrongType<bool, tVerify>(false));

        CHECK(cryptor.infer_encrypted_size(0) == kIvSize + XattrCryptor::kMacSize);
        CHECK(cryptor.infer_decrypted_size(0) == 0);
        CHECK(cryptor.infer_decrypted_size(kIvSize + XattrCryptor::kMacSize - 1) == 0);
        CHECK(cryptor.infer_decrypted_size(kIvSize + XattrCryptor::kMacSize + 7) == 7);

        SUBCASE("Round-trip for empty, short, and multi-block payloads with exact and oversized "
                "buffers")
        {
            const std::vector<std::string> payloads = {
                "",
                "short",
                std::string(5000, '\0').replace(123, 5, "mid\xFF!"),
            };
            for (const auto& payload : payloads)
            {
                auto encrypted = cryptor.encrypt(payload.data(), payload.size());
                REQUIRE(encrypted.size() == cryptor.infer_encrypted_size(payload.size()));

                // Exact-sized output buffer
                std::vector<byte> exact_out(payload.size(), 0xAA);
                byte dummy = 0;
                byte* out_ptr = exact_out.empty() ? &dummy : exact_out.data();
                cryptor.decrypt(encrypted.data(), encrypted.size(), out_ptr, exact_out.size());
                CHECK(std::string_view(reinterpret_cast<const char*>(out_ptr), payload.size())
                      == payload);

                // Oversized output buffer (regression for inverted `<` check)
                std::vector<byte> oversized(payload.size() + 32, 0x5A);
                cryptor.decrypt(
                    encrypted.data(), encrypted.size(), oversized.data(), oversized.size());
                CHECK(std::string_view(reinterpret_cast<const char*>(oversized.data()),
                                       payload.size())
                      == payload);
                for (size_t i = payload.size(); i < oversized.size(); ++i)
                {
                    CHECK(oversized[i] == 0x5A);
                }
            }
        }

        SUBCASE("Undersized output buffer throws InvalidArgumentException without overflow")
        {
            const std::string payload = "hello_xattr_payload";
            auto encrypted = cryptor.encrypt(payload.data(), payload.size());

            std::vector<byte> small_buf(payload.size() - 1, 0xCC);
            CHECK_THROWS_AS(
                cryptor.decrypt(
                    encrypted.data(), encrypted.size(), small_buf.data(), small_buf.size()),
                InvalidArgumentException);
            for (byte b : small_buf)
            {
                CHECK(b == 0xCC);
            }

            byte tiny[1]{0xDD};
            CHECK_THROWS_AS(cryptor.decrypt(encrypted.data(), encrypted.size(), tiny, 0),
                            InvalidArgumentException);
            CHECK(tiny[0] == 0xDD);
        }

        SUBCASE("Truncated ciphertext (< iv_size + kMacSize) throws XattrVerificationException")
        {
            std::vector<byte> buf(kIvSize + XattrCryptor::kMacSize - 1, 0);
            byte out[8]{};
            CHECK_THROWS_AS(cryptor.decrypt(buf.data(), 0, out, sizeof(out)),
                            XattrVerificationException);
            CHECK_THROWS_AS(cryptor.decrypt(buf.data(), buf.size(), out, sizeof(out)),
                            XattrVerificationException);
            // Even when verify=false, truncated input must fail rather than underflow
            CHECK_THROWS_AS(unverified.decrypt(buf.data(), buf.size(), out, sizeof(out)),
                            XattrVerificationException);
        }

        SUBCASE(
            "Tampered IV, ciphertext, and MAC throw XattrVerificationException when verify=true")
        {
            const std::string payload = "sensitive-xattr-value";
            const auto orig = cryptor.encrypt(payload.data(), payload.size());
            std::vector<byte> out(payload.size(), 0);

            // Flip IV byte
            {
                auto tampered = orig;
                tampered[0] ^= 0x01;
                CHECK_THROWS_AS(
                    cryptor.decrypt(tampered.data(), tampered.size(), out.data(), out.size()),
                    XattrVerificationException);
                unverified.decrypt(tampered.data(), tampered.size(), out.data(), out.size());
            }
            // Flip ciphertext byte
            {
                auto tampered = orig;
                tampered[kIvSize] ^= 0x02;
                CHECK_THROWS_AS(
                    cryptor.decrypt(tampered.data(), tampered.size(), out.data(), out.size()),
                    XattrVerificationException);
                unverified.decrypt(tampered.data(), tampered.size(), out.data(), out.size());
            }
            // Flip MAC byte
            {
                auto tampered = orig;
                tampered.back() ^= 0x80;
                CHECK_THROWS_AS(
                    cryptor.decrypt(tampered.data(), tampered.size(), out.data(), out.size()),
                    XattrVerificationException);
                unverified.decrypt(tampered.data(), tampered.size(), out.data(), out.size());
            }
        }
    }

    TEST_CASE("Lite FuseHighLevelOps::vgetxattr oversized buffer, size==0, and truncation")
    {
        testing::TempDir temp_dir("securefs_lite_xattr_");
        auto root = temp_dir.os_service();

        DecryptedSecurefsParams params;
        params.mutable_size_params()->set_block_size(4096);
        params.mutable_size_params()->set_iv_size(16);
        params.mutable_size_params()->set_max_padding_size(0);
        auto k = make_lite_test_key(7);
        std::string key_str(reinterpret_cast<const char*>(k.data()), k.size());
        params.mutable_lite_format_params()->set_content_key(key_str);
        params.mutable_lite_format_params()->set_padding_key(key_str);
        params.mutable_lite_format_params()->set_name_key(key_str);
        params.mutable_lite_format_params()->set_xattr_key(key_str);
        params.mutable_lite_format_params()->set_long_name_threshold(128);

        MountOptions mount_options;
        mount_options.set_enable_xattr(true);
        auto ops = make_lite_format_fuse_high_level_ops(root, params, mount_options);

        fuse_context ctx{};
        fuse_file_info info{};
        REQUIRE(ops->vcreate("/xattr_target.txt", 0644, &info, &ctx) == 0);
        REQUIRE(ops->vrelease("/xattr_target.txt", &info, &ctx) == 0);

        const std::string payload = "lite-xattr-payload-12345";
        int set_rc = ops->vsetxattr(
            "/xattr_target.txt", "user.test", payload.data(), payload.size(), 0, 0, &ctx);
        if (set_rc == -ENOTSUP || set_rc == -EOPNOTSUPP || set_rc == -ENOSYS)
        {
            MESSAGE("Host filesystem does not support user xattrs (rc=" << set_rc
                                                                        << "); skipping vgetxattr");
            return;
        }
        REQUIRE(set_rc == 0);

        // Size queries: value == nullptr AND value != nullptr with size == 0
        CHECK(ops->vgetxattr("/xattr_target.txt", "user.test", nullptr, 0, 0, &ctx)
              == static_cast<int>(payload.size()));
        char sentinel[4] = {'A', 'B', 'C', 'D'};
        CHECK(ops->vgetxattr("/xattr_target.txt", "user.test", sentinel, 0, 0, &ctx)
              == static_cast<int>(payload.size()));
        CHECK(std::string_view(sentinel, sizeof(sentinel)) == "ABCD");

        // Exact buffer
        std::string exact(payload.size(), '\0');
        CHECK(ops->vgetxattr("/xattr_target.txt", "user.test", exact.data(), exact.size(), 0, &ctx)
              == static_cast<int>(payload.size()));
        CHECK(exact == payload);

        // Oversized buffer (previously failed MAC verification due to underlying_data.size())
        std::string oversized(payload.size() + 64, 'Z');
        CHECK(ops->vgetxattr(
                  "/xattr_target.txt", "user.test", oversized.data(), oversized.size(), 0, &ctx)
              == static_cast<int>(payload.size()));
        CHECK(std::string_view(oversized.data(), payload.size()) == payload);

        // Undersized non-zero buffer returns -ERANGE
        std::string small_buf(payload.size() - 1, '\0');
        CHECK(ops->vgetxattr(
                  "/xattr_target.txt", "user.test", small_buf.data(), small_buf.size(), 0, &ctx)
              == -ERANGE);

        // Non-zero position returns -EINVAL and missing xattr returns negative errno
        CHECK(ops->vgetxattr("/xattr_target.txt", "user.test", exact.data(), exact.size(), 1, &ctx)
              == -EINVAL);
        CHECK(
            ops->vgetxattr("/xattr_target.txt", "user.missing", exact.data(), exact.size(), 0, &ctx)
            < 0);

        // Truncated raw xattr on disk (< iv_size + kMacSize) throws XattrVerificationException
        // in both size-query and read paths
        std::string enc_file;
        root->recursive_traverse(".",
                                 [&](const std::string&, const std::string& name, int type)
                                 {
                                     if (type == S_IFREG)
                                         enc_file = name;
                                 });
        REQUIRE_FALSE(enc_file.empty());
        char list_buf[512]{};
        ssize_t list_rc = root->listxattr(enc_file.c_str(), list_buf, sizeof(list_buf));
        REQUIRE(list_rc > 0);
        std::string raw_attr_name;
        for (ssize_t pos = 0; pos < list_rc;)
        {
            std::string candidate(list_buf + pos);
            pos += static_cast<ssize_t>(candidate.size()) + 1;
            if (absl::StartsWith(candidate, "user."))
            {
                raw_attr_name = std::move(candidate);
                break;
            }
        }
        REQUIRE_FALSE(raw_attr_name.empty());
        byte truncated[8]{};
        REQUIRE(
            root->setxattr(enc_file.c_str(), raw_attr_name.c_str(), truncated, sizeof(truncated), 0)
            == 0);

        CHECK_THROWS_AS(ops->vgetxattr("/xattr_target.txt", "user.test", nullptr, 0, 0, &ctx),
                        XattrVerificationException);
        CHECK_THROWS_AS(
            ops->vgetxattr("/xattr_target.txt", "user.test", exact.data(), exact.size(), 0, &ctx),
            XattrVerificationException);
    }
}    // namespace
}    // namespace securefs::lite_format
