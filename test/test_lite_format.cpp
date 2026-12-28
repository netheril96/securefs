#include "exceptions.h"
#include "internal_mount.h"
#include "lite_format.h"
#include "lite_long_name_lookup_table.h"
#include "lock_guard.h"
#include "memory_streams.h"
#include "mystring.h"
#include "myutils.h"
#include "params.pb.h"
#include "platform.h"
#include "stat_workaround.h"
#include "tags.h"
#include "test_common.h"

#include <absl/strings/match.h>
#include <absl/strings/str_cat.h>
#include <absl/strings/str_join.h>
#include <absl/strings/str_split.h>
#include <absl/utility/utility.h>
#include <doctest/doctest.h>
#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace securefs::lite_format
{
namespace
{
    TEST_CASE("component manipulation")
    {
        CHECK(NameTranslator::get_last_component("") == "");
        CHECK(NameTranslator::get_last_component("/") == "");
        CHECK(NameTranslator::get_last_component("/a") == "a");
        CHECK(NameTranslator::get_last_component("/a/") == "");
        CHECK(NameTranslator::get_last_component("/a/b") == "b");
        CHECK(NameTranslator::get_last_component("abcde") == "abcde");
        CHECK(NameTranslator::get_last_component("/abcde") == "abcde");
        CHECK(NameTranslator::get_last_component("/ccc/abcde") == "abcde");

        CHECK(NameTranslator::remove_last_component("") == "");
        CHECK(NameTranslator::remove_last_component("/") == "/");
        CHECK(NameTranslator::remove_last_component("/a") == "/");
        CHECK(NameTranslator::remove_last_component("/a/") == "/a/");
        CHECK(NameTranslator::remove_last_component("/a/b") == "/a/");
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

        SUBCASE("XattrCryptor iv_size bounds and infer_encrypted_size overflow protection")
        {
            for (unsigned bad_iv : {0u, 1u, 11u, 33u})
            {
                CAPTURE(bad_iv);
                CHECK_THROWS_AS(XattrCryptor(StrongType<key_type, tXattrMasterKey>(key),
                                             StrongType<unsigned, tIvSize>(bad_iv),
                                             StrongType<bool, tVerify>(true)),
                                InvalidArgumentException);
            }
            CHECK_NOTHROW(XattrCryptor(StrongType<key_type, tXattrMasterKey>(key),
                                       StrongType<unsigned, tIvSize>(kMinIvSize),
                                       StrongType<bool, tVerify>(true)));
            CHECK_NOTHROW(XattrCryptor(StrongType<key_type, tXattrMasterKey>(key),
                                       StrongType<unsigned, tIvSize>(kMaxIvSize),
                                       StrongType<bool, tVerify>(true)));

            const size_t max_safe
                = std::numeric_limits<size_t>::max() - kIvSize - XattrCryptor::kMacSize;
            CHECK(cryptor.infer_encrypted_size(max_safe) == std::numeric_limits<size_t>::max());
            CHECK_THROWS_AS(cryptor.infer_encrypted_size(max_safe + 1), InvalidArgumentException);
            CHECK_THROWS_AS(cryptor.infer_encrypted_size(std::numeric_limits<size_t>::max()),
                            InvalidArgumentException);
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

    TEST_CASE("Lite StreamOpener validation and stream parameter bounds")
    {
        const key_type content_key = make_lite_test_key(1);
        const key_type pad_key = make_lite_test_key(2);
        const key_type zero_key{};

        // Valid config without padding succeeds even with empty padding key
        {
            StreamOpener opener(StrongType<key_type, tContentMasterKey>(content_key),
                                StrongType<key_type, tPaddingMasterKey>(zero_key),
                                StrongType<unsigned, tBlockSize>(4096),
                                StrongType<unsigned, tIvSize>(16),
                                StrongType<unsigned, tMaxPaddingSize>(0),
                                StrongType<bool, tVerify>(true));
            auto s = opener.open(std::make_shared<testing::MemoryStream>(),
                                 StreamOpenMode::kCreateNew);
            REQUIRE(s != nullptr);
            CHECK(opener.can_compute_virtual_size());
        }

        // Padding enabled with zero padding key throws in validate()
        CHECK_THROWS_AS(StreamOpener(StrongType<key_type, tContentMasterKey>(content_key),
                                     StrongType<key_type, tPaddingMasterKey>(zero_key),
                                     StrongType<unsigned, tBlockSize>(4096),
                                     StrongType<unsigned, tIvSize>(16),
                                     StrongType<unsigned, tMaxPaddingSize>(32),
                                     StrongType<bool, tVerify>(true)),
                        std::runtime_error);

        // Padding enabled with non-zero padding key disables virtual size computation
        {
            StreamOpener opener(StrongType<key_type, tContentMasterKey>(content_key),
                                StrongType<key_type, tPaddingMasterKey>(pad_key),
                                StrongType<unsigned, tBlockSize>(4096),
                                StrongType<unsigned, tIvSize>(16),
                                StrongType<unsigned, tMaxPaddingSize>(32),
                                StrongType<bool, tVerify>(true));
            CHECK_FALSE(opener.can_compute_virtual_size());
            CHECK(opener.open(std::make_shared<testing::MemoryStream>(), StreamOpenMode::kCreateNew)
                  != nullptr);
        }

        // Invalid iv_size, block_size, and max_padding_size throw in constructor
        for (unsigned bad_iv : {0u, 1u, 8u, 11u, 33u})
        {
            CAPTURE(bad_iv);
            CHECK_THROWS_AS(StreamOpener(StrongType<key_type, tContentMasterKey>(content_key),
                                         StrongType<key_type, tPaddingMasterKey>(zero_key),
                                         StrongType<unsigned, tBlockSize>(4096),
                                         StrongType<unsigned, tIvSize>(bad_iv),
                                         StrongType<unsigned, tMaxPaddingSize>(0),
                                         StrongType<bool, tVerify>(true)),
                            InvalidArgumentException);
        }
        for (unsigned bad_block : {0u, 16u, 31u, kMaxBlockSize + 1})
        {
            CAPTURE(bad_block);
            CHECK_THROWS_AS(StreamOpener(StrongType<key_type, tContentMasterKey>(content_key),
                                         StrongType<key_type, tPaddingMasterKey>(zero_key),
                                         StrongType<unsigned, tBlockSize>(bad_block),
                                         StrongType<unsigned, tIvSize>(16),
                                         StrongType<unsigned, tMaxPaddingSize>(0),
                                         StrongType<bool, tVerify>(true)),
                            InvalidArgumentException);
        }
        for (unsigned bad_pad : {kMaxPaddingSize + 1, std::numeric_limits<uint32_t>::max()})
        {
            CAPTURE(bad_pad);
            CHECK_THROWS_AS(StreamOpener(StrongType<key_type, tContentMasterKey>(content_key),
                                         StrongType<key_type, tPaddingMasterKey>(pad_key),
                                         StrongType<unsigned, tBlockSize>(4096),
                                         StrongType<unsigned, tIvSize>(16),
                                         StrongType<unsigned, tMaxPaddingSize>(bad_pad),
                                         StrongType<bool, tVerify>(true)),
                            InvalidArgumentException);
        }
        // Valid exact boundary values succeed
        CHECK_NOTHROW(StreamOpener(StrongType<key_type, tContentMasterKey>(content_key),
                                   StrongType<key_type, tPaddingMasterKey>(pad_key),
                                   StrongType<unsigned, tBlockSize>(kMinBlockSize),
                                   StrongType<unsigned, tIvSize>(kMinIvSize),
                                   StrongType<unsigned, tMaxPaddingSize>(kMaxPaddingSize),
                                   StrongType<bool, tVerify>(true)));
        CHECK_NOTHROW(StreamOpener(StrongType<key_type, tContentMasterKey>(content_key),
                                   StrongType<key_type, tPaddingMasterKey>(zero_key),
                                   StrongType<unsigned, tBlockSize>(kMaxBlockSize),
                                   StrongType<unsigned, tIvSize>(kMaxIvSize),
                                   StrongType<unsigned, tMaxPaddingSize>(0),
                                   StrongType<bool, tVerify>(true)));
    }

    TEST_CASE("Lite NameTranslator variants, thresholds, symlink chunking, and max_virtual_path")
    {
        const auto name_key = StrongType<key_type, tNameMasterKey>(make_lite_test_key(3));

        SUBCASE("NoOpNameTranslator passes through paths and symlinks unchanged")
        {
            NameNormalizationFlags flags{};
            flags.no_op = true;
            auto t = make_name_translator(flags, name_key);
            CHECK(t->is_no_op());
            CHECK(t->encrypt_full_path("/foo/bar", nullptr) == "./foo/bar");
            CHECK(t->encrypt_full_path("foo/bar", nullptr) == "./foo/bar");
            auto dec = t->decrypt_path_component("plain.txt");
            REQUIRE(std::holds_alternative<std::string>(dec));
            CHECK(std::get<std::string>(dec) == "plain.txt");
            CHECK(t->encrypt_path_for_symlink("/a/b") == "/a/b");
            CHECK(t->decrypt_path_from_symlink("/a/b") == "/a/b");
            CHECK(t->max_virtual_path_component_size(0) == 0);
            CHECK(t->max_virtual_path_component_size(255) == 255);
        }

        SUBCASE("LegacyNameTranslator round-trip, invalid names, symlinks, and max_virtual_path")
        {
            NameNormalizationFlags flags{};
            flags.long_name_threshold = 0;
            auto t = make_name_translator(flags, name_key);
            CHECK_FALSE(t->is_no_op());

            CHECK(t->encrypt_full_path("", nullptr) == "");
            CHECK(t->encrypt_full_path("/", nullptr) == ".");
            std::string enc = t->encrypt_full_path("/dir/file.txt", nullptr);
            auto parts = absl::StrSplit(enc, '/');
            std::vector<std::string> dec_parts;
            for (auto p : parts)
            {
                auto v = t->decrypt_path_component(p);
                REQUIRE(std::holds_alternative<std::string>(v));
                dec_parts.push_back(std::get<std::string>(v));
            }
            CHECK(dec_parts == std::vector<std::string>{"dir", "file.txt"});

            // Too-short base32 and tampered base32 return InvalidNameTag
            CHECK(std::holds_alternative<InvalidNameTag>(t->decrypt_path_component("AAAAAAAA")));
            std::string bad(32, 'A');
            CHECK(std::holds_alternative<InvalidNameTag>(t->decrypt_path_component(bad)));

            // Symlink round-trip and tamper rejection
            CHECK(t->encrypt_path_for_symlink("") == "");
            CHECK(t->decrypt_path_from_symlink("") == "");
            CHECK(t->encrypt_path_for_symlink("/") == ".");
            CHECK(t->decrypt_path_from_symlink(".") == "/");
            std::string sym_enc = t->encrypt_path_for_symlink("../target/sub");
            CHECK(t->decrypt_path_from_symlink(sym_enc) == "../target/sub");
            sym_enc[0] = (sym_enc[0] == 'A' ? 'B' : 'A');
            CHECK_THROWS_AS(t->decrypt_path_from_symlink(sym_enc), VerificationException);

            CHECK(t->max_virtual_path_component_size(0) == 0);
            CHECK(t->max_virtual_path_component_size(25) == 0);
            CHECK(t->max_virtual_path_component_size(255) == 143);
        }

        SUBCASE(
            "NewStyleNameTranslator threshold boundaries, symlink chunking, and underflow guard")
        {
            for (const std::string& suffix : {std::string(""), std::string(".long")})
            {
                const std::string expected_suffix = suffix.empty() ? "..." : suffix;
                NameNormalizationFlags flags{};
                flags.long_name_threshold = 10;
                flags.long_name_suffix = suffix;
                auto t = make_name_translator(flags, name_key);

                // threshold - 1 (9) and threshold (10) do not trigger LongNameTag
                for (size_t len : {size_t{9}, size_t{10}})
                {
                    std::string comp(len, 'a');
                    std::string out_last;
                    std::string enc = t->encrypt_full_path("/" + comp, &out_last);
                    CHECK(out_last.empty());
                    CHECK_FALSE(absl::EndsWith(enc, expected_suffix));
                    std::string_view last = NameTranslator::get_last_component(enc);
                    auto dec = t->decrypt_path_component(last);
                    REQUIRE(std::holds_alternative<std::string>(dec));
                    CHECK(std::get<std::string>(dec) == comp);
                }

                // threshold + 1 (11) triggers LongNameTag and sets out_encrypted_last_component
                {
                    std::string comp(11, 'b');
                    std::string out_last;
                    std::string enc = t->encrypt_full_path("/" + comp, &out_last);
                    CHECK_FALSE(out_last.empty());
                    CHECK(absl::EndsWith(enc, expected_suffix));
                    std::string_view last = NameTranslator::get_last_component(enc);
                    CHECK(std::holds_alternative<LongNameTag>(t->decrypt_path_component(last)));
                    auto dec = t->decrypt_path_component(out_last);
                    REQUIRE(std::holds_alternative<std::string>(dec));
                    CHECK(std::get<std::string>(dec) == comp);
                }

                // Multi-chunk symlink encryption/decryption (> 60 raw bytes) + tamper rejection
                std::string long_sym(150, 's');
                std::string sym_enc = t->encrypt_path_for_symlink(long_sym);
                std::vector<std::string_view> chunks
                    = absl::StrSplit(sym_enc, '/', absl::SkipEmpty());
                CHECK(chunks.size() == 3);    // (150 + 16) / 60 -> 3 chunks
                CHECK(t->decrypt_path_from_symlink(sym_enc) == long_sym);
                sym_enc[1] = (sym_enc[1] == 'A' ? 'B' : 'A');
                CHECK_THROWS_AS(t->decrypt_path_from_symlink(sym_enc), VerificationException);

                // Regression: small physical sizes must return 0 without unsigned underflow
                CHECK(t->max_virtual_path_component_size(0) == 0);
                CHECK(t->max_virtual_path_component_size(24) == 0);
                CHECK(t->max_virtual_path_component_size(25) == 0);
                CHECK(t->max_virtual_path_component_size(26) == 0);
                CHECK(t->max_virtual_path_component_size(255) == 65535);
            }
        }

        SUBCASE("PathNormalizingNameTranslator delegates with case-fold and NFC")
        {
            NameNormalizationFlags flags{};
            flags.should_case_fold = true;
            flags.should_normalize_nfc = true;
            flags.long_name_threshold = 20;
            flags.long_name_suffix = ".ll";
            auto t = make_name_translator(flags, name_key);
            CHECK(t->encrypt_full_path("/\xc3\x84/ß", nullptr)
                  == t->encrypt_full_path("/A\xcc\x88/SS", nullptr));
            CHECK(t->max_virtual_path_component_size(25) == 0);
            std::string sym = t->encrypt_path_for_symlink("Target");
            CHECK(t->decrypt_path_from_symlink(sym) == "Target");
        }
    }

    TEST_CASE("Lite DirectoryImpl::next skips foreign, invalid, and missing long-name entries")
    {
        testing::TempDir temp_dir("securefs_lite_readdir_");
        auto root = temp_dir.os_service();

        DecryptedSecurefsParams params;
        params.mutable_size_params()->set_block_size(4096);
        params.mutable_size_params()->set_iv_size(16);
        params.mutable_size_params()->set_max_padding_size(0);
        auto k = make_lite_test_key(9);
        std::string key_str(reinterpret_cast<const char*>(k.data()), k.size());
        params.mutable_lite_format_params()->set_content_key(key_str);
        params.mutable_lite_format_params()->set_padding_key(key_str);
        params.mutable_lite_format_params()->set_name_key(key_str);
        params.mutable_lite_format_params()->set_xattr_key(key_str);
        params.mutable_lite_format_params()->set_long_name_threshold(10);
        params.mutable_lite_format_params()->set_long_name_suffix(".ll");

        auto ops = make_lite_format_fuse_high_level_ops(root, params, MountOptions{});
        fuse_context ctx{};
        fuse_file_info info{};

        REQUIRE(ops->vcreate("/ok.txt", 0644, &info, &ctx) == 0);
        REQUIRE(ops->vrelease("/ok.txt", &info, &ctx) == 0);
        REQUIRE(ops->vcreate("/very_long_valid_filename.txt", 0644, &info, &ctx) == 0);
        REQUIRE(ops->vrelease("/very_long_valid_filename.txt", &info, &ctx) == 0);

        // Place foreign/invalid entries directly on the underlying directory:
        // 1) non-base32 foreign name (throws in base32_decode)
        // 2) short valid base32 <= kSIVSize (returns InvalidNameTag)
        // 3) 32-char valid base32 with wrong SIV (returns InvalidNameTag)
        // 4) unknown .ll entry not present in .long_names.db (LongNameTag lookup miss)
        // 5) dotfile (skipped by under_name[0] == '.')
        for (const char* junk : {"foreign_file.txt",
                                 "AAAAAAAA",
                                 "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                                 "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB.ll",
                                 ".ignored_dotfile"})
        {
            auto s = root->open_file_stream(junk, O_RDWR | O_CREAT | O_EXCL, 0644);
            s->close();
        }

        fuse_file_info dir_info{};
        REQUIRE(ops->vopendir("/", &dir_info, &ctx) == 0);
        std::vector<std::string> entries;
        auto filler
            = [&entries](const char* name, const fuse_stat*, fuse_off_t, FillDirFlags) -> int
        {
            entries.emplace_back(name);
            return 0;
        };
        REQUIRE(ops->vreaddir("/", filler, 0, &dir_info, ReaddirFlags::kNone, &ctx) == 0);
        REQUIRE(ops->vreleasedir("/", &dir_info, &ctx) == 0);

        std::sort(entries.begin(), entries.end());
        CHECK(entries
              == std::vector<std::string>{".", "..", "ok.txt", "very_long_valid_filename.txt"});
    }

    TEST_CASE("Lite change_long_name_suffix migrates files, nested long dirs, and lookup tables")
    {
        testing::TempDir temp_dir("securefs_lite_suffix_");
        auto root = temp_dir.os_service();

        DecryptedSecurefsParams params;
        params.mutable_size_params()->set_block_size(4096);
        params.mutable_size_params()->set_iv_size(16);
        params.mutable_size_params()->set_max_padding_size(0);
        auto k = make_lite_test_key(11);
        std::string key_str(reinterpret_cast<const char*>(k.data()), k.size());
        params.mutable_lite_format_params()->set_content_key(key_str);
        params.mutable_lite_format_params()->set_padding_key(key_str);
        params.mutable_lite_format_params()->set_name_key(key_str);
        params.mutable_lite_format_params()->set_xattr_key(key_str);
        params.mutable_lite_format_params()->set_long_name_threshold(10);
        params.mutable_lite_format_params()->set_long_name_suffix(".ll");

        fuse_context ctx{};
        auto write_file = [&](FuseHighLevelOps& ops, const char* path, std::string_view content)
        {
            fuse_file_info info{};
            REQUIRE(ops.vcreate(path, 0644, &info, &ctx) == 0);
            REQUIRE(ops.vwrite(path, content.data(), content.size(), 0, &info, &ctx)
                    == static_cast<int>(content.size()));
            REQUIRE(ops.vrelease(path, &info, &ctx) == 0);
        };
        auto read_file = [&](FuseHighLevelOps& ops, const char* path, size_t len)
        {
            fuse_file_info info{};
            info.flags = O_RDONLY;
            REQUIRE(ops.vopen(path, &info, &ctx) == 0);
            std::string out(len, '\0');
            REQUIRE(ops.vread(path, out.data(), out.size(), 0, &info, &ctx)
                    == static_cast<int>(len));
            REQUIRE(ops.vrelease(path, &info, &ctx) == 0);
            return out;
        };

        const char* p_short = "/short.txt";
        const char* p_long_root = "/this_is_a_long_root_file_name.txt";
        const char* p_long_dir = "/this_is_a_long_nested_directory_name";
        const char* p_long_nested
            = "/this_is_a_long_nested_directory_name/this_is_a_long_child_file_name.txt";
        const char* p_long_dir2
            = "/this_is_a_long_nested_directory_name/second_level_long_directory_name";
        const char* p_long_nested2 = "/this_is_a_long_nested_directory_name/"
                                     "second_level_long_directory_name/deep_long_child_file.txt";

        {
            auto ops = make_lite_format_fuse_high_level_ops(root, params, MountOptions{});
            write_file(*ops, p_short, "short-data");
            write_file(*ops, p_long_root, "long-root-data");
            REQUIRE(ops->vmkdir(p_long_dir, 0755, &ctx) == 0);
            write_file(*ops, p_long_nested, "long-nested-data");
            REQUIRE(ops->vmkdir(p_long_dir2, 0755, &ctx) == 0);
            write_file(*ops, p_long_nested2, "deep-nested-data");
        }

        change_long_name_suffix(temp_dir.path(), params, ".long");
        CHECK(params.lite_format_params().long_name_suffix() == ".long");

        // Verify no .ll entries remain on disk or in .long_names.db, and .long entries exist
        int old_suffix_count = 0;
        int new_suffix_count = 0;
        root->recursive_traverse(".",
                                 [&](const std::string& dir, const std::string& name, int)
                                 {
                                     if (absl::EndsWith(name, ".ll"))
                                         ++old_suffix_count;
                                     if (absl::EndsWith(name, ".long"))
                                         ++new_suffix_count;
                                     if (name == kLongNameTableFileName)
                                     {
                                         LongNameLookupTable tbl(
                                             root->norm_path_narrowed(absl::StrCat(dir, "/", name)),
                                             true);
                                         LockGuard<LongNameLookupTable> lg(tbl);
                                         for (const auto& h : tbl.list_hashes())
                                         {
                                             CHECK_FALSE(absl::EndsWith(h, ".ll"));
                                             CHECK(absl::EndsWith(h, ".long"));
                                         }
                                     }
                                 });
        CHECK(old_suffix_count == 0);
        CHECK(new_suffix_count == 5);

        auto reopened = make_lite_format_fuse_high_level_ops(root, params, MountOptions{});
        CHECK(read_file(*reopened, p_short, 10) == "short-data");
        CHECK(read_file(*reopened, p_long_root, 14) == "long-root-data");
        CHECK(read_file(*reopened, p_long_nested, 16) == "long-nested-data");
        CHECK(read_file(*reopened, p_long_nested2, 16) == "deep-nested-data");
    }

    TEST_CASE("Lite vrmdir verifies emptiness before deleting .long_names.db")
    {
        testing::TempDir temp_dir("securefs_lite_vrmdir_");
        auto root = temp_dir.os_service();

        DecryptedSecurefsParams params;
        params.mutable_size_params()->set_block_size(4096);
        params.mutable_size_params()->set_iv_size(16);
        params.mutable_size_params()->set_max_padding_size(0);
        auto k = make_lite_test_key(13);
        std::string key_str(reinterpret_cast<const char*>(k.data()), k.size());
        params.mutable_lite_format_params()->set_content_key(key_str);
        params.mutable_lite_format_params()->set_padding_key(key_str);
        params.mutable_lite_format_params()->set_name_key(key_str);
        params.mutable_lite_format_params()->set_xattr_key(key_str);
        params.mutable_lite_format_params()->set_long_name_threshold(10);
        params.mutable_lite_format_params()->set_long_name_suffix(".ll");

        auto ops = make_lite_format_fuse_high_level_ops(root, params, MountOptions{});
        fuse_context ctx{};

        auto expect_errno = [&](auto&& fn, int expected_errno)
        {
            try
            {
                fn();
                FAIL("Expected ExceptionBase with errno " << expected_errno);
            }
            catch (const ExceptionBase& ex)
            {
                CHECK(ex.error_number() == expected_errno);
            }
        };

        auto list_dir = [&](const char* path)
        {
            fuse_file_info dinfo{};
            REQUIRE(ops->vopendir(path, &dinfo, &ctx) == 0);
            std::vector<std::string> names;
            auto filler
                = [&names](const char* name, const fuse_stat*, fuse_off_t, FillDirFlags) -> int
            {
                names.emplace_back(name);
                return 0;
            };
            REQUIRE(ops->vreaddir(path, filler, 0, &dinfo, ReaddirFlags::kNone, &ctx) == 0);
            REQUIRE(ops->vreleasedir(path, &dinfo, &ctx) == 0);
            std::sort(names.begin(), names.end());
            return names;
        };

        auto count_long_name_tables = [&]()
        {
            int count = 0;
            root->recursive_traverse(".",
                                     [&](const std::string&, const std::string& name, int)
                                     {
                                         if (name == kLongNameTableFileName)
                                             ++count;
                                     });
            return count;
        };

        // 1. Short-named directory containing a long-named file (so .long_names.db exists inside)
        REQUIRE(ops->vmkdir("/shortdir", 0755, &ctx) == 0);
        const char* child_long = "/shortdir/very_long_child_filename_inside_dir.txt";
        {
            fuse_file_info info{};
            REQUIRE(ops->vcreate(child_long, 0644, &info, &ctx) == 0);
            REQUIRE(ops->vwrite(child_long, "keep-child", 10, 0, &info, &ctx) == 10);
            REQUIRE(ops->vrelease(child_long, &info, &ctx) == 0);
        }
        REQUIRE(count_long_name_tables() == 1);

        expect_errno([&] { ops->vrmdir("/shortdir", &ctx); }, ENOTEMPTY);
        CHECK(count_long_name_tables() == 1);
        CHECK(list_dir("/shortdir")
              == std::vector<std::string>{".", "..", "very_long_child_filename_inside_dir.txt"});
        {
            fuse_file_info info{};
            info.flags = O_RDONLY;
            REQUIRE(ops->vopen(child_long, &info, &ctx) == 0);
            char buf[10]{};
            CHECK(ops->vread(child_long, buf, sizeof(buf), 0, &info, &ctx) == 10);
            CHECK(std::string_view(buf, 10) == "keep-child");
            REQUIRE(ops->vrelease(child_long, &info, &ctx) == 0);
        }

        // 2. Non-empty long-named directory: vrmdir fails with ENOTEMPTY and preserves parent
        // .long_names.db mapping for the directory itself
        const char* long_dir = "/this_is_a_very_long_directory_name";
        const char* long_dir_child
            = "/this_is_a_very_long_directory_name/another_very_long_child_name.txt";
        REQUIRE(ops->vmkdir(long_dir, 0755, &ctx) == 0);
        {
            fuse_file_info info{};
            REQUIRE(ops->vcreate(long_dir_child, 0644, &info, &ctx) == 0);
            REQUIRE(ops->vrelease(long_dir_child, &info, &ctx) == 0);
        }
        REQUIRE(count_long_name_tables() == 3);
        expect_errno([&] { ops->vrmdir(long_dir, &ctx); }, ENOTEMPTY);
        CHECK(count_long_name_tables() == 3);
        CHECK(list_dir(long_dir)
              == std::vector<std::string>{".", "..", "another_very_long_child_name.txt"});
        {
            auto root_entries = list_dir("/");
            CHECK(std::find(root_entries.begin(),
                            root_entries.end(),
                            "this_is_a_very_long_directory_name")
                  != root_entries.end());
        }

        // 3. Regular file fails with ENOTDIR (and stays intact), missing path fails with ENOENT
        {
            fuse_file_info info{};
            REQUIRE(ops->vcreate("/regular.txt", 0644, &info, &ctx) == 0);
            REQUIRE(ops->vwrite("/regular.txt", "abc", 3, 0, &info, &ctx) == 3);
            REQUIRE(ops->vrelease("/regular.txt", &info, &ctx) == 0);
        }
        expect_errno([&] { ops->vrmdir("/regular.txt", &ctx); }, ENOTDIR);
        fuse_stat st{};
        CHECK(ops->vgetattr("/regular.txt", &st, nullptr, &ctx) == 0);
        expect_errno([&] { ops->vrmdir("/missing_dir", &ctx); }, ENOENT);

        // 4. Empty directory that still has .long_names.db inside succeeds cleanly
        REQUIRE(ops->vunlink(child_long, &ctx) == 0);
        CHECK(ops->vrmdir("/shortdir", &ctx) == 0);
        CHECK(ops->vgetattr("/shortdir", &st, nullptr, &ctx) == -ENOENT);
        CHECK(count_long_name_tables() == 2);

        REQUIRE(ops->vunlink(long_dir_child, &ctx) == 0);
        CHECK(ops->vrmdir(long_dir, &ctx) == 0);
        CHECK(ops->vgetattr(long_dir, &st, nullptr, &ctx) == -ENOENT);
        CHECK(count_long_name_tables() == 1);

        // 5. Symlink (including symlink to an empty directory containing .long_names.db) fails
        // with ENOTDIR and does not delete target directory or its .long_names.db
        if (!is_windows())
        {
            REQUIRE(ops->vmkdir("/target_empty", 0755, &ctx) == 0);
            std::string enc_target_empty;
            {
                auto trav = root->create_traverser(".");
                std::string entry_name;
                fuse_stat entry_st{};
                while (trav->next(&entry_name, nullptr))
                {
                    if (entry_name != "." && entry_name != ".." && root->stat(entry_name, &entry_st)
                        && (entry_st.st_mode & S_IFMT) == S_IFDIR)
                    {
                        enc_target_empty = entry_name;
                        break;
                    }
                }
            }
            REQUIRE(!enc_target_empty.empty());

            const char* target_long_file = "/target_empty/very_long_file_to_seed_long_names_db.txt";
            {
                fuse_file_info info{};
                REQUIRE(ops->vcreate(target_long_file, 0644, &info, &ctx) == 0);
                REQUIRE(ops->vrelease(target_long_file, &info, &ctx) == 0);
            }
            REQUIRE(ops->vunlink(target_long_file, &ctx) == 0);
            REQUIRE(count_long_name_tables() == 2);

            REQUIRE(ops->vsymlink("target_empty", "/vlink_to_target", &ctx) == 0);
            expect_errno([&] { ops->vrmdir("/vlink_to_target", &ctx); }, ENOTDIR);
            CHECK(ops->vgetattr("/vlink_to_target", &st, nullptr, &ctx) == 0);
            CHECK((st.st_mode & S_IFMT) == S_IFLNK);
            CHECK(count_long_name_tables() == 2);

            std::string enc_link_name;
            {
                auto trav = root->create_traverser(".");
                std::string entry_name;
                fuse_stat entry_st{};
                while (trav->next(&entry_name, nullptr))
                {
                    if (entry_name != "." && entry_name != ".." && root->stat(entry_name, &entry_st)
                        && (entry_st.st_mode & S_IFMT) == S_IFLNK)
                    {
                        enc_link_name = entry_name;
                        break;
                    }
                }
            }
            REQUIRE(!enc_link_name.empty());
            root->remove_file(enc_link_name);
            root->symlink(enc_target_empty, enc_link_name);

            expect_errno([&] { ops->vrmdir("/vlink_to_target", &ctx); }, ENOTDIR);
            CHECK(count_long_name_tables() == 2);
            CHECK(ops->vgetattr("/target_empty", &st, nullptr, &ctx) == 0);
            CHECK((st.st_mode & S_IFMT) == S_IFDIR);
            CHECK(root->stat(enc_link_name, &st));
            CHECK((st.st_mode & S_IFMT) == S_IFLNK);

            REQUIRE(ops->vunlink("/vlink_to_target", &ctx) == 0);
            CHECK(ops->vrmdir("/target_empty", &ctx) == 0);
            CHECK(count_long_name_tables() == 1);
        }
    }

    TEST_CASE("Lite vreadlink errors and plain-text-names vrmdir preserves user .long_names.db")
    {
        auto make_params = []()
        {
            DecryptedSecurefsParams params;
            params.mutable_size_params()->set_block_size(4096);
            params.mutable_size_params()->set_iv_size(16);
            params.mutable_size_params()->set_max_padding_size(0);
            auto k = make_lite_test_key(19);
            std::string key_str(reinterpret_cast<const char*>(k.data()), k.size());
            params.mutable_lite_format_params()->set_content_key(key_str);
            params.mutable_lite_format_params()->set_padding_key(key_str);
            params.mutable_lite_format_params()->set_name_key(key_str);
            params.mutable_lite_format_params()->set_xattr_key(key_str);
            return params;
        };

        auto expect_errno = [](auto&& fn, int expected_errno)
        {
            try
            {
                int rc = fn();
                REQUIRE(rc < 0);
                CHECK(-rc == expected_errno);
            }
            catch (const ExceptionBase& ex)
            {
                CHECK(ex.error_number() == expected_errno);
            }
        };

        SUBCASE("vreadlink on regular file fails with EINVAL and missing path fails with ENOENT")
        {
            testing::TempDir temp_dir("securefs_lite_vreadlink_");
            auto root = temp_dir.os_service();
            auto ops = make_lite_format_fuse_high_level_ops(root, make_params(), MountOptions{});
            fuse_context ctx{};

            {
                fuse_file_info info{};
                REQUIRE(ops->vcreate("/regular.txt", 0644, &info, &ctx) == 0);
                REQUIRE(ops->vwrite("/regular.txt", "hello", 5, 0, &info, &ctx) == 5);
                REQUIRE(ops->vrelease("/regular.txt", &info, &ctx) == 0);
            }

            char buf[64]{};
            expect_errno([&] { return ops->vreadlink("/regular.txt", buf, sizeof(buf), &ctx); },
                         EINVAL);
            expect_errno([&] { return ops->vreadlink("/does_not_exist", buf, sizeof(buf), &ctx); },
                         ENOENT);
        }

        SUBCASE("plain-text-names vrmdir preserves user .long_names.db and vreadlink works")
        {
            testing::TempDir temp_dir("securefs_lite_ptn_vrmdir_");
            auto root = temp_dir.os_service();
            MountOptions opts;
            opts.set_plain_text_names(true);
            auto ops = make_lite_format_fuse_high_level_ops(root, make_params(), opts);
            fuse_context ctx{};

            REQUIRE(ops->vmkdir("/userdir", 0755, &ctx) == 0);
            const std::string user_db_path = absl::StrCat("/userdir/", kLongNameTableFileName);
            {
                fuse_file_info info{};
                REQUIRE(ops->vcreate(user_db_path.c_str(), 0644, &info, &ctx) == 0);
                REQUIRE(ops->vwrite(user_db_path.c_str(), "user-owned-db", 13, 0, &info, &ctx)
                        == 13);
                REQUIRE(ops->vrelease(user_db_path.c_str(), &info, &ctx) == 0);
            }

            expect_errno([&] { return ops->vrmdir("/userdir", &ctx); }, ENOTEMPTY);

            // User-owned .long_names.db file and contents must remain intact
            {
                fuse_file_info info{};
                info.flags = O_RDONLY;
                REQUIRE(ops->vopen(user_db_path.c_str(), &info, &ctx) == 0);
                char read_buf[16]{};
                CHECK(ops->vread(user_db_path.c_str(), read_buf, sizeof(read_buf), 0, &info, &ctx)
                      == 13);
                CHECK(std::string_view(read_buf, 13) == "user-owned-db");
                REQUIRE(ops->vrelease(user_db_path.c_str(), &info, &ctx) == 0);
            }

            if (!is_windows())
            {
                REQUIRE(ops->vsymlink("plain/target", "/plain_link", &ctx) == 0);
                char link_buf[64]{};
                REQUIRE(ops->vreadlink("/plain_link", link_buf, sizeof(link_buf), &ctx) == 0);
                CHECK(std::string_view(link_buf) == "plain/target");
                REQUIRE(ops->vunlink("/plain_link", &ctx) == 0);
            }

            REQUIRE(ops->vunlink(user_db_path.c_str(), &ctx) == 0);
            CHECK(ops->vrmdir("/userdir", &ctx) == 0);
        }
    }

    TEST_CASE("Lite symlink short-component validation, invalid decrypted filenames, and "
              "vreadlink truncation")
    {
        const key_type raw_key = make_lite_test_key(23);
        const auto name_key = StrongType<key_type, tNameMasterKey>(raw_key);

        auto encrypt_raw_component = [&](std::string_view plaintext)
        {
            AES_SIV siv(raw_key.data(), raw_key.size());
            std::vector<byte> buf(plaintext.size() + AES_SIV::IV_SIZE);
            siv.encrypt_and_authenticate(plaintext.data(),
                                         plaintext.size(),
                                         nullptr,
                                         0,
                                         buf.data() + AES_SIV::IV_SIZE,
                                         buf.data());
            std::string encoded;
            base32_encode(buf.data(), buf.size(), encoded);
            return encoded;
        };

        auto expect_invalid_filename = [](auto&& fn)
        {
            try
            {
                (void)fn();
                FAIL("Expected VerificationException (EINVAL)");
            }
            catch (const VerificationException& ex)
            {
                CHECK(ex.error_number() == EINVAL);
            }
        };

        SUBCASE("Short symlink components (<= kSIVSize) fail closed in Legacy and NewStyle")
        {
            // "AAAA" decodes to 2 bytes; 26 'A's is canonical base32 for 16 zero bytes (==
            // kSIVSize)
            const std::string two_bytes_b32 = "AAAA";
            const std::string sixteen_bytes_b32(26, 'A');
            {
                std::string dec;
                base32_decode(two_bytes_b32.data(), two_bytes_b32.size(), dec);
                REQUIRE(dec.size() == 2);
                base32_decode(sixteen_bytes_b32.data(), sixteen_bytes_b32.size(), dec);
                REQUIRE(dec.size() == AES_SIV::IV_SIZE);
            }

            // LegacyNameTranslator
            {
                NameNormalizationFlags flags{};
                flags.long_name_threshold = 0;
                auto legacy = make_name_translator(flags, name_key);
                const std::string valid_part = legacy->encrypt_path_for_symlink("ok");

                expect_invalid_filename(
                    [&] { return legacy->decrypt_path_from_symlink(two_bytes_b32); });
                expect_invalid_filename(
                    [&] { return legacy->decrypt_path_from_symlink(sixteen_bytes_b32); });
                expect_invalid_filename(
                    [&]
                    {
                        return legacy->decrypt_path_from_symlink(valid_part + "/" + two_bytes_b32);
                    });
                expect_invalid_filename(
                    [&]
                    {
                        return legacy->decrypt_path_from_symlink(sixteen_bytes_b32 + "/"
                                                                 + valid_part);
                    });

                // Component decoding to >= 2032 bytes fails with ENAMETOOLONG (2035 bytes = 3256
                // base32 chars)
                const std::string huge_b32(3256, 'A');
                try
                {
                    (void)legacy->decrypt_path_from_symlink(huge_b32);
                    FAIL("Expected VFSException(ENAMETOOLONG)");
                }
                catch (const VFSException& ex)
                {
                    CHECK(ex.error_number() == ENAMETOOLONG);
                }
            }

            // NewStyleNameTranslator
            {
                NameNormalizationFlags flags{};
                flags.long_name_threshold = 128;
                flags.long_name_suffix = ".ll";
                auto modern = make_name_translator(flags, name_key);

                expect_invalid_filename(
                    [&] { return modern->decrypt_path_from_symlink(two_bytes_b32); });
                expect_invalid_filename(
                    [&] { return modern->decrypt_path_from_symlink("/" + two_bytes_b32); });
                expect_invalid_filename(
                    [&] { return modern->decrypt_path_from_symlink(sixteen_bytes_b32); });
                expect_invalid_filename(
                    [&] { return modern->decrypt_path_from_symlink("/" + sixteen_bytes_b32); });
                expect_invalid_filename([&] { return modern->decrypt_path_from_symlink("/"); });
                expect_invalid_filename([&] { return modern->decrypt_path_from_symlink("///"); });
            }
        }

        SUBCASE("Validly encrypted invalid filename components return InvalidNameTag")
        {
            const std::vector<std::string> invalid_names = {
                "a/b",
                "..",
                ".",
                std::string("a\0b", 3),
                "/leading",
                "trailing/",
                std::string("\0", 1),
            };

            NameNormalizationFlags legacy_flags{};
            legacy_flags.long_name_threshold = 0;
            auto legacy = make_name_translator(legacy_flags, name_key);

            NameNormalizationFlags modern_flags{};
            modern_flags.long_name_threshold = 128;
            modern_flags.long_name_suffix = ".ll";
            auto modern = make_name_translator(modern_flags, name_key);

            for (const auto& plain : invalid_names)
            {
                const std::string enc = encrypt_raw_component(plain);
                CHECK(std::holds_alternative<InvalidNameTag>(legacy->decrypt_path_component(enc)));
                CHECK(std::holds_alternative<InvalidNameTag>(modern->decrypt_path_component(enc)));
            }

            // Valid component still decrypts normally
            const std::string valid_enc = encrypt_raw_component("normal_file.txt");
            auto dec_legacy = legacy->decrypt_path_component(valid_enc);
            REQUIRE(std::holds_alternative<std::string>(dec_legacy));
            CHECK(std::get<std::string>(dec_legacy) == "normal_file.txt");
            auto dec_modern = modern->decrypt_path_component(valid_enc);
            REQUIRE(std::holds_alternative<std::string>(dec_modern));
            CHECK(std::get<std::string>(dec_modern) == "normal_file.txt");

            // End-to-end vreaddir skips planted backing files decrypting to invalid components
            testing::TempDir temp_dir("securefs_lite_invalid_names_");
            auto root = temp_dir.os_service();
            DecryptedSecurefsParams params;
            params.mutable_size_params()->set_block_size(4096);
            params.mutable_size_params()->set_iv_size(16);
            params.mutable_size_params()->set_max_padding_size(0);
            std::string key_str(reinterpret_cast<const char*>(raw_key.data()), raw_key.size());
            params.mutable_lite_format_params()->set_content_key(key_str);
            params.mutable_lite_format_params()->set_padding_key(key_str);
            params.mutable_lite_format_params()->set_name_key(key_str);
            params.mutable_lite_format_params()->set_xattr_key(key_str);
            params.mutable_lite_format_params()->set_long_name_threshold(128);
            params.mutable_lite_format_params()->set_long_name_suffix(".ll");

            auto ops = make_lite_format_fuse_high_level_ops(root, params, MountOptions{});
            fuse_context ctx{};
            {
                fuse_file_info finfo{};
                REQUIRE(ops->vcreate("/good.txt", 0644, &finfo, &ctx) == 0);
                REQUIRE(ops->vrelease("/good.txt", &finfo, &ctx) == 0);
            }
            for (const auto& plain : invalid_names)
            {
                root->open_file_stream(encrypt_raw_component(plain), O_WRONLY | O_CREAT, 0644)
                    ->close();
            }

            fuse_file_info dinfo{};
            REQUIRE(ops->vopendir("/", &dinfo, &ctx) == 0);
            std::vector<std::string> entries;
            auto filler
                = [&entries](const char* name, const fuse_stat*, fuse_off_t, FillDirFlags) -> int
            {
                entries.emplace_back(name);
                return 0;
            };
            REQUIRE(ops->vreaddir("/", filler, 0, &dinfo, ReaddirFlags::kNone, &ctx) == 0);
            REQUIRE(ops->vreleasedir("/", &dinfo, &ctx) == 0);
            std::sort(entries.begin(), entries.end());
            CHECK(entries == std::vector<std::string>{".", "..", "good.txt"});
        }

        SUBCASE("readlink_bounded enforces exact kMaxSymlinkTargetSize boundary and fails closed")
        {
            auto make_fake_readlink = [](const std::string& target)
            {
                return [&target](char* out, size_t len) -> ssize_t
                {
                    const size_t n = std::min(target.size(), len);
                    if (n > 0)
                    {
                        memcpy(out, target.data(), n);
                    }
                    return static_cast<ssize_t>(n);
                };
            };

            // Lengths up to and including exact kMaxSymlinkTargetSize succeed
            for (size_t len : {size_t{0},
                               size_t{1},
                               size_t{4095},
                               size_t{4096},
                               size_t{4097},
                               kMaxSymlinkTargetSize - 1,
                               kMaxSymlinkTargetSize})
            {
                CAPTURE(len);
                std::string target(len, '\0');
                for (size_t i = 0; i < len; ++i)
                {
                    target[i] = static_cast<char>('a' + (i % 26));
                }
                auto res = readlink_bounded(make_fake_readlink(target));
                REQUIRE(res.has_value());
                CHECK(*res == target);
            }

            // Lengths exceeding kMaxSymlinkTargetSize fail closed with std::nullopt
            for (size_t len : {kMaxSymlinkTargetSize + 1, kMaxSymlinkTargetSize + 4096})
            {
                CAPTURE(len);
                const std::string target(len, 'x');
                CHECK_FALSE(readlink_bounded(make_fake_readlink(target)).has_value());
            }

            // Custom small cap and negative return value
            CHECK(readlink_bounded(make_fake_readlink(""), 0) == std::optional<std::string>(""));
            CHECK_FALSE(readlink_bounded(make_fake_readlink("a"), 0).has_value());
            CHECK_FALSE(readlink_bounded([](char*, size_t) -> ssize_t { return -1; }).has_value());
            CHECK_THROWS_AS(
                readlink_bounded(make_fake_readlink("a"), std::numeric_limits<size_t>::max()),
                InvalidArgumentException);
        }

        SUBCASE("vreadlink end-to-end with tampered short backing symlink fails closed")
        {
            if (!is_windows())
            {
                for (unsigned threshold : {0u, 128u})
                {
                    CAPTURE(threshold);
                    testing::TempDir temp_dir("securefs_lite_bad_symlink_");
                    auto root = temp_dir.os_service();

                    DecryptedSecurefsParams params;
                    params.mutable_size_params()->set_block_size(4096);
                    params.mutable_size_params()->set_iv_size(16);
                    params.mutable_size_params()->set_max_padding_size(0);
                    std::string key_str(reinterpret_cast<const char*>(raw_key.data()),
                                        raw_key.size());
                    params.mutable_lite_format_params()->set_content_key(key_str);
                    params.mutable_lite_format_params()->set_padding_key(key_str);
                    params.mutable_lite_format_params()->set_name_key(key_str);
                    params.mutable_lite_format_params()->set_xattr_key(key_str);
                    params.mutable_lite_format_params()->set_long_name_threshold(threshold);
                    params.mutable_lite_format_params()->set_long_name_suffix(".ll");

                    auto ops = make_lite_format_fuse_high_level_ops(root, params, MountOptions{});
                    fuse_context ctx{};

                    // Plant a tampered backing symlink decoding to 2 bytes ("AAAA")
                    const std::string enc_name = encrypt_raw_component("badlink");
                    root->symlink("AAAA", enc_name);
                    char buf[64]{};
                    expect_invalid_filename(
                        [&] { return ops->vreadlink("/badlink", buf, sizeof(buf), &ctx); });

                    // Plant a tampered backing symlink decoding to exact 16 bytes
                    const std::string enc_name16 = encrypt_raw_component("badlink16");
                    root->symlink(std::string(26, 'A'), enc_name16);
                    expect_invalid_filename(
                        [&] { return ops->vreadlink("/badlink16", buf, sizeof(buf), &ctx); });

                    // Legitimate multi-component symlink succeeds
                    const std::string valid_target = std::string(40, 'a') + "/"
                        + std::string(40, 'b') + "/" + std::string(40, 'c');
                    REQUIRE(ops->vsymlink(valid_target.c_str(), "/goodlink", &ctx) == 0);
                    std::string out(256, '\0');
                    REQUIRE(ops->vreadlink("/goodlink", out.data(), out.size(), &ctx) == 0);
                    CHECK(std::string_view(out.c_str()) == valid_target);
                }
            }
        }
    }

    TEST_CASE("Lite .long_names.db lookup authentication, corrupt DB non-deadlock, and "
              "adversarial schema handling")
    {
        const key_type raw_key = make_lite_test_key(29);
        const auto name_key = StrongType<key_type, tNameMasterKey>(raw_key);

        auto make_params = [&](unsigned threshold = 10)
        {
            DecryptedSecurefsParams params;
            params.mutable_size_params()->set_block_size(4096);
            params.mutable_size_params()->set_iv_size(16);
            params.mutable_size_params()->set_max_padding_size(0);
            std::string key_str(reinterpret_cast<const char*>(raw_key.data()), raw_key.size());
            params.mutable_lite_format_params()->set_content_key(key_str);
            params.mutable_lite_format_params()->set_padding_key(key_str);
            params.mutable_lite_format_params()->set_name_key(key_str);
            params.mutable_lite_format_params()->set_xattr_key(key_str);
            params.mutable_lite_format_params()->set_long_name_threshold(threshold);
            params.mutable_lite_format_params()->set_long_name_suffix(".ll");
            return params;
        };

        auto list_dir = [](FuseHighLevelOpsBase& ops, const char* path)
        {
            fuse_context ctx{};
            fuse_file_info dinfo{};
            REQUIRE(ops.vopendir(path, &dinfo, &ctx) == 0);
            std::vector<std::string> names;
            auto filler
                = [&names](const char* name, const fuse_stat*, fuse_off_t, FillDirFlags) -> int
            {
                names.emplace_back(name);
                return 0;
            };
            REQUIRE(ops.vreaddir(path, filler, 0, &dinfo, ReaddirFlags::kNone, &ctx) == 0);
            REQUIRE(ops.vreleasedir(path, &dinfo, &ctx) == 0);
            std::sort(names.begin(), names.end());
            return names;
        };

        SUBCASE("NameTranslator::verify_long_name_mapping fails closed by default and verifies "
                "NewStyle + PathNormalizing")
        {
            {
                NameNormalizationFlags flags{};
                flags.no_op = true;
                auto noop = make_name_translator(flags, name_key);
                CHECK_FALSE(noop->verify_long_name_mapping("anything.ll", "long_filename_12345"));
            }
            {
                NameNormalizationFlags flags{};
                flags.long_name_threshold = 0;
                auto legacy = make_name_translator(flags, name_key);
                CHECK_FALSE(legacy->verify_long_name_mapping("anything.ll", "long_filename_12345"));
            }
            {
                NameNormalizationFlags flags{};
                flags.long_name_threshold = 10;
                flags.long_name_suffix = ".ll";
                auto modern = make_name_translator(flags, name_key);

                std::string enc_last;
                const std::string long_name = "this_name_is_longer_than_ten";
                const std::string enc_path = modern->encrypt_full_path("/" + long_name, &enc_last);
                const std::string_view physical = NameTranslator::get_last_component(enc_path);

                CHECK(modern->verify_long_name_mapping(physical, long_name));
                CHECK_FALSE(modern->verify_long_name_mapping(physical, "different_long_filename"));
                CHECK_FALSE(modern->verify_long_name_mapping(physical, "short"));
                CHECK_FALSE(modern->verify_long_name_mapping(physical, "exact_ten!"));
                CHECK_FALSE(modern->verify_long_name_mapping("wrong_hash.ll", long_name));
            }
            {
                NameNormalizationFlags flags{};
                flags.should_case_fold = true;
                flags.should_normalize_nfc = true;
                flags.long_name_threshold = 10;
                flags.long_name_suffix = ".ll";
                auto norm = make_name_translator(flags, name_key);

                std::string enc_last;
                const std::string enc_path
                    = norm->encrypt_full_path("/Long_A\xcc\x88_File_Name", &enc_last);
                const std::string_view physical = NameTranslator::get_last_component(enc_path);
                auto dec = norm->decrypt_path_component(enc_last);
                REQUIRE(std::holds_alternative<std::string>(dec));
                CHECK(norm->verify_long_name_mapping(physical, std::get<std::string>(dec)));
                CHECK_FALSE(norm->verify_long_name_mapping(physical, "unmatched_long_name"));
            }
        }

        SUBCASE("Corrupt .long_names.db with >= 2 .ll entries completes vreaddir without deadlock")
        {
            testing::TempDir temp_dir("securefs_lite_corrupt_ldb_");
            auto root = temp_dir.os_service();
            auto ops = make_lite_format_fuse_high_level_ops(root, make_params(10), MountOptions{});
            fuse_context ctx{};

            for (const char* path : {"/short.txt",
                                     "/first_very_long_filename_alpha.txt",
                                     "/second_very_long_filename_beta.txt"})
            {
                fuse_file_info finfo{};
                REQUIRE(ops->vcreate(path, 0644, &finfo, &ctx) == 0);
                REQUIRE(ops->vrelease(path, &finfo, &ctx) == 0);
            }

            // Overwrite .long_names.db with corrupt non-SQLite bytes
            {
                auto s = root->open_file_stream(
                    std::string(kLongNameTableFileName), O_WRONLY | O_TRUNC, 0644);
                const char garbage[] = "corrupt non-sqlite header bytes!!!";
                s->write(garbage, 0, sizeof(garbage));
                s->flush();
            }

            CHECK(list_dir(*ops, "/") == std::vector<std::string>{".", "..", "short.txt"});
        }

        SUBCASE("Adversarial view replacing encrypted_mappings is skipped cleanly in vreaddir")
        {
            testing::TempDir temp_dir("securefs_lite_view_ldb_");
            auto root = temp_dir.os_service();
            auto ops = make_lite_format_fuse_high_level_ops(root, make_params(10), MountOptions{});
            fuse_context ctx{};

            for (const char* path : {"/short.txt", "/very_long_filename_target.txt"})
            {
                fuse_file_info finfo{};
                REQUIRE(ops->vcreate(path, 0644, &finfo, &ctx) == 0);
                REQUIRE(ops->vrelease(path, &finfo, &ctx) == 0);
            }

            // Replace .long_names.db with a recursive CTE view
            const std::string db_path = root->norm_path_narrowed(kLongNameTableFileName);
            root->remove_file(std::string(kLongNameTableFileName));
            sqlite3* raw = nullptr;
            REQUIRE(sqlite3_open_v2(
                        db_path.c_str(), &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr)
                    == SQLITE_OK);
            REQUIRE(sqlite3_exec(
                        raw,
                        "CREATE VIEW encrypted_mappings(keyed_hash, encrypted_name) AS "
                        "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < "
                        "100000) SELECT 'k', 'v' FROM c;",
                        nullptr,
                        nullptr,
                        nullptr)
                    == SQLITE_OK);
            REQUIRE(sqlite3_close(raw) == SQLITE_OK);

            CHECK(list_dir(*ops, "/") == std::vector<std::string>{".", "..", "short.txt"});
        }

        SUBCASE("Forged .long_names.db rows (hash mismatch, short name, oversized) are rejected")
        {
            testing::TempDir temp_dir("securefs_lite_forged_ldb_");
            auto root = temp_dir.os_service();
            auto ops = make_lite_format_fuse_high_level_ops(root, make_params(10), MountOptions{});
            fuse_context ctx{};

            const char* long_a = "/long_filename_alpha_one.txt";
            const char* long_b = "/long_filename_beta_two.txt";
            const char* long_c = "/long_filename_gamma_three.txt";
            const char* long_ok = "/long_filename_valid_four.txt";
            for (const char* path : {"/short.txt", long_a, long_b, long_c, long_ok})
            {
                fuse_file_info finfo{};
                REQUIRE(ops->vcreate(path, 0644, &finfo, &ctx) == 0);
                REQUIRE(ops->vrelease(path, &finfo, &ctx) == 0);
            }

            NameNormalizationFlags flags{};
            flags.long_name_threshold = 10;
            flags.long_name_suffix = ".ll";
            auto trans = make_name_translator(flags, name_key);

            std::string enc_a, enc_b, enc_c;
            const std::string phys_a = std::string(
                NameTranslator::get_last_component(trans->encrypt_full_path(long_a, &enc_a)));
            const std::string phys_b = std::string(
                NameTranslator::get_last_component(trans->encrypt_full_path(long_b, &enc_b)));
            const std::string phys_c = std::string(
                NameTranslator::get_last_component(trans->encrypt_full_path(long_c, &enc_c)));
            const std::string enc_short = std::string(NameTranslator::get_last_component(
                trans->encrypt_full_path("/short.txt", nullptr)));

            // Tamper .long_names.db directly:
            // 1. phys_a -> enc_b (valid encrypted long name, but hash mismatch for phys_a)
            // 2. phys_b -> enc_short (valid encrypted short name <= threshold_)
            // 3. phys_c -> oversized (> 65536 bytes)
            const std::string db_path = root->norm_path_narrowed(kLongNameTableFileName);
            sqlite3* raw = nullptr;
            REQUIRE(sqlite3_open_v2(db_path.c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr)
                    == SQLITE_OK);
            auto update_raw = [&](const std::string& hash, const std::string& val)
            {
                sqlite3_stmt* stmt = nullptr;
                REQUIRE(
                    sqlite3_prepare_v2(
                        raw,
                        "UPDATE encrypted_mappings SET encrypted_name = ? WHERE keyed_hash = ?;",
                        -1,
                        &stmt,
                        nullptr)
                    == SQLITE_OK);
                REQUIRE(sqlite3_bind_text(
                            stmt, 1, val.data(), static_cast<int>(val.size()), SQLITE_TRANSIENT)
                        == SQLITE_OK);
                REQUIRE(sqlite3_bind_text(
                            stmt, 2, hash.data(), static_cast<int>(hash.size()), SQLITE_TRANSIENT)
                        == SQLITE_OK);
                REQUIRE(sqlite3_step(stmt) == SQLITE_DONE);
                sqlite3_finalize(stmt);
            };
            update_raw(phys_a, enc_b);
            update_raw(phys_b, enc_short);
            update_raw(phys_c, std::string(65537, 'A'));
            REQUIRE(sqlite3_close(raw) == SQLITE_OK);

            // Only the legitimate short file and un-tampered long_ok survive vreaddir
            CHECK(list_dir(*ops, "/")
                  == std::vector<std::string>{
                      ".", "..", "long_filename_valid_four.txt", "short.txt"});
        }

        SUBCASE("Legitimate long-name create, readdir, rename, unlink with case-fold and NFC")
        {
            testing::TempDir temp_dir("securefs_lite_norm_long_");
            auto root = temp_dir.os_service();
            MountOptions opts;
            opts.set_case_fold(true);
            opts.set_unicode_normalize_nfc(true);
            auto ops = make_lite_format_fuse_high_level_ops(root, make_params(10), opts);
            fuse_context ctx{};

            const std::string orig = "/Long_A\xcc\x88_Original_Filename.txt";
            const std::string renamed = "/Long_O\xcc\x88_Renamed_Filename.txt";
            {
                fuse_file_info finfo{};
                REQUIRE(ops->vcreate(orig.c_str(), 0644, &finfo, &ctx) == 0);
                REQUIRE(ops->vwrite(orig.c_str(), "norm-ok", 7, 0, &finfo, &ctx) == 7);
                REQUIRE(ops->vrelease(orig.c_str(), &finfo, &ctx) == 0);
            }
            CHECK(list_dir(*ops, "/")
                  == std::vector<std::string>{".", "..", "long_\xc3\xa4_original_filename.txt"});

            REQUIRE(ops->vmkdir("/sub", 0755, &ctx) == 0);
            const std::string moved = "/sub" + renamed;
            REQUIRE(ops->vrename(orig.c_str(), moved.c_str(), RenameFlags::kNone, &ctx) == 0);
            CHECK(list_dir(*ops, "/") == std::vector<std::string>{".", "..", "sub"});
            CHECK(list_dir(*ops, "/sub")
                  == std::vector<std::string>{".", "..", "long_\xc3\xb6_renamed_filename.txt"});

            REQUIRE(ops->vunlink(moved.c_str(), &ctx) == 0);
            CHECK(list_dir(*ops, "/sub") == std::vector<std::string>{".", ".."});
        }
    }

    TEST_CASE("Lite FUSE stream integrity: 0-byte/truncated files, O_TRUNC header preservation, "
              "O_CREAT without O_EXCL, trailing partial blocks, and negative offsets")
    {
        const key_type raw_key = make_lite_test_key(31);

        auto make_params = [&](unsigned max_padding = 0, unsigned long_name_threshold = 128)
        {
            DecryptedSecurefsParams params;
            params.mutable_size_params()->set_block_size(64);
            params.mutable_size_params()->set_iv_size(12);
            params.mutable_size_params()->set_max_padding_size(max_padding);
            std::string key_str(reinterpret_cast<const char*>(raw_key.data()), raw_key.size());
            params.mutable_lite_format_params()->set_content_key(key_str);
            params.mutable_lite_format_params()->set_padding_key(key_str);
            params.mutable_lite_format_params()->set_name_key(key_str);
            params.mutable_lite_format_params()->set_xattr_key(key_str);
            params.mutable_lite_format_params()->set_long_name_threshold(long_name_threshold);
            params.mutable_lite_format_params()->set_long_name_suffix(".ll");
            return params;
        };

        auto list_dir = [](FuseHighLevelOpsBase& ops, const char* path)
        {
            fuse_context ctx{};
            fuse_file_info dinfo{};
            REQUIRE(ops.vopendir(path, &dinfo, &ctx) == 0);
            std::vector<std::string> names;
            auto filler
                = [&names](const char* name, const fuse_stat*, fuse_off_t, FillDirFlags) -> int
            {
                names.emplace_back(name);
                return 0;
            };
            REQUIRE(ops.vreaddir(path, filler, 0, &dinfo, ReaddirFlags::kNone, &ctx) == 0);
            REQUIRE(ops.vreleasedir(path, &dinfo, &ctx) == 0);
            std::sort(names.begin(), names.end());
            return names;
        };

        SUBCASE("0-byte and <16-byte existing Lite files fail closed in vgetattr and vopen "
                "(including O_TRUNC and O_CREAT)")
        {
            for (unsigned max_padding : {0u, 32u})
            {
                CAPTURE(max_padding);
                testing::TempDir temp_dir("securefs_lite_trunc_hdr_");
                auto root = temp_dir.os_service();
                auto ops = make_lite_format_fuse_high_level_ops(
                    root, make_params(max_padding), MountOptions{});
                fuse_context ctx{};

                {
                    fuse_file_info finfo{};
                    REQUIRE(ops->vcreate("/victim.bin", 0644, &finfo, &ctx) == 0);
                    REQUIRE(ops->vwrite("/victim.bin", "payload", 7, 0, &finfo, &ctx) == 7);
                    REQUIRE(ops->vrelease("/victim.bin", &finfo, &ctx) == 0);
                }

                // Locate backing file
                std::string enc_file;
                root->recursive_traverse(".",
                                         [&](const std::string&, const std::string& name, int type)
                                         {
                                             if (type == S_IFREG)
                                                 enc_file = name;
                                         });
                REQUIRE_FALSE(enc_file.empty());

                for (size_t bad_len : {size_t{0}, size_t{8}, size_t{15}})
                {
                    CAPTURE(bad_len);
                    {
                        auto s = root->open_file_stream(enc_file, O_RDWR, 0);
                        s->resize(bad_len);
                        s->flush();
                    }

                    fuse_stat st{};
                    CHECK_THROWS_AS(ops->vgetattr("/victim.bin", &st, nullptr, &ctx),
                                    LiteMessageVerificationException);

                    for (int flags :
                         {O_RDONLY, O_RDWR, O_WRONLY | O_TRUNC, O_RDWR | O_CREAT | O_TRUNC})
                    {
                        CAPTURE(flags);
                        fuse_file_info finfo{};
                        finfo.flags = flags;
                        CHECK_THROWS_AS(ops->vopen("/victim.bin", &finfo, &ctx),
                                        LiteMessageVerificationException);
                    }

                    // Backing file must not have been overwritten with a fresh 16-byte ID
                    auto s = root->open_file_stream(enc_file, O_RDONLY, 0);
                    CHECK(s->size() == bad_len);
                }
            }
        }

        SUBCASE("Trailing partial block (1..iv+mac bytes) fails closed in vgetattr, vfgetattr, and "
                "vread")
        {
            for (unsigned max_padding : {0u, 32u})
            {
                CAPTURE(max_padding);
                testing::TempDir temp_dir("securefs_lite_trailing_");
                auto root = temp_dir.os_service();
                auto ops = make_lite_format_fuse_high_level_ops(
                    root, make_params(max_padding), MountOptions{});
                fuse_context ctx{};

                {
                    fuse_file_info finfo{};
                    REQUIRE(ops->vcreate("/data.bin", 0644, &finfo, &ctx) == 0);
                    REQUIRE(ops->vwrite("/data.bin", "hello-world", 11, 0, &finfo, &ctx) == 11);
                    REQUIRE(ops->vrelease("/data.bin", &finfo, &ctx) == 0);
                }

                std::string enc_file;
                root->recursive_traverse(".",
                                         [&](const std::string&, const std::string& name, int type)
                                         {
                                             if (type == S_IFREG)
                                                 enc_file = name;
                                         });
                REQUIRE_FALSE(enc_file.empty());

                // Original backing size = header_size + 12 (iv) + 11 (ct) + 16 (mac)
                // Truncate off 11 bytes of ciphertext -> leaves header_size + 28 (iv+mac)
                {
                    auto s = root->open_file_stream(enc_file, O_RDWR, 0);
                    const auto orig_sz = s->size();
                    REQUIRE(orig_sz > 28);
                    s->resize(orig_sz - 11);
                    s->flush();
                }

                fuse_stat st{};
                CHECK_THROWS_AS(ops->vgetattr("/data.bin", &st, nullptr, &ctx),
                                LiteMessageVerificationException);

                fuse_file_info finfo{};
                finfo.flags = O_RDONLY;
                REQUIRE(ops->vopen("/data.bin", &finfo, &ctx) == 0);
                CHECK_THROWS_AS(ops->vgetattr("/data.bin", &st, &finfo, &ctx),
                                LiteMessageVerificationException);
                char buf[32]{};
                CHECK_THROWS_AS(ops->vread("/data.bin", buf, sizeof(buf), 0, &finfo, &ctx),
                                LiteMessageVerificationException);
                REQUIRE(ops->vrelease("/data.bin", &finfo, &ctx) == 0);
            }
        }

        SUBCASE("vopen O_TRUNC preserves existing header ID and O_CREAT without O_EXCL handles "
                "both new and existing files")
        {
            testing::TempDir temp_dir("securefs_lite_otrunc_");
            auto root = temp_dir.os_service();
            auto ops = make_lite_format_fuse_high_level_ops(root, make_params(0), MountOptions{});
            fuse_context ctx{};

            // O_CREAT without O_EXCL creates a brand-new file cleanly
            {
                fuse_file_info finfo{};
                finfo.flags = O_RDWR | O_CREAT;
                REQUIRE(ops->vopen("/created_via_open.bin", &finfo, &ctx) == 0);
                REQUIRE(ops->vwrite("/created_via_open.bin", "via-open", 8, 0, &finfo, &ctx) == 8);
                REQUIRE(ops->vrelease("/created_via_open.bin", &finfo, &ctx) == 0);
                // Reopen read-only to confirm written data persisted
                fuse_file_info rinfo{};
                rinfo.flags = O_RDONLY;
                REQUIRE(ops->vopen("/created_via_open.bin", &rinfo, &ctx) == 0);
                char rbuf[8]{};
                CHECK(ops->vread("/created_via_open.bin", rbuf, sizeof(rbuf), 0, &rinfo, &ctx)
                      == 8);
                CHECK(std::string_view(rbuf, 8) == "via-open");
                REQUIRE(ops->vrelease("/created_via_open.bin", &rinfo, &ctx) == 0);
                REQUIRE(ops->vunlink("/created_via_open.bin", &ctx) == 0);
            }

            // Create a writable (0644) file via vcreate, then test O_CREAT without O_EXCL and
            // O_TRUNC on the existing file
            {
                fuse_file_info finfo{};
                REQUIRE(ops->vcreate("/fresh.bin", 0644, &finfo, &ctx) == 0);
                REQUIRE(ops->vwrite("/fresh.bin", "initial-data", 12, 0, &finfo, &ctx) == 12);
                REQUIRE(ops->vrelease("/fresh.bin", &finfo, &ctx) == 0);
            }

            std::string enc_file;
            root->recursive_traverse(".",
                                     [&](const std::string&, const std::string& name, int type)
                                     {
                                         if (type == S_IFREG)
                                             enc_file = name;
                                     });
            REQUIRE_FALSE(enc_file.empty());

            std::array<byte, 16> orig_id{};
            {
                auto s = root->open_file_stream(enc_file, O_RDONLY, 0);
                REQUIRE(s->read(orig_id.data(), 0, orig_id.size()) == orig_id.size());
            }

            // O_CREAT without O_EXCL on existing file opens without regenerating ID
            {
                fuse_file_info finfo{};
                finfo.flags = O_RDWR | O_CREAT;
                REQUIRE(ops->vopen("/fresh.bin", &finfo, &ctx) == 0);
                char buf[12]{};
                CHECK(ops->vread("/fresh.bin", buf, sizeof(buf), 0, &finfo, &ctx) == 12);
                CHECK(std::string_view(buf, 12) == "initial-data");
                REQUIRE(ops->vrelease("/fresh.bin", &finfo, &ctx) == 0);
            }

            // O_WRONLY | O_TRUNC truncates virtual size to 0 while preserving the 16-byte ID
            {
                fuse_file_info finfo{};
                finfo.flags = O_WRONLY | O_TRUNC;
                REQUIRE(ops->vopen("/fresh.bin", &finfo, &ctx) == 0);
                fuse_stat st{};
                REQUIRE(ops->vgetattr("/fresh.bin", &st, &finfo, &ctx) == 0);
                CHECK(st.st_size == 0);
                REQUIRE(ops->vrelease("/fresh.bin", &finfo, &ctx) == 0);
            }

            std::array<byte, 16> after_trunc_id{};
            {
                auto s = root->open_file_stream(enc_file, O_RDONLY, 0);
                CHECK(s->size() == 16);
                REQUIRE(s->read(after_trunc_id.data(), 0, after_trunc_id.size())
                        == after_trunc_id.size());
            }
            CHECK(after_trunc_id == orig_id);

            // Negative offset/len rejected with -EINVAL
            {
                fuse_file_info finfo{};
                finfo.flags = O_RDWR;
                REQUIRE(ops->vopen("/fresh.bin", &finfo, &ctx) == 0);
                char buf[8]{};
                CHECK(ops->vread("/fresh.bin", buf, sizeof(buf), -1, &finfo, &ctx) == -EINVAL);
                CHECK(ops->vwrite("/fresh.bin", "abc", 3, -1, &finfo, &ctx) == -EINVAL);
                CHECK(ops->vtruncate("/fresh.bin", -1, &finfo, &ctx) == -EINVAL);
                REQUIRE(ops->vrelease("/fresh.bin", &finfo, &ctx) == 0);
                CHECK(ops->vtruncate("/fresh.bin", -1, nullptr, &ctx) == -EINVAL);
            }
        }

        SUBCASE("vfgetattr on open Lite file truncated on disk below header_size fails closed")
        {
            for (unsigned max_padding : {0u, 32u})
            {
                CAPTURE(max_padding);
                testing::TempDir temp_dir("securefs_lite_vfgetattr_trunc_");
                auto root = temp_dir.os_service();
                auto ops = make_lite_format_fuse_high_level_ops(
                    root, make_params(max_padding), MountOptions{});
                fuse_context ctx{};

                // Keep the file open across external backing-file truncation
                fuse_file_info finfo{};
                REQUIRE(ops->vcreate("/open_victim.bin", 0644, &finfo, &ctx) == 0);

                std::string enc_file;
                root->recursive_traverse(".",
                                         [&](const std::string&, const std::string& name, int type)
                                         {
                                             if (type == S_IFREG)
                                                 enc_file = name;
                                         });
                REQUIRE_FALSE(enc_file.empty());

                // Empty virtual file on disk has exact size == header_size (16 + padding_size)
                length_type header_size = 0;
                {
                    auto s = root->open_file_stream(enc_file, O_RDONLY, 0);
                    header_size = s->size();
                }
                REQUIRE(header_size >= 16);

                for (length_type bad_len : {length_type{0}, header_size - 1})
                {
                    CAPTURE(bad_len);
                    {
                        auto s = root->open_file_stream(enc_file, O_RDWR, 0);
                        s->resize(bad_len);
                        s->flush();
                    }
                    fuse_stat st{};
                    CHECK_THROWS_AS(ops->vgetattr("/open_victim.bin", &st, &finfo, &ctx),
                                    LiteMessageVerificationException);
                }

                REQUIRE(ops->vrelease("/open_victim.bin", &finfo, &ctx) == 0);
            }
        }

        SUBCASE("Long-filename vopen exercises O_CREAT without O_EXCL, O_TRUNC, and corrupt "
                "0-byte rollback with .long_names.db")
        {
            testing::TempDir temp_dir("securefs_lite_long_vopen_");
            auto root = temp_dir.os_service();
            auto ops = make_lite_format_fuse_high_level_ops(
                root, make_params(/*max_padding=*/0, /*long_name_threshold=*/10), MountOptions{});
            fuse_context ctx{};

            const char* new_long = "/very_long_filename_created_by_vopen.bin";
            const char* existing_long = "/very_long_filename_existing_file.bin";

            // 1. O_CREAT without O_EXCL on brand-new long-name file commits .long_names.db entry
            {
                fuse_file_info finfo{};
                finfo.flags = O_RDWR | O_CREAT;
                REQUIRE(ops->vopen(new_long, &finfo, &ctx) == 0);
                REQUIRE(ops->vwrite(new_long, "long-new", 8, 0, &finfo, &ctx) == 8);
                REQUIRE(ops->vrelease(new_long, &finfo, &ctx) == 0);

                fuse_file_info rinfo{};
                rinfo.flags = O_RDONLY;
                REQUIRE(ops->vopen(new_long, &rinfo, &ctx) == 0);
                char rbuf[8]{};
                CHECK(ops->vread(new_long, rbuf, sizeof(rbuf), 0, &rinfo, &ctx) == 8);
                CHECK(std::string_view(rbuf, 8) == "long-new");
                REQUIRE(ops->vrelease(new_long, &rinfo, &ctx) == 0);
            }

            // 2. Existing long-name file opened with O_CREAT (no O_EXCL) and with O_TRUNC
            {
                fuse_file_info finfo{};
                REQUIRE(ops->vcreate(existing_long, 0644, &finfo, &ctx) == 0);
                REQUIRE(ops->vwrite(existing_long, "long-existing", 13, 0, &finfo, &ctx) == 13);
                REQUIRE(ops->vrelease(existing_long, &finfo, &ctx) == 0);
            }
            {
                fuse_file_info finfo{};
                finfo.flags = O_RDWR | O_CREAT;
                REQUIRE(ops->vopen(existing_long, &finfo, &ctx) == 0);
                char rbuf[13]{};
                CHECK(ops->vread(existing_long, rbuf, sizeof(rbuf), 0, &finfo, &ctx) == 13);
                CHECK(std::string_view(rbuf, 13) == "long-existing");
                REQUIRE(ops->vrelease(existing_long, &finfo, &ctx) == 0);
            }
            {
                fuse_file_info finfo{};
                finfo.flags = O_WRONLY | O_TRUNC;
                REQUIRE(ops->vopen(existing_long, &finfo, &ctx) == 0);
                fuse_stat st{};
                REQUIRE(ops->vgetattr(existing_long, &st, &finfo, &ctx) == 0);
                CHECK(st.st_size == 0);
                REQUIRE(ops->vrelease(existing_long, &finfo, &ctx) == 0);
            }

            // Verify both long-name entries are visible in vreaddir
            CHECK(list_dir(*ops, "/")
                  == std::vector<std::string>{".",
                                              "..",
                                              "very_long_filename_created_by_vopen.bin",
                                              "very_long_filename_existing_file.bin"});

            // 3. Corrupt the existing long-name backing file to 0 bytes -> O_CREAT | O_TRUNC must
            // fail closed without overwriting the backing file or corrupting .long_names.db
            NameNormalizationFlags nflags{};
            nflags.long_name_threshold = 10;
            nflags.long_name_suffix = ".ll";
            auto trans
                = make_name_translator(nflags, StrongType<key_type, tNameMasterKey>(raw_key));
            const std::string phys_existing = std::string(NameTranslator::get_last_component(
                trans->encrypt_full_path(existing_long, nullptr)));
            {
                auto s = root->open_file_stream(phys_existing, O_RDWR, 0);
                s->resize(0);
                s->flush();
            }
            {
                fuse_file_info finfo{};
                finfo.flags = O_RDWR | O_CREAT | O_TRUNC;
                CHECK_THROWS_AS(ops->vopen(existing_long, &finfo, &ctx),
                                LiteMessageVerificationException);
            }
            {
                auto s = root->open_file_stream(phys_existing, O_RDONLY, 0);
                CHECK(s->size() == 0);
            }
            CHECK(list_dir(*ops, "/")
                  == std::vector<std::string>{".",
                                              "..",
                                              "very_long_filename_created_by_vopen.bin",
                                              "very_long_filename_existing_file.bin"});
        }

        SUBCASE("nullpath_ok: vgetattr, vtruncate, vchmod, vchown, vutimens with path == nullptr "
                "on open and unlinked/renamed files and directories")
        {
            testing::TempDir temp_dir("securefs_lite_nullpath_");
            auto root = temp_dir.os_service();
            auto ops = make_lite_format_fuse_high_level_ops(root, make_params(0), MountOptions{});
            fuse_context ctx{};

            fuse_timespec times[2]{};
            times[0].tv_sec = 1700000111;
            times[0].tv_nsec = 0;
            times[1].tv_sec = 1700000222;
            times[1].tv_nsec = 0;

            // Both path == nullptr and info == nullptr -> -EINVAL
            fuse_stat st{};
            CHECK(ops->vgetattr(nullptr, &st, nullptr, &ctx) == -EINVAL);
            CHECK(ops->vtruncate(nullptr, 0, nullptr, &ctx) == -EINVAL);
            CHECK(ops->vchmod(nullptr, 0644, nullptr, &ctx) == -EINVAL);
            CHECK(ops->vchown(nullptr, 0, 0, nullptr, &ctx) == -EINVAL);
            CHECK(ops->vutimens(nullptr, times, nullptr, &ctx) == -EINVAL);

            // Open regular file (and on Unix, unlink while open)
            fuse_file_info fi{};
            REQUIRE(ops->vcreate("/open_f.bin", 0644, &fi, &ctx) == 0);
            REQUIRE(ops->vwrite(nullptr, "hello world", 11, 0, &fi, &ctx) == 11);
#ifndef _WIN32
            REQUIRE(ops->vunlink("/open_f.bin", &ctx) == 0);
            CHECK(ops->vgetattr("/open_f.bin", &st, nullptr, &ctx) == -ENOENT);
#endif

            REQUIRE(ops->vgetattr(nullptr, &st, &fi, &ctx) == 0);
            CHECK(st.st_size == 11);

            REQUIRE(ops->vtruncate(nullptr, 5, &fi, &ctx) == 0);
            REQUIRE(ops->vgetattr(nullptr, &st, &fi, &ctx) == 0);
            CHECK(st.st_size == 5);

#ifndef _WIN32
            REQUIRE(ops->vchmod(nullptr, 0600, &fi, &ctx) == 0);
            REQUIRE(ops->vgetattr(nullptr, &st, &fi, &ctx) == 0);
            CHECK((st.st_mode & 0777) == 0600);
            REQUIRE(
                ops->vchown(
                    nullptr, static_cast<fuse_uid_t>(-1), static_cast<fuse_gid_t>(-1), &fi, &ctx)
                == 0);
            REQUIRE(ops->vchown(nullptr, OSService::getuid(), OSService::getgid(), &fi, &ctx) == 0);
#else
            REQUIRE(ops->vchmod(nullptr, 0600, &fi, &ctx) == 0);
            REQUIRE(ops->vchown(nullptr, 0, 0, &fi, &ctx) == 0);
#endif

            REQUIRE(ops->vutimens(nullptr, times, &fi, &ctx) == 0);
            REQUIRE(ops->vgetattr(nullptr, &st, &fi, &ctx) == 0);
            CHECK(get_mtim(st).tv_sec == 1700000222);
            REQUIRE(ops->vrelease(nullptr, &fi, &ctx) == 0);

            // Open directory (and on Unix, rmdir while open)
            REQUIRE(ops->vmkdir("/open_d", 0755, &ctx) == 0);
            fuse_file_info dir_fi{};
            REQUIRE(ops->vopendir("/open_d", &dir_fi, &ctx) == 0);
#ifndef _WIN32
            REQUIRE(ops->vrmdir("/open_d", &ctx) == 0);
            CHECK(ops->vgetattr("/open_d", &st, nullptr, &ctx) == -ENOENT);
#endif

            REQUIRE(ops->vgetattr(nullptr, &st, &dir_fi, &ctx) == 0);
            CHECK((st.st_mode & S_IFMT) == S_IFDIR);

#ifndef _WIN32
            REQUIRE(ops->vchmod(nullptr, 0700, &dir_fi, &ctx) == 0);
            REQUIRE(ops->vgetattr(nullptr, &st, &dir_fi, &ctx) == 0);
            CHECK((st.st_mode & 0777) == 0700);
            REQUIRE(ops->vchown(nullptr,
                                static_cast<fuse_uid_t>(-1),
                                static_cast<fuse_gid_t>(-1),
                                &dir_fi,
                                &ctx)
                    == 0);
            REQUIRE(ops->vchown(nullptr, OSService::getuid(), OSService::getgid(), &dir_fi, &ctx)
                    == 0);
#else
            REQUIRE(ops->vchmod(nullptr, 0700, &dir_fi, &ctx) == 0);
            REQUIRE(ops->vchown(nullptr, 0, 0, &dir_fi, &ctx) == 0);
#endif

            REQUIRE(ops->vutimens(nullptr, times, &dir_fi, &ctx) == 0);
            REQUIRE(ops->vgetattr(nullptr, &st, &dir_fi, &ctx) == 0);
            CHECK(get_mtim(st).tv_sec == 1700000222);

            // Truncating an open directory handle must return -EISDIR cleanly
            CHECK(ops->vtruncate(nullptr, 0, &dir_fi, &ctx) == -EISDIR);
            REQUIRE(ops->vreleasedir(nullptr, &dir_fi, &ctx) == 0);

#ifndef _WIN32
            // Open directory, then rename it while open — dirfd fstat/chmod/utimens must reflect
            // on the renamed directory path
            REQUIRE(ops->vmkdir("/ren_d1", 0755, &ctx) == 0);
            fuse_file_info ren_dir_fi{};
            REQUIRE(ops->vopendir("/ren_d1", &ren_dir_fi, &ctx) == 0);
            REQUIRE(ops->vrename("/ren_d1", "/ren_d2", RenameFlags::kNone, &ctx) == 0);
            REQUIRE(ops->vchmod(nullptr, 0700, &ren_dir_fi, &ctx) == 0);
            REQUIRE(ops->vutimens(nullptr, times, &ren_dir_fi, &ctx) == 0);
            REQUIRE(ops->vreleasedir(nullptr, &ren_dir_fi, &ctx) == 0);
            REQUIRE(ops->vgetattr("/ren_d2", &st, nullptr, &ctx) == 0);
            CHECK((st.st_mode & 0777) == 0700);
            CHECK(get_mtim(st).tv_sec == 1700000222);
#endif
        }

        SUBCASE("initialize() negotiates READDIRPLUS and READDIRPLUS_AUTO only for unpadded repos")
        {
            testing::TempDir temp_dir("securefs_lite_init_rdp_");
            auto root = temp_dir.os_service();

            fuse_conn_info conn{};
            uint64_t caps = 0;
#if !defined(_WIN32)
#ifdef FUSE_CAP_READDIRPLUS
            caps |= FUSE_CAP_READDIRPLUS;
#endif
#ifdef FUSE_CAP_READDIRPLUS_AUTO
            caps |= FUSE_CAP_READDIRPLUS_AUTO;
#endif
#endif
#ifdef FSP_FUSE_CAP_READDIR_PLUS
            caps |= FSP_FUSE_CAP_READDIR_PLUS;
#endif
            conn.capable = static_cast<unsigned int>(caps);
#if !defined(_WIN32) && defined(FUSE_MAKE_VERSION) && FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
            conn.capable_ext = caps;
#endif

            // Unpadded repo enables READDIRPLUS + READDIRPLUS_AUTO when advertised
            {
                auto ops
                    = make_lite_format_fuse_high_level_ops(root, make_params(0), MountOptions{});
                uint64_t enabled = 0;
                ops->initialize(&conn, [&](uint64_t cap) { enabled |= cap; });
#if !defined(_WIN32)
#ifdef FUSE_CAP_READDIRPLUS
                CHECK((enabled & FUSE_CAP_READDIRPLUS) != 0);
#endif
#ifdef FUSE_CAP_READDIRPLUS_AUTO
                CHECK((enabled & FUSE_CAP_READDIRPLUS_AUTO) != 0);
#endif
#endif
#ifdef FSP_FUSE_CAP_READDIR_PLUS
                CHECK((enabled & FSP_FUSE_CAP_READDIR_PLUS) != 0);
#endif

                // When kernel advertises zero capabilities, nothing is enabled
                fuse_conn_info empty_conn{};
                uint64_t empty_enabled = 0;
                ops->initialize(&empty_conn, [&](uint64_t cap) { empty_enabled |= cap; });
                CHECK(empty_enabled == 0);
            }

            // Padded repo (max_padding > 0) must NOT enable READDIRPLUS
            {
                auto ops
                    = make_lite_format_fuse_high_level_ops(root, make_params(32), MountOptions{});
                uint64_t enabled = 0;
                ops->initialize(&conn, [&](uint64_t cap) { enabled |= cap; });
                CHECK(enabled == 0);
            }
        }

        SUBCASE("vreaddir READDIRPLUS populates exact virtual stats, skips dot/dotdot/symlinks, "
                "fails closed on corrupt backing files, and supports dynamic toggling")
        {
            struct DirEntryRecord
            {
                fuse_stat st{};
                FillDirFlags flags = FillDirFlags::kNone;
            };
            auto collect_dir = [](FuseHighLevelOpsBase& ops,
                                  fuse_file_info* dir_fi,
                                  ReaddirFlags flags,
                                  const fuse_context* ctx)
            {
                std::map<std::string, DirEntryRecord> out;
                REQUIRE(ops.vreaddir(
                            "/",
                            [&](const char* name,
                                const fuse_stat* st,
                                fuse_off_t,
                                FillDirFlags fill_flags) -> int
                            {
                                DirEntryRecord rec{};
                                if (st != nullptr)
                                {
                                    rec.st = *st;
                                }
                                rec.flags = fill_flags;
                                out[name] = rec;
                                return 0;
                            },
                            0,
                            dir_fi,
                            flags,
                            ctx)
                        == 0);
                return out;
            };

            // 1. Unpadded Lite repo with short names, long names (>128 B), subdir, symlink,
            //    corrupted regular files, and foreign/undecryptable backing entries.
            {
                testing::TempDir temp_dir("securefs_lite_rdp_unpadded_");
                auto root = temp_dir.os_service();
                auto params = make_params(0);
                params.mutable_lite_format_params()->set_long_name_threshold(128);
                params.mutable_lite_format_params()->set_long_name_suffix("...");
                auto ops = make_lite_format_fuse_high_level_ops(root, params, MountOptions{});
                fuse_context ctx{};

                auto write_file = [&](const std::string& vpath, size_t size)
                {
                    fuse_file_info fi{};
                    REQUIRE(ops->vcreate(vpath.c_str(), 0644, &fi, &ctx) == 0);
                    if (size > 0)
                    {
                        std::string payload(size, 'x');
                        REQUIRE(ops->vwrite(vpath.c_str(), payload.data(), size, 0, &fi, &ctx)
                                == static_cast<int>(size));
                    }
                    REQUIRE(ops->vrelease(vpath.c_str(), &fi, &ctx) == 0);
                };

                write_file("/empty.bin", 0);
                write_file("/one.bin", 1);
                write_file("/block.bin", 4096);
                write_file("/multi.bin", 13000);
                REQUIRE(ops->vmkdir("/subdir", 0755, &ctx) == 0);

                const std::string long_file_name = std::string(140, 'a') + ".bin";
                const std::string long_dir_name = std::string(140, 'd');
                write_file("/" + long_file_name, 5000);
                REQUIRE(ops->vmkdir(("/" + long_dir_name).c_str(), 0755, &ctx) == 0);

#ifndef _WIN32
                REQUIRE(ops->vsymlink("empty.bin", "/sym_valid", &ctx) == 0);
                REQUIRE(ops->vsymlink("missing_target", "/sym_dangling", &ctx) == 0);
#endif

                // Create 3 files then corrupt their physical backing files on disk:
                // 0 bytes, 10 bytes (< 16-byte ID), and 16 + 5 bytes (truncated trailing block)
                write_file("/corrupt0.bin", 16);
                write_file("/corrupt10.bin", 16);
                write_file("/corrupt_trail.bin", 16);

                NameNormalizationFlags nflags{};
                nflags.long_name_threshold = 128;
                nflags.long_name_suffix = "...";
                key_type raw_name_key{};
                std::memcpy(raw_name_key.data(),
                            params.lite_format_params().name_key().data(),
                            raw_name_key.size());
                auto trans = make_name_translator(
                    nflags, StrongType<key_type, tNameMasterKey>(raw_name_key));
                auto corrupt_backing = [&](const char* vpath, length_type phys_len)
                {
                    auto phys = trans->encrypt_full_path(vpath, nullptr);
                    auto s = root->open_file_stream(phys, O_RDWR, 0);
                    s->resize(phys_len);
                    s->flush();
                };
                corrupt_backing("/corrupt0.bin", 0);
                corrupt_backing("/corrupt10.bin", 10);
                corrupt_backing("/corrupt_trail.bin", 16 + 5);

                // Plant foreign dotfile and undecryptable backing file
                {
                    auto s = root->open_file_stream(".foreign", O_RDWR | O_CREAT | O_TRUNC, 0644);
                    s->write("ignored", 0, 7);
                    auto s2 = root->open_file_stream(
                        "not_valid_base32!!!", O_RDWR | O_CREAT | O_TRUNC, 0644);
                    s2->write("ignored", 0, 7);
                }

                fuse_file_info dir_fi{};
                REQUIRE(ops->vopendir("/", &dir_fi, &ctx) == 0);

                // Pass 1: ReaddirFlags::kPlus
                auto plus_entries = collect_dir(*ops, &dir_fi, ReaddirFlags::kPlus, &ctx);

                // Foreign and undecryptable files must be hidden
                CHECK(plus_entries.count(".foreign") == 0);
                CHECK(plus_entries.count("not_valid_base32!!!") == 0);

                // "." and ".." MUST always get FillDirFlags::kNone (never host parent stat)
                REQUIRE(plus_entries.count(".") == 1);
                REQUIRE(plus_entries.count("..") == 1);
                CHECK(plus_entries["."].flags == FillDirFlags::kNone);
                CHECK(plus_entries[".."].flags == FillDirFlags::kNone);

                // Valid regular files (short and long) get FillDirFlags::kPlus + exact vgetattr
                // size
                for (const auto& kv :
                     std::vector<std::pair<std::string, fuse_off_t>>{{"empty.bin", 0},
                                                                     {"one.bin", 1},
                                                                     {"block.bin", 4096},
                                                                     {"multi.bin", 13000},
                                                                     {long_file_name, 5000}})
                {
                    const auto& name = kv.first;
                    const auto expected_size = kv.second;
                    CAPTURE(name);
                    REQUIRE(plus_entries.count(name) == 1);
                    CHECK(plus_entries[name].flags == FillDirFlags::kPlus);
                    CHECK((plus_entries[name].st.st_mode & S_IFMT) == S_IFREG);
                    CHECK(plus_entries[name].st.st_size == expected_size);

                    fuse_stat getattr_st{};
                    const std::string vpath = "/" + name;
                    REQUIRE(ops->vgetattr(vpath.c_str(), &getattr_st, nullptr, &ctx) == 0);
                    CHECK(plus_entries[name].st.st_size == getattr_st.st_size);
                    CHECK(plus_entries[name].st.st_mode == getattr_st.st_mode);
#ifndef _WIN32
                    CHECK(plus_entries[name].st.st_ino == getattr_st.st_ino);
#endif
                }

                // Directories (short and long) get FillDirFlags::kPlus matching vgetattr
                for (const std::string& dname : {std::string("subdir"), long_dir_name})
                {
                    CAPTURE(dname);
                    REQUIRE(plus_entries.count(dname) == 1);
                    CHECK(plus_entries[dname].flags == FillDirFlags::kPlus);
                    CHECK((plus_entries[dname].st.st_mode & S_IFMT) == S_IFDIR);
                    fuse_stat getattr_st{};
                    const std::string vpath = "/" + dname;
                    REQUIRE(ops->vgetattr(vpath.c_str(), &getattr_st, nullptr, &ctx) == 0);
                    CHECK(plus_entries[dname].st.st_mode == getattr_st.st_mode);
#ifndef _WIN32
                    CHECK(plus_entries[dname].st.st_ino == getattr_st.st_ino);
#endif
                }

#ifndef _WIN32
                // Symlinks MUST get FillDirFlags::kNone so vgetattr decrypts target length
                for (const char* sname : {"sym_valid", "sym_dangling"})
                {
                    CAPTURE(sname);
                    REQUIRE(plus_entries.count(sname) == 1);
                    CHECK(plus_entries[sname].flags == FillDirFlags::kNone);
                    CHECK(plus_entries[sname].st.st_size == 0);
                }
#endif

                // Corrupted regular files MUST get FillDirFlags::kNone + st_size == 0 (fail-closed)
                for (const char* cname : {"corrupt0.bin", "corrupt10.bin", "corrupt_trail.bin"})
                {
                    CAPTURE(cname);
                    REQUIRE(plus_entries.count(cname) == 1);
                    CHECK(plus_entries[cname].flags == FillDirFlags::kNone);
                    CHECK(plus_entries[cname].st.st_size == 0);

                    fuse_stat bad_st{};
                    const std::string vpath = std::string("/") + cname;
                    CHECK_THROWS_AS(ops->vgetattr(vpath.c_str(), &bad_st, nullptr, &ctx),
                                    LiteMessageVerificationException);
                }

                // Pass 2 (SAME open handle): ReaddirFlags::kNone -> all entries get kNone
                auto plain_entries = collect_dir(*ops, &dir_fi, ReaddirFlags::kNone, &ctx);
                CHECK(plain_entries.size() == plus_entries.size());
                for (const auto& kv : plain_entries)
                {
                    const auto& name = kv.first;
                    CAPTURE(name);
                    CHECK(kv.second.flags == FillDirFlags::kNone);
                }

                // Pass 3 (SAME open handle): ReaddirFlags::kPlus again -> kPlus resumes cleanly
                auto plus_again = collect_dir(*ops, &dir_fi, ReaddirFlags::kPlus, &ctx);
                CHECK(plus_again["multi.bin"].flags == FillDirFlags::kPlus);
                CHECK(plus_again["multi.bin"].st.st_size == 13000);
                CHECK(plus_again["subdir"].flags == FillDirFlags::kPlus);

                REQUIRE(ops->vreleasedir("/", &dir_fi, &ctx) == 0);
            }

            // 2. Padded Lite repo (max_padding > 0): ALWAYS emits FillDirFlags::kNone even when
            //    ReaddirFlags::kPlus is explicitly passed
            {
                testing::TempDir temp_dir("securefs_lite_rdp_padded_");
                auto root = temp_dir.os_service();
                auto ops
                    = make_lite_format_fuse_high_level_ops(root, make_params(32), MountOptions{});
                fuse_context ctx{};

                fuse_file_info fi{};
                REQUIRE(ops->vcreate("/padded.bin", 0644, &fi, &ctx) == 0);
                REQUIRE(ops->vwrite("/padded.bin", "hello", 5, 0, &fi, &ctx) == 5);
                REQUIRE(ops->vrelease("/padded.bin", &fi, &ctx) == 0);
                REQUIRE(ops->vmkdir("/pdir", 0755, &ctx) == 0);

                fuse_file_info dir_fi{};
                REQUIRE(ops->vopendir("/", &dir_fi, &ctx) == 0);
                auto entries = collect_dir(*ops, &dir_fi, ReaddirFlags::kPlus, &ctx);
                REQUIRE(entries.count("padded.bin") == 1);
                REQUIRE(entries.count("pdir") == 1);
                for (const auto& kv : entries)
                {
                    const auto& name = kv.first;
                    CAPTURE(name);
                    CHECK(kv.second.flags == FillDirFlags::kNone);
                }
                REQUIRE(ops->vreleasedir("/", &dir_fi, &ctx) == 0);
            }
        }

        SUBCASE("FUSE 3 vrename flags (kNoReplace, kExchange, invalid) with long names and "
                "vfsyncdir")
        {
            testing::TempDir temp_dir("securefs_lite_rename_flags_");
            auto root = temp_dir.os_service();
            auto params = make_params(0);
            params.mutable_lite_format_params()->set_long_name_threshold(128);
            params.mutable_lite_format_params()->set_long_name_suffix("...");
            auto ops = make_lite_format_fuse_high_level_ops(root, params, MountOptions{});
            fuse_context ctx{};

            auto write_file = [&](const std::string& vpath, std::string_view data)
            {
                fuse_file_info fi{};
                REQUIRE(ops->vcreate(vpath.c_str(), 0644, &fi, &ctx) == 0);
                if (!data.empty())
                {
                    REQUIRE(ops->vwrite(vpath.c_str(), data.data(), data.size(), 0, &fi, &ctx)
                            == static_cast<int>(data.size()));
                }
                REQUIRE(ops->vrelease(vpath.c_str(), &fi, &ctx) == 0);
            };
#ifndef __FreeBSD__
            auto read_file = [&](const std::string& vpath) -> std::string
            {
                fuse_stat st{};
                REQUIRE(ops->vgetattr(vpath.c_str(), &st, nullptr, &ctx) == 0);
                fuse_file_info fi{};
                fi.flags = O_RDONLY;
                REQUIRE(ops->vopen(vpath.c_str(), &fi, &ctx) == 0);
                std::string out(static_cast<size_t>(st.st_size), '\0');
                if (!out.empty())
                {
                    REQUIRE(ops->vread(vpath.c_str(), out.data(), out.size(), 0, &fi, &ctx)
                            == static_cast<int>(out.size()));
                }
                REQUIRE(ops->vrelease(vpath.c_str(), &fi, &ctx) == 0);
                return out;
            };
#endif
            auto expect_vrename_errno = [&](const std::string& from,
                                            const std::string& to,
                                            RenameFlags flags,
                                            int expected_errno)
            {
                try
                {
                    int rc = ops->vrename(from.c_str(), to.c_str(), flags, &ctx);
                    CHECK(rc == -expected_errno);
                }
                catch (const ExceptionBase& e)
                {
                    CHECK(e.error_number() == expected_errno);
                }
            };

            // Invalid / combined flags rejected immediately with -EINVAL
            CHECK(ops->vrename("/a", "/b", static_cast<RenameFlags>(3), &ctx) == -EINVAL);
            CHECK(ops->vrename("/a", "/b", static_cast<RenameFlags>(4), &ctx) == -EINVAL);

            const std::string long_a = std::string(140, 'a') + ".txt";
            const std::string long_b = std::string(140, 'b') + ".txt";
#ifndef __FreeBSD__
            const std::string long_c = std::string(140, 'c') + ".txt";
#endif

            write_file("/short_a.txt", "short-a");
            write_file("/short_b.txt", "short-b");
            write_file("/" + long_a, "long-a");
            write_file("/" + long_b, "long-b");

            // 1. kNoReplace
#ifdef __FreeBSD__
            expect_vrename_errno("/short_a.txt", "/short_new.txt", RenameFlags::kNoReplace, EINVAL);
#else
            expect_vrename_errno("/short_a.txt", "/short_b.txt", RenameFlags::kNoReplace, EEXIST);
#ifdef __APPLE__
            // Darwin renameatx_np(..., RENAME_EXCL) treats renaming a file onto itself as a no-op.
            CHECK(ops->vrename("/short_a.txt", "/short_a.txt", RenameFlags::kNoReplace, &ctx) == 0);
#else
            expect_vrename_errno("/short_a.txt", "/short_a.txt", RenameFlags::kNoReplace, EEXIST);
#endif
            expect_vrename_errno("/missing.txt", "/short_new.txt", RenameFlags::kNoReplace, ENOENT);
            REQUIRE(ops->vrename("/short_a.txt", "/short_moved.txt", RenameFlags::kNoReplace, &ctx)
                    == 0);
            CHECK(read_file("/short_moved.txt") == "short-a");

            // Long-name kNoReplace collision must roll back .long_names.db cleanly
            expect_vrename_errno("/" + long_a, "/" + long_b, RenameFlags::kNoReplace, EEXIST);
#ifdef __APPLE__
            // Darwin renameatx_np(..., RENAME_EXCL) treats renaming a file onto itself as a no-op.
            CHECK(ops->vrename(
                      ("/" + long_a).c_str(), ("/" + long_a).c_str(), RenameFlags::kNoReplace, &ctx)
                  == 0);
#else
            expect_vrename_errno("/" + long_a, "/" + long_a, RenameFlags::kNoReplace, EEXIST);
#endif
            CHECK(read_file("/" + long_a) == "long-a");
            CHECK(read_file("/" + long_b) == "long-b");
            auto listing_after_eexist = list_dir(*ops, "/");
            CHECK(std::find(listing_after_eexist.begin(), listing_after_eexist.end(), long_a)
                  != listing_after_eexist.end());
            CHECK(std::find(listing_after_eexist.begin(), listing_after_eexist.end(), long_b)
                  != listing_after_eexist.end());

            // Long-name kNoReplace to absent destination succeeds
            REQUIRE(
                ops->vrename(
                    ("/" + long_a).c_str(), ("/" + long_c).c_str(), RenameFlags::kNoReplace, &ctx)
                == 0);
            CHECK(read_file("/" + long_c) == "long-a");
            fuse_stat st{};
            CHECK(ops->vgetattr(("/" + long_a).c_str(), &st, nullptr, &ctx) == -ENOENT);
#endif

            // 2. kExchange
#if defined(__FreeBSD__) || defined(_WIN32)
            expect_vrename_errno("/short_b.txt", "/" + long_b, RenameFlags::kExchange, EINVAL);
#else
            // file <-> file (short <-> short)
            REQUIRE(ops->vrename("/short_moved.txt", "/short_b.txt", RenameFlags::kExchange, &ctx)
                    == 0);
            CHECK(read_file("/short_moved.txt") == "short-b");
            CHECK(read_file("/short_b.txt") == "short-a");

            // short <-> long (zero .long_names.db mutations; both remain listed & readable)
            REQUIRE(
                ops->vrename("/short_b.txt", ("/" + long_b).c_str(), RenameFlags::kExchange, &ctx)
                == 0);
            CHECK(read_file("/short_b.txt") == "long-b");
            CHECK(read_file("/" + long_b) == "short-a");

            // long <-> long
            REQUIRE(
                ops->vrename(
                    ("/" + long_b).c_str(), ("/" + long_c).c_str(), RenameFlags::kExchange, &ctx)
                == 0);
            CHECK(read_file("/" + long_b) == "long-a");
            CHECK(read_file("/" + long_c) == "short-a");

            // file <-> dir and cross-dir exchange
            REQUIRE(ops->vmkdir("/ex_d1", 0755, &ctx) == 0);
            write_file("/ex_d1/inner.txt", "inside");
            REQUIRE(ops->vmkdir("/ex_d2", 0755, &ctx) == 0);
            write_file("/ex_d2/other.txt", "other");
            REQUIRE(ops->vrename("/short_moved.txt", "/ex_d1", RenameFlags::kExchange, &ctx) == 0);
            CHECK(read_file("/short_moved.txt/inner.txt") == "inside");
            CHECK(read_file("/ex_d1") == "short-b");
            REQUIRE(ops->vrename("/ex_d1", "/ex_d2/other.txt", RenameFlags::kExchange, &ctx) == 0);
            CHECK(read_file("/ex_d1") == "other");
            CHECK(read_file("/ex_d2/other.txt") == "short-b");

            // Missing short and missing long-name target -> ENOENT with zero stale .long_names.db
            // rows
            const std::string long_missing = std::string(140, 'z') + ".txt";
            expect_vrename_errno("/short_b.txt", "/does_not_exist", RenameFlags::kExchange, ENOENT);
            expect_vrename_errno(
                "/short_b.txt", "/" + long_missing, RenameFlags::kExchange, ENOENT);
            auto listing_final = list_dir(*ops, "/");
            CHECK(std::find(listing_final.begin(), listing_final.end(), long_missing)
                  == listing_final.end());
            CHECK(std::find(listing_final.begin(), listing_final.end(), long_b)
                  != listing_final.end());
            CHECK(std::find(listing_final.begin(), listing_final.end(), long_c)
                  != listing_final.end());
#endif

            // 3. vfsyncdir: succeeds on open directory, returns -ENOTDIR on open regular file
            REQUIRE(ops->vmkdir("/sync_dir", 0755, &ctx) == 0);
            fuse_file_info dir_fi{};
            REQUIRE(ops->vopendir("/sync_dir", &dir_fi, &ctx) == 0);
            CHECK(ops->vfsyncdir("/sync_dir", 0, &dir_fi, &ctx) == 0);
            CHECK(ops->vfsyncdir(nullptr, 1, &dir_fi, &ctx) == 0);
            REQUIRE(ops->vreleasedir("/sync_dir", &dir_fi, &ctx) == 0);

            fuse_file_info file_fi{};
            file_fi.flags = O_RDONLY;
            REQUIRE(ops->vopen("/short_b.txt", &file_fi, &ctx) == 0);
            CHECK(ops->vfsyncdir("/short_b.txt", 0, &file_fi, &ctx) == -ENOTDIR);
            REQUIRE(ops->vrelease("/short_b.txt", &file_fi, &ctx) == 0);
        }
    }
}    // namespace
}    // namespace securefs::lite_format
