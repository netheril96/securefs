#include "crypto.h"
#include "xattr_name.h"

#include <absl/strings/escaping.h>
#include <doctest/doctest.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace securefs::generic_xattr
{
namespace
{
    AES_SIV make_xattr_key(byte seed = 1)
    {
        byte raw[KEY_LENGTH]{};
        for (size_t i = 0; i < sizeof(raw); ++i)
        {
            raw[i] = static_cast<byte>((seed * 31 + i * 19 + 7) & 0xFF);
        }
        return AES_SIV(raw, sizeof(raw));
    }

    std::vector<std::string> parse_nul_list(std::string_view buf)
    {
        std::vector<std::string> out;
        for (size_t pos = 0; pos < buf.size();)
        {
            std::string item(buf.data() + pos);
            pos += item.size() + 1;
            out.push_back(std::move(item));
        }
        return out;
    }

    TEST_CASE("encrypt_xattr_name and decrypt_xattr_name round-trip, determinism, and negatives")
    {
        auto key = make_xattr_key(1);
        auto wrong_key = make_xattr_key(2);

        SUBCASE("Round-trip across short, Unicode, and long names is deterministic")
        {
            const std::vector<std::string> names = {
                "a",
                "user.mime_type",
                u8"user.属性_🔐_naïve",
                std::string(300, 'x'),
            };
            for (const auto& name : names)
            {
                std::string enc1 = encrypt_xattr_name(key, name);
                std::string enc2 = encrypt_xattr_name(key, name);
                CHECK(enc1 == enc2);
                CHECK(enc1.rfind("user.", 0) == 0);

                auto dec = decrypt_xattr_name(key, enc1);
                REQUIRE(dec.has_value());
                CHECK(*dec == name);
                CHECK_FALSE(decrypt_xattr_name(wrong_key, enc1).has_value());
            }
        }

        SUBCASE("Empty name encrypts to 16-byte IV and is rejected on decrypt (<= IV_SIZE)")
        {
            std::string enc = encrypt_xattr_name(key, "");
            CHECK(enc.rfind("user.", 0) == 0);
            CHECK_FALSE(decrypt_xattr_name(key, enc).has_value());
        }

        SUBCASE("Malformed, non-user., truncated, and tampered names return nullopt")
        {
            CHECK_FALSE(decrypt_xattr_name(key, "").has_value());
            CHECK_FALSE(decrypt_xattr_name(key, "security.selinux").has_value());
            CHECK_FALSE(decrypt_xattr_name(key, "system.posix_acl").has_value());
            CHECK_FALSE(decrypt_xattr_name(key, "user.").has_value());
            CHECK_FALSE(decrypt_xattr_name(key, "user.!!!not_base64!!!").has_value());

            std::string short_payload(AES_SIV::IV_SIZE, 'A');
            CHECK_FALSE(decrypt_xattr_name(key, "user." + absl::WebSafeBase64Escape(short_payload))
                            .has_value());

            std::string enc = encrypt_xattr_name(key, "user.sample");
            std::string decoded;
            REQUIRE(absl::WebSafeBase64Unescape(enc.substr(5), &decoded));
            REQUIRE(decoded.size() > AES_SIV::IV_SIZE);

            // Flip SIV byte
            std::string bad_siv = decoded;
            bad_siv[0] ^= 0x01;
            CHECK_FALSE(
                decrypt_xattr_name(key, "user." + absl::WebSafeBase64Escape(bad_siv)).has_value());

            // Flip ciphertext byte
            std::string bad_ct = decoded;
            bad_ct.back() ^= 0x80;
            CHECK_FALSE(
                decrypt_xattr_name(key, "user." + absl::WebSafeBase64Escape(bad_ct)).has_value());
        }

        SUBCASE("Validly encrypted xattr names containing embedded NUL bytes are rejected")
        {
            const std::string with_nul("user.foo\0bar", 12);
            const std::string leading_nul("\0user.foo", 9);
            const std::string trailing_nul("user.foo\0", 9);

            CHECK_FALSE(decrypt_xattr_name(key, encrypt_xattr_name(key, with_nul)).has_value());
            CHECK_FALSE(decrypt_xattr_name(key, encrypt_xattr_name(key, leading_nul)).has_value());
            CHECK_FALSE(decrypt_xattr_name(key, encrypt_xattr_name(key, trailing_nul)).has_value());
        }
    }

    TEST_CASE("wrapped_listxattr filtering, buffer boundaries, and delegate error propagation")
    {
        auto key = make_xattr_key(3);

        SUBCASE("Empty underlying list returns 0")
        {
            auto empty_delegate = [](char*, size_t) -> int { return 0; };
            CHECK(wrapped_listxattr(empty_delegate, key, nullptr, 0) == 0);
            char buf[16]{};
            CHECK(wrapped_listxattr(empty_delegate, key, buf, sizeof(buf)) == 0);
        }

        SUBCASE("Negative underlying return values propagate unchanged")
        {
            for (int err : {-EIO, -ENOTSUP, -ENOENT})
            {
                auto err_delegate = [err](char*, size_t) -> int { return err; };
                CHECK(wrapped_listxattr(err_delegate, key, nullptr, 0) == err);
                char buf[16]{};
                CHECK(wrapped_listxattr(err_delegate, key, buf, sizeof(buf)) == err);
            }

            // Second delegate call (with sized buffer) failing propagates negative rc
            int call = 0;
            auto second_call_err = [&call](char*, size_t) -> int
            {
                ++call;
                return call == 1 ? 16 : -EIO;
            };
            char buf[32]{};
            CHECK(wrapped_listxattr(second_call_err, key, buf, sizeof(buf)) == -EIO);
        }

        SUBCASE("Filters foreign/corrupt names and respects exact buffer size boundaries")
        {
            const std::string n1 = "user.alpha";
            const std::string n2 = "user.beta";
            const std::string enc1 = encrypt_xattr_name(key, n1);
            const std::string enc2 = encrypt_xattr_name(key, n2);

            std::string raw_list;
            auto append_z = [&raw_list](std::string_view s)
            {
                raw_list.append(s.data(), s.size());
                raw_list.push_back('\0');
            };
            auto other_key = make_xattr_key(99);
            append_z("security.foreign");
            append_z(enc1);
            append_z("user.corrupt_!@#");
            append_z(encrypt_xattr_name(other_key, "user.other_key"));
            append_z(enc2);

            auto list_delegate = [&raw_list](char* buf, size_t size) -> int
            {
                if (!buf || size == 0)
                    return static_cast<int>(raw_list.size());
                if (size < raw_list.size())
                    return -ERANGE;
                memcpy(buf, raw_list.data(), raw_list.size());
                return static_cast<int>(raw_list.size());
            };

            const int needed = static_cast<int>(n1.size() + 1 + n2.size() + 1);
            CHECK(wrapped_listxattr(list_delegate, key, nullptr, 0) == needed);
            char dummy[8]{};
            CHECK(wrapped_listxattr(list_delegate, key, dummy, 0) == needed);

            // size == needed - 1 returns -ERANGE
            std::vector<char> undersized(static_cast<size_t>(needed - 1), 'Q');
            CHECK(wrapped_listxattr(list_delegate, key, undersized.data(), undersized.size())
                  == -ERANGE);
            CHECK(
                std::all_of(undersized.begin(), undersized.end(), [](char c) { return c == 'Q'; }));

            // size == needed succeeds
            std::string exact_buf(static_cast<size_t>(needed), 'Z');
            CHECK(wrapped_listxattr(list_delegate, key, exact_buf.data(), exact_buf.size())
                  == needed);
            CHECK(parse_nul_list(exact_buf) == std::vector<std::string>{n1, n2});
        }

        SUBCASE("Skips validly encrypted names containing embedded NUL and returns -ERANGE when "
                "size == name_size (missing NUL room)")
        {
            const std::string valid_name = "user.clean";
            const std::string nul_name("user.evil\0injected", 18);
            const std::string enc_valid = encrypt_xattr_name(key, valid_name);
            const std::string enc_nul = encrypt_xattr_name(key, nul_name);

            std::string raw_list;
            raw_list.append(enc_nul);
            raw_list.push_back('\0');
            raw_list.append(enc_valid);
            raw_list.push_back('\0');

            auto list_delegate = [&raw_list](char* buf, size_t size) -> int
            {
                if (!buf || size == 0)
                    return static_cast<int>(raw_list.size());
                if (size < raw_list.size())
                    return -ERANGE;
                memcpy(buf, raw_list.data(), raw_list.size());
                return static_cast<int>(raw_list.size());
            };

            const int expected = static_cast<int>(valid_name.size() + 1);
            CHECK(wrapped_listxattr(list_delegate, key, nullptr, 0) == expected);

            // size == name_size (exact missing 1 byte for NUL) must return -ERANGE
            std::vector<char> no_nul_room(valid_name.size(), 'X');
            CHECK(wrapped_listxattr(list_delegate, key, no_nul_room.data(), no_nul_room.size())
                  == -ERANGE);

            std::string out_buf(static_cast<size_t>(expected), 'Z');
            CHECK(wrapped_listxattr(list_delegate, key, out_buf.data(), out_buf.size())
                  == expected);
            CHECK(parse_nul_list(out_buf) == std::vector<std::string>{valid_name});
        }
    }
}    // namespace
}    // namespace securefs::generic_xattr
