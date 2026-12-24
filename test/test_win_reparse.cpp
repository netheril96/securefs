#include "myutils.h"
#include "win_reparse.h"

#include <absl/types/span.h>
#include <doctest/doctest.h>
#include <uni_algo/conv.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace securefs
{
namespace
{
    std::vector<byte> make_symlink_reparse_buffer(uint32_t tag,
                                                  uint16_t reparse_data_length,
                                                  uint16_t sub_name_offset,
                                                  uint16_t sub_name_length,
                                                  uint16_t print_name_offset,
                                                  uint16_t print_name_length,
                                                  uint32_t flags,
                                                  absl::Span<const byte> path_payload)
    {
        std::vector<byte> buf(kSymlinkReparseHeaderSize + path_payload.size(), 0);
        to_little_endian(tag, buf.data());
        to_little_endian(reparse_data_length, buf.data() + 4);
        to_little_endian(static_cast<uint16_t>(0), buf.data() + 6);
        to_little_endian(sub_name_offset, buf.data() + 8);
        to_little_endian(sub_name_length, buf.data() + 10);
        to_little_endian(print_name_offset, buf.data() + 12);
        to_little_endian(print_name_length, buf.data() + 14);
        to_little_endian(flags, buf.data() + 16);
        for (size_t i = 0; i < path_payload.size(); ++i)
        {
            buf[kSymlinkReparseHeaderSize + i] = path_payload[i];
        }
        return buf;
    }

    std::vector<byte> encode_utf16le(std::string_view utf8)
    {
        std::u16string u16 = una::utf8to16<char, char16_t>(utf8);
        std::vector<byte> out(u16.size() * 2, 0);
        for (size_t i = 0; i < u16.size(); ++i)
        {
            to_little_endian(static_cast<uint16_t>(u16[i]), out.data() + i * 2);
        }
        return out;
    }

    TEST_CASE("parse_symlink_reparse_target validates bounds, alignment, tags, and UTF-16LE")
    {
        SUBCASE("Valid ASCII, Unicode, surrogate-pair, empty, and unaligned buffers")
        {
            const std::vector<std::string> targets = {
                "",
                R"(\??\UNC\securefs\P\dir\file.txt)",
                "\\??\\UNC\\securefs\\P\\\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e_na\xc3\xafve_"
                "\xf0\x9f\x94\x90\xf0\x9f\x9a\x80.txt",
            };

            for (const auto& expected : targets)
            {
                CAPTURE(expected);
                auto utf16_bytes = encode_utf16le(expected);

                // Place substitute name after a 6-byte (3 UTF-16 code units) prefix
                std::vector<byte> payload(6, 0x41);
                payload.insert(payload.end(), utf16_bytes.begin(), utf16_bytes.end());
                payload.push_back(0x00);
                payload.push_back(0x00);

                const uint16_t data_len
                    = static_cast<uint16_t>(kSymlinkSubHeaderSize + payload.size());
                auto buf = make_symlink_reparse_buffer(kSymlinkReparseTag,
                                                       data_len,
                                                       /*sub_name_offset=*/6,
                                                       static_cast<uint16_t>(utf16_bytes.size()),
                                                       /*print_name_offset=*/0,
                                                       /*print_name_length=*/0,
                                                       /*flags=*/0,
                                                       payload);

                auto parsed = parse_symlink_reparse_target(buf);
                REQUIRE(parsed.has_value());
                CHECK(*parsed == expected);

                // Unaligned input span (offset +1 byte into a larger vector)
                std::vector<byte> shifted(1, 0xFF);
                shifted.insert(shifted.end(), buf.begin(), buf.end());
                auto shifted_parsed
                    = parse_symlink_reparse_target(absl::MakeConstSpan(shifted).subspan(1));
                REQUIRE(shifted_parsed.has_value());
                CHECK(*shifted_parsed == expected);
            }
        }

        SUBCASE("Truncated buffers (< 20 bytes) are rejected")
        {
            for (size_t len : {size_t{0}, size_t{1}, size_t{7}, size_t{8}, size_t{19}})
            {
                CAPTURE(len);
                std::vector<byte> buf(len, 0);
                if (len >= 4)
                {
                    to_little_endian(kSymlinkReparseTag, buf.data());
                }
                CHECK_FALSE(parse_symlink_reparse_target(buf).has_value());
            }
        }

        SUBCASE("Wrong reparse tag is rejected")
        {
            auto payload = encode_utf16le("target");
            const uint16_t data_len = static_cast<uint16_t>(kSymlinkSubHeaderSize + payload.size());
            auto buf = make_symlink_reparse_buffer(0xA0000003u,    // IO_REPARSE_TAG_MOUNT_POINT
                                                   data_len,
                                                   0,
                                                   static_cast<uint16_t>(payload.size()),
                                                   0,
                                                   0,
                                                   0,
                                                   payload);
            CHECK_FALSE(parse_symlink_reparse_target(buf).has_value());
        }

        SUBCASE("Odd SubstituteNameOffset or SubstituteNameLength is rejected")
        {
            std::vector<byte> payload(16, 0);
            const uint16_t data_len = static_cast<uint16_t>(kSymlinkSubHeaderSize + payload.size());

            auto odd_offset
                = make_symlink_reparse_buffer(kSymlinkReparseTag, data_len, 1, 4, 0, 0, 0, payload);
            CHECK_FALSE(parse_symlink_reparse_target(odd_offset).has_value());

            auto odd_length
                = make_symlink_reparse_buffer(kSymlinkReparseTag, data_len, 0, 5, 0, 0, 0, payload);
            CHECK_FALSE(parse_symlink_reparse_target(odd_length).has_value());
        }

        SUBCASE("Out-of-bounds ReparseDataLength, offset, length, and uint16 overflow are rejected")
        {
            auto payload = encode_utf16le("abcd");    // 8 bytes
            const uint16_t exact_data_len
                = static_cast<uint16_t>(kSymlinkSubHeaderSize + payload.size());

            // ReparseDataLength exceeds raw_buffer.size() - kReparseHeaderSize
            auto bad_data_len
                = make_symlink_reparse_buffer(kSymlinkReparseTag,
                                              static_cast<uint16_t>(exact_data_len + 1),
                                              0,
                                              static_cast<uint16_t>(payload.size()),
                                              0,
                                              0,
                                              0,
                                              payload);
            CHECK_FALSE(parse_symlink_reparse_target(bad_data_len).has_value());

            // ReparseDataLength smaller than kSymlinkSubHeaderSize
            auto tiny_data_len
                = make_symlink_reparse_buffer(kSymlinkReparseTag, 4, 0, 0, 0, 0, 0, payload);
            CHECK_FALSE(parse_symlink_reparse_target(tiny_data_len).has_value());

            // SubstituteNameOffset + SubstituteNameLength exceeds ReparseDataLength (even if
            // raw_buffer has trailing slack bytes!)
            std::vector<byte> padded_payload(32, 0);
            auto past_data_len
                = make_symlink_reparse_buffer(kSymlinkReparseTag,
                                              static_cast<uint16_t>(kSymlinkSubHeaderSize + 4),
                                              2,
                                              4,    // 12 + 2 + 4 = 18 > 16
                                              0,
                                              0,
                                              0,
                                              padded_payload);
            CHECK_FALSE(parse_symlink_reparse_target(past_data_len).has_value());

            // SubstituteNameOffset + SubstituteNameLength exceeds raw_buffer.size()
            auto past_raw_buf = make_symlink_reparse_buffer(
                kSymlinkReparseTag, exact_data_len, 2, 8, 0, 0, 0, payload);
            CHECK_FALSE(parse_symlink_reparse_target(past_raw_buf).has_value());

            // uint16 wraparound: 0xFFFE + 0xFFFE would wrap in 16-bit arithmetic
            auto wrap_u16 = make_symlink_reparse_buffer(
                kSymlinkReparseTag, exact_data_len, 0xFFFEu, 0xFFFEu, 0, 0, 0, payload);
            CHECK_FALSE(parse_symlink_reparse_target(wrap_u16).has_value());
        }
    }

    TEST_CASE("is_strict_windows_absolute_path accepts drive-rooted/UNC paths and rejects relative")
    {
        CHECK(is_strict_windows_absolute_path(R"(C:\a.exe)"));
        CHECK(is_strict_windows_absolute_path("c:/a.exe"));
        CHECK(is_strict_windows_absolute_path(R"(Z:\Program Files\securefs\securefs.exe)"));
        CHECK(is_strict_windows_absolute_path(R"(\\server\share\a.exe)"));
        CHECK(is_strict_windows_absolute_path(R"(\\?\C:\a.exe)"));

        CHECK_FALSE(is_strict_windows_absolute_path(""));
        CHECK_FALSE(is_strict_windows_absolute_path("cmd.exe"));
        CHECK_FALSE(is_strict_windows_absolute_path(R"(.\a.exe)"));
        CHECK_FALSE(is_strict_windows_absolute_path(R"(sub\a.exe)"));
        CHECK_FALSE(is_strict_windows_absolute_path("C:rel.exe"));
        CHECK_FALSE(is_strict_windows_absolute_path(R"(1:\a.exe)"));
        CHECK_FALSE(is_strict_windows_absolute_path(R"(\single)"));
        CHECK_FALSE(is_strict_windows_absolute_path("C:"));
        CHECK_FALSE(is_strict_windows_absolute_path("/usr/bin/securefs"));
        CHECK_FALSE(is_strict_windows_absolute_path(std::string_view("C:\\a.exe\0evil", 13)));
        CHECK_FALSE(is_strict_windows_absolute_path(std::string_view("\\\\server\\a\0b", 12)));
    }
}    // namespace
}    // namespace securefs
