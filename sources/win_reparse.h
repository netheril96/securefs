#pragma once

#include "myutils.h"
#include "unicode_facade.h"

#include <absl/types/span.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace securefs
{
inline constexpr uint32_t kSymlinkReparseTag = 0xA000000Cu;    // IO_REPARSE_TAG_SYMLINK
inline constexpr size_t kReparseHeaderSize
    = 8;    // ReparseTag[4] + ReparseDataLength[2] + Reserved[2]
inline constexpr size_t kSymlinkSubHeaderSize
    = 12;    // SubstituteNameOffset[2] + SubstituteNameLength[2] + PrintNameOffset[2] +
             // PrintNameLength[2] + Flags[4]
inline constexpr size_t kSymlinkReparseHeaderSize = kReparseHeaderSize + kSymlinkSubHeaderSize;

inline std::optional<std::string> parse_symlink_reparse_target(absl::Span<const byte> raw_buffer)
{
    if (raw_buffer.size() < kSymlinkReparseHeaderSize)
    {
        return std::nullopt;
    }

    const uint32_t reparse_tag = from_little_endian<uint32_t>(raw_buffer.data());
    if (reparse_tag != kSymlinkReparseTag)
    {
        return std::nullopt;
    }

    const uint16_t reparse_data_length = from_little_endian<uint16_t>(raw_buffer.data() + 4);
    const uint16_t sub_name_offset = from_little_endian<uint16_t>(raw_buffer.data() + 8);
    const uint16_t sub_name_length = from_little_endian<uint16_t>(raw_buffer.data() + 10);

    if ((sub_name_offset % 2) != 0 || (sub_name_length % 2) != 0)
    {
        return std::nullopt;
    }

    const size_t data_len = static_cast<size_t>(reparse_data_length);
    const size_t offset = static_cast<size_t>(sub_name_offset);
    const size_t length = static_cast<size_t>(sub_name_length);

    if (kReparseHeaderSize + data_len > raw_buffer.size())
    {
        return std::nullopt;
    }
    if (kSymlinkSubHeaderSize + offset + length > data_len)
    {
        return std::nullopt;
    }
    if (kSymlinkReparseHeaderSize + offset + length > raw_buffer.size())
    {
        return std::nullopt;
    }

    const size_t char_count = length / 2;
    std::u16string utf16_target(char_count, u'\0');
    const byte* path_bytes = raw_buffer.data() + kSymlinkReparseHeaderSize + offset;
    for (size_t i = 0; i < char_count; ++i)
    {
        utf16_target[i] = static_cast<char16_t>(from_little_endian<uint16_t>(path_bytes + i * 2));
    }
    return unicode::utf16_to_utf8(utf16_target);
}

inline bool is_strict_windows_absolute_path(std::string_view p) noexcept
{
    if (p.empty() || p.find('\0') != std::string_view::npos)
    {
        return false;
    }
    if (p.size() >= 2 && p[0] == '\\' && p[1] == '\\')
    {
        return true;
    }
    const bool is_ascii_alpha = (p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z');
    if (p.size() >= 3 && is_ascii_alpha && p[1] == ':' && (p[2] == '\\' || p[2] == '/'))
    {
        return true;
    }
    return false;
}
}    // namespace securefs
