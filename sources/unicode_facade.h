#pragma once

#include <string>
#include <string_view>

namespace securefs::unicode
{
// Human-readable backend identifier for `securefs version` (e.g. "uni-algo" or "ICU 76.1").
std::string backend_version();

// UTF-8 <-> UTF-16 conversions (ill-formed sequences replaced with U+FFFD).
std::u16string utf8_to_utf16(std::string_view input);
std::string utf16_to_utf8(std::u16string_view input);

// UTF-32 -> UTF-8 conversion and graphic-character predicate (used by B-tree property tests).
std::string utf32_to_utf8(std::u32string_view input);
bool is_graphic_codepoint(char32_t cp) noexcept;

// Unicode Normalization Form C / D on UTF-8 (ill-formed UTF-8 replaced with U+FFFD).
std::string to_nfc_utf8(std::string_view input);
std::string to_nfd_utf8(std::string_view input);

// Unicode Default Case Folding on UTF-8 (full case folding: 'ß' -> "ss", 'İ' -> "i\u0307").
std::string to_casefold_utf8(std::string_view input);

// Case-insensitive comparison of UTF-8 strings in Unicode code-point order
// (consistent with unsigned UTF-8 byte comparison of Default-Case-Folded strings).
int caseless_compare_utf8(std::string_view a, std::string_view b);
}    // namespace securefs::unicode
