#include "unicode_facade.h"

#if defined(SECUREFS_UNICODE_BACKEND_UNI_ALGO) && defined(SECUREFS_UNICODE_BACKEND_ICU)
#error "Cannot enable both uni-algo and ICU Unicode backends simultaneously"
#elif !defined(SECUREFS_UNICODE_BACKEND_UNI_ALGO) && !defined(SECUREFS_UNICODE_BACKEND_ICU)
#error                                                                                             \
    "Exactly one of SECUREFS_UNICODE_BACKEND_UNI_ALGO or SECUREFS_UNICODE_BACKEND_ICU must be defined"
#endif

namespace securefs::unicode
{
namespace
{
    constexpr bool is_unicode_scalar(char32_t cp) noexcept
    {
        return cp <= 0x10FFFFu && (cp < 0xD800u || cp > 0xDFFFu);
    }
}    // namespace
}    // namespace securefs::unicode

#if defined(SECUREFS_UNICODE_BACKEND_UNI_ALGO)

#include <uni_algo/all.h>

namespace securefs::unicode
{
std::string backend_version() { return "uni-algo"; }

std::u16string utf8_to_utf16(std::string_view input)
{
    if (input.empty())
    {
        return {};
    }
    return una::utf8to16<char, char16_t>(input);
}

std::string utf16_to_utf8(std::u16string_view input)
{
    if (input.empty())
    {
        return {};
    }
    return una::utf16to8<char16_t, char>(input);
}

std::string utf32_to_utf8(std::u32string_view input)
{
    if (input.empty())
    {
        return {};
    }
    return una::utf32to8<char32_t, char>(input);
}

bool is_graphic_codepoint(char32_t cp) noexcept
{
    return is_unicode_scalar(cp) && una::codepoint::prop(cp).Graphic();
}

std::string to_nfc_utf8(std::string_view input)
{
    if (input.empty())
    {
        return {};
    }
    return una::norm::to_nfc_utf8(input);
}

std::string to_nfd_utf8(std::string_view input)
{
    if (input.empty())
    {
        return {};
    }
    return una::norm::to_nfd_utf8(input);
}

std::string to_casefold_utf8(std::string_view input)
{
    if (input.empty())
    {
        return {};
    }
    return una::cases::to_casefold_utf8(input);
}

int caseless_compare_utf8(std::string_view a, std::string_view b)
{
    if (a.empty())
    {
        return b.empty() ? 0 : -1;
    }
    if (b.empty())
    {
        return 1;
    }
    return una::caseless::compare_utf8(a, b);
}
}    // namespace securefs::unicode

#elif defined(SECUREFS_UNICODE_BACKEND_ICU)

#include <unicode/normalizer2.h>
#include <unicode/uchar.h>
#include <unicode/unistr.h>
#include <unicode/utf.h>
#include <unicode/utf8.h>
#include <unicode/uversion.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <new>
#include <stdexcept>
#include <type_traits>

namespace securefs::unicode
{
static_assert(std::is_same_v<UChar, char16_t>);

namespace
{
    int32_t checked_icu_len(size_t n)
    {
        if (n > static_cast<size_t>(std::numeric_limits<int32_t>::max()))
        {
            throw std::length_error("Input string length exceeds ICU int32_t limit");
        }
        return static_cast<int32_t>(n);
    }

    icu::UnicodeString decode_utf8_checked(std::string_view input)
    {
        if (input.empty())
        {
            return {};
        }
        icu::UnicodeString result = icu::UnicodeString::fromUTF8(
            icu::StringPiece(input.data(), checked_icu_len(input.size())));
        if (result.isBogus())
        {
            throw std::bad_alloc();
        }
        return result;
    }

    icu::UnicodeString decode_utf16_checked(std::u16string_view input)
    {
        if (input.empty())
        {
            return {};
        }
        icu::UnicodeString result(input.data(), checked_icu_len(input.size()));
        if (result.isBogus())
        {
            throw std::bad_alloc();
        }
        return result;
    }

    std::string encode_utf8_checked(const icu::UnicodeString& str)
    {
        if (str.isBogus())
        {
            throw std::bad_alloc();
        }
        if (str.isEmpty())
        {
            return {};
        }
        std::string out;
        str.toUTF8String(out);
        return out;
    }

    std::string normalize_utf8(std::string_view input,
                               const icu::Normalizer2* (*getter)(UErrorCode&),
                               const char* form_name)
    {
        if (input.empty())
        {
            return {};
        }
        const icu::UnicodeString u16 = decode_utf8_checked(input);
        UErrorCode err = U_ZERO_ERROR;
        const icu::Normalizer2* normalizer = getter(err);
        if (U_FAILURE(err) || normalizer == nullptr)
        {
            throw std::runtime_error(std::string("Failed to obtain ICU ") + form_name
                                     + " normalizer: " + u_errorName(err));
        }
        err = U_ZERO_ERROR;
        icu::UnicodeString normed;
        normalizer->normalize(u16, normed, err);
        if (U_FAILURE(err) || normed.isBogus())
        {
            throw std::runtime_error(std::string("ICU ") + form_name
                                     + " normalization failed: " + u_errorName(err));
        }
        return encode_utf8_checked(normed);
    }
}    // namespace

std::string backend_version() { return std::string("ICU " U_ICU_VERSION); }

std::u16string utf8_to_utf16(std::string_view input)
{
    if (input.empty())
    {
        return {};
    }
    const icu::UnicodeString u16 = decode_utf8_checked(input);
    if (u16.isEmpty())
    {
        return {};
    }
    return std::u16string(u16.getBuffer(), static_cast<size_t>(u16.length()));
}

std::string utf16_to_utf8(std::u16string_view input)
{
    if (input.empty())
    {
        return {};
    }
    return encode_utf8_checked(decode_utf16_checked(input));
}

std::string utf32_to_utf8(std::u32string_view input)
{
    if (input.empty())
    {
        return {};
    }
    std::string out;
    out.reserve(input.size());
    for (char32_t cp : input)
    {
        const UChar32 scalar
            = is_unicode_scalar(cp) ? static_cast<UChar32>(cp) : static_cast<UChar32>(0xFFFD);
        std::array<uint8_t, 4> buf{};
        int32_t len = 0;
        U8_APPEND_UNSAFE(buf.data(), len, scalar);
        out.append(reinterpret_cast<const char*>(buf.data()), static_cast<size_t>(len));
    }
    return out;
}

bool is_graphic_codepoint(char32_t cp) noexcept
{
    constexpr uint32_t kGraphicMask
        = U_GC_L_MASK | U_GC_M_MASK | U_GC_N_MASK | U_GC_P_MASK | U_GC_S_MASK | U_GC_ZS_MASK;
    return is_unicode_scalar(cp) && ((U_GET_GC_MASK(static_cast<UChar32>(cp)) & kGraphicMask) != 0);
}

std::string to_nfc_utf8(std::string_view input)
{
    return normalize_utf8(input, &icu::Normalizer2::getNFCInstance, "NFC");
}

std::string to_nfd_utf8(std::string_view input)
{
    return normalize_utf8(input, &icu::Normalizer2::getNFDInstance, "NFD");
}

std::string to_casefold_utf8(std::string_view input)
{
    if (input.empty())
    {
        return {};
    }
    icu::UnicodeString u16 = decode_utf8_checked(input);
    u16.foldCase(U_FOLD_CASE_DEFAULT);
    if (u16.isBogus())
    {
        throw std::bad_alloc();
    }
    return encode_utf8_checked(u16);
}

int caseless_compare_utf8(std::string_view a, std::string_view b)
{
    if (a.empty())
    {
        return b.empty() ? 0 : -1;
    }
    if (b.empty())
    {
        return 1;
    }
    const icu::UnicodeString ua = decode_utf8_checked(a);
    const icu::UnicodeString ub = decode_utf8_checked(b);
    return static_cast<int>(ua.caseCompare(ub, U_FOLD_CASE_DEFAULT | U_COMPARE_CODE_POINT_ORDER));
}
}    // namespace securefs::unicode

#endif
