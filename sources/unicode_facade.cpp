#include "unicode_facade.h"

#if defined(SECUREFS_UNICODE_BACKEND_UNI_ALGO) && defined(SECUREFS_UNICODE_BACKEND_ICU)
#error "Cannot enable both uni-algo and ICU Unicode backends simultaneously"
#elif !defined(SECUREFS_UNICODE_BACKEND_UNI_ALGO) && !defined(SECUREFS_UNICODE_BACKEND_ICU)
#error                                                                                             \
    "Exactly one of SECUREFS_UNICODE_BACKEND_UNI_ALGO or SECUREFS_UNICODE_BACKEND_ICU must be defined"
#endif

#if defined(SECUREFS_UNICODE_BACKEND_UNI_ALGO)

#include <uni_algo/all.h>

namespace securefs::unicode
{
namespace
{
    constexpr bool is_unicode_scalar(char32_t cp) noexcept
    {
        return cp <= 0x10FFFFu && (cp < 0xD800u || cp > 0xDFFFu);
    }
}    // namespace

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

#else

#error "ICU Unicode backend is not yet implemented"

#endif
