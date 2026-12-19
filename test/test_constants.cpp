#include <doctest/doctest.h>

#include "constants.h"

#include <iterator>

TEST_CASE("Test constants")
{
    using namespace securefs;

    constexpr unsigned kAllOptions[] = {
        kOptionNoAuthentication,
        kOptionReadOnly,
        kOptionStoreTime,
        kOptionCaseFoldFileName,
        kOptionNFCFileName,
        kOptionSkipDotDot,
        kOptionNoNameTranslation,
        kOptionLongNameComponent,
    };

    static_assert(std::size(kAllOptions) == 8);

    for (size_t i = 0; i < std::size(kAllOptions); ++i)
    {
        const unsigned opt = kAllOptions[i];
        CHECK(opt != 0u);
        CHECK((opt & (opt - 1u)) == 0u);

        for (size_t j = i + 1; j < std::size(kAllOptions); ++j)
        {
            CHECK((opt & kAllOptions[j]) == 0u);
        }
    }
}
