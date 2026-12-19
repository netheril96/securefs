#include "crypto.h"
#include "exceptions.h"
#include "mystring.h"
#include "myutils.h"
#include "platform.h"
#include <doctest/doctest.h>

#include <cryptopp/base32.h>
#include <uni_algo/all.h>

#include <array>
#include <string>
#include <string_view>
#include <vector>

TEST_CASE("Test endian")
{
    using namespace securefs;

    uint32_t a = 0xABCDEF;
    byte raw[4];
    to_little_endian(a, raw);
    REQUIRE(raw[0] == 0xEF);
    REQUIRE(raw[1] == 0xCD);
    REQUIRE(raw[2] == 0xAB);
    REQUIRE(raw[3] == 0);
    REQUIRE(from_little_endian<uint32_t>(raw) == 0xABCDEF);
}

TEST_CASE("Test conversion of hex")
{
    securefs::id_type id;
    securefs::generate_random(id.data(), id.size());
    auto hex = securefs::hexify(id);
    securefs::id_type id_copy;
    securefs::parse_hex(hex, id_copy.data(), id_copy.size());
    REQUIRE(memcmp(id.data(), id_copy.data(), id.size()) == 0);
}

TEST_CASE("Base32")
{
    CryptoPP::Base32Encoder enc;
    const byte from[] = "hello";
    byte out[256] = {}, out2[256] = {};
    enc.Put(from, sizeof(from));
    enc.MessageEnd();
    enc.Get(out, sizeof(out));

    enc.Initialize();
    enc.Put(from, sizeof(from));
    enc.MessageEnd();
    enc.Get(out2, sizeof(out2));
    CAPTURE(out);
    CAPTURE(out2);
    REQUIRE(strcmp((char*)out, (char*)out2) == 0);
}

TEST_CASE("our base32")
{
    std::string input, output, decoded;
    input.reserve(128);
    for (size_t i = 0; i < 128; ++i)
    {
        if (i > 0)
        {
            input.resize(i, 0);
            securefs::generate_random((byte*)input.data(), i);
        }
        securefs::base32_encode((const byte*)input.data(), i, output);
        CAPTURE(output);
        securefs::base32_decode(output.data(), output.size(), decoded);
        CHECK(input == decoded);
    }
}

TEST_CASE("our base32 against CryptoPP")
{
    std::string input, output;
    char buffer[4000];
    input.reserve(128);
    for (size_t i = 0; i < 128; ++i)
    {
        if (i > 0)
        {
            input.resize(i, 0);
            securefs::generate_random((byte*)input.data(), i);
        }
        securefs::base32_encode((const byte*)input.data(), i, output);

        CryptoPP::Base32Encoder enc;
        enc.Put((const byte*)input.data(), input.size());
        enc.MessageEnd();
        memset(buffer, 0, sizeof(buffer));
        enc.Get((byte*)buffer, sizeof(buffer));
        CHECK(output == buffer);
    }
}

TEST_CASE("is_ascii")
{
    REQUIRE(securefs::is_ascii(""));
    REQUIRE(securefs::is_ascii("a"));
    REQUIRE(securefs::is_ascii("abd;df-135j~"));
    REQUIRE(securefs::is_ascii("\x7f"));
    REQUIRE(securefs::is_ascii("abc\x11"));

    REQUIRE(!securefs::is_ascii("\xe8\xb0\xb7\xe6\xad\x8c"));
    REQUIRE(!securefs::is_ascii("\x41\xcc\x88\x66\x66\x69\x6e"));
    REQUIRE(!securefs::is_ascii("\x80"));
}

TEST_CASE("base32_encode and base32_decode edge cases and validation")
{
    using namespace securefs;

    SUBCASE("empty, single byte, and 0..6 byte boundaries")
    {
        const std::vector<std::string> inputs = {
            "",
            std::string("\x00", 1),
            std::string("\xff", 1),
            "a",
            "ab",
            "abc",
            "abcd",
            "abcde",
            "abcdef",
            std::string(5, '\0'),
            std::string(6, '\xff'),
        };

        for (const auto& raw : inputs)
        {
            std::string encoded = "stale-encode";
            base32_encode(reinterpret_cast<const byte*>(raw.data()), raw.size(), encoded);
            if (raw.empty())
            {
                CHECK(encoded.empty());
            }

            std::string decoded = "stale-decode";
            base32_decode(encoded.data(), encoded.size(), decoded);
            CHECK(decoded == raw);
        }
    }

    SUBCASE("output buffer is overwritten cleanly when reusing non-empty strings")
    {
        std::string encoded = "preexisting_encoded_content";
        const std::string empty_raw;
        base32_encode(nullptr, 0, encoded);
        CHECK(encoded.empty());

        std::string decoded = "preexisting_decoded_content";
        base32_decode("", 0, decoded);
        CHECK(decoded.empty());

        const std::string small_raw = "hi";
        encoded = "much_longer_previous_buffer_contents";
        base32_encode(reinterpret_cast<const byte*>(small_raw.data()), small_raw.size(), encoded);
        decoded = "much_longer_previous_buffer_contents";
        base32_decode(encoded.data(), encoded.size(), decoded);
        CHECK(decoded == small_raw);
    }

    SUBCASE("case-insensitive decoding and valid 8/9 digits")
    {
        const std::string raw = "Hello89!";
        std::string upper_encoded;
        base32_encode(reinterpret_cast<const byte*>(raw.data()), raw.size(), upper_encoded);

        std::string lower_encoded = upper_encoded;
        for (char& c : lower_encoded)
        {
            if (c >= 'A' && c <= 'Z')
            {
                c = static_cast<char>(c - 'A' + 'a');
            }
        }

        std::string decoded;
        base32_decode(lower_encoded.data(), lower_encoded.size(), decoded);
        CHECK(decoded == raw);

        // '8' and '9' are valid symbols in this base32 alphabet (indices 30 and 31).
        std::string digit_decoded;
        base32_decode("89898989", 8, digit_decoded);
        CHECK(digit_decoded.size() == 5);
    }

    SUBCASE("embedded NUL bytes are rejected at start, middle, and end")
    {
        std::string out;
        const std::string at_start("\0AAAAAAA", 8);
        const std::string in_middle("AAAA\0AAA", 8);
        const std::string at_end("AAAAAAA\0", 8);
        const std::string short_nul("\0A", 2);

        CHECK_THROWS_AS(base32_decode(at_start.data(), at_start.size(), out),
                        InvalidArgumentException);
        CHECK_THROWS_AS(base32_decode(in_middle.data(), in_middle.size(), out),
                        InvalidArgumentException);
        CHECK_THROWS_AS(base32_decode(at_end.data(), at_end.size(), out), InvalidArgumentException);
        CHECK_THROWS_AS(base32_decode(short_nul.data(), short_nul.size(), out),
                        InvalidArgumentException);
    }

    SUBCASE("invalid base32 characters are rejected")
    {
        std::string out;
        // '0', '1', 'L', 'O', 'l', 'o', '=', space, punctuation, and non-ASCII bytes are invalid.
        const std::vector<std::string> invalid_inputs = {
            "00",
            "11",
            "LL",
            "OO",
            "ll",
            "oo",
            "AA==",
            "A A",
            "AA\nA",
            "\x80\x80",
            "\xff\xff",
        };
        for (const auto& bad : invalid_inputs)
        {
            CAPTURE(bad);
            CHECK_THROWS_AS(base32_decode(bad.data(), bad.size(), out), InvalidArgumentException);
        }
    }
}

TEST_CASE("parse_hex validation and edge cases")
{
    using namespace securefs;

    SUBCASE("valid lowercase hex and empty input")
    {
        const auto empty_vec = parse_hex("");
        CHECK(empty_vec.empty());
        parse_hex("", nullptr, 0);

        const std::string_view all_digits = "0123456789abcdef";
        const auto parsed = parse_hex(all_digits);
        REQUIRE(parsed.size() == 8);
        CHECK(parsed == std::vector<byte>{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef});

        std::array<byte, 8> buf{};
        parse_hex(all_digits, buf.data(), buf.size());
        CHECK(std::vector<byte>(buf.begin(), buf.end()) == parsed);
    }

    SUBCASE("odd length and output length mismatch")
    {
        CHECK_THROWS_AS(parse_hex("a"), InvalidArgumentException);
        CHECK_THROWS_AS(parse_hex("abc"), InvalidArgumentException);

        byte buf[4] = {};
        CHECK_THROWS_AS(parse_hex("a", buf, 1), InvalidArgumentException);
        CHECK_THROWS_AS(parse_hex("aabb", buf, 1), InvalidArgumentException);
        CHECK_THROWS_AS(parse_hex("aabb", buf, 3), InvalidArgumentException);
        CHECK_THROWS_AS(parse_hex("", buf, 1), InvalidArgumentException);
    }

    SUBCASE("uppercase and invalid hex characters are rejected")
    {
        const std::vector<std::string> invalid_hex = {
            "ABCDEF",
            "0A",
            "aF",
            "g0",
            "0g",
            "/0",
            "0/",
            ":0",
            "0:",
            "`0",
            "0`",
            std::string("\0a", 2),
            std::string("a\0", 2),
            "\x80\x80",
        };
        for (const auto& bad : invalid_hex)
        {
            CAPTURE(bad);
            CHECK_THROWS_AS(parse_hex(bad), InvalidArgumentException);
            std::array<byte, 4> buf{};
            CHECK_THROWS_AS(parse_hex(bad, buf.data(), bad.size() / 2), InvalidArgumentException);
        }
    }
}

TEST_CASE("string comparison functions")
{
    using namespace securefs;

    auto sign_of = [](int v) -> int { return (v > 0) - (v < 0); };

    SUBCASE("empty, equal, and prefix ordering across all 4 comparators")
    {
        const std::array<int (*)(std::string_view, std::string_view), 4> comparators = {
            &binary_compare,
            &case_insensitive_compare,
            &uni_norm_insensitive_compare,
            &case_uni_norm_insensitve_compare,
        };

        for (auto cmp : comparators)
        {
            CHECK(cmp("", "") == 0);
            CHECK(cmp("abc", "abc") == 0);
            CHECK(cmp("", "a") < 0);
            CHECK(cmp("a", "") > 0);
            CHECK(cmp("ab", "abc") < 0);
            CHECK(cmp("abc", "ab") > 0);

            const std::vector<std::string> ordered = {"", "a", "ab", "b", "ba"};
            for (size_t i = 0; i < ordered.size(); ++i)
            {
                CHECK(cmp(ordered[i], ordered[i]) == 0);
                for (size_t j = i + 1; j < ordered.size(); ++j)
                {
                    CHECK(cmp(ordered[i], ordered[j]) < 0);
                    CHECK(cmp(ordered[j], ordered[i]) > 0);
                }
            }
        }
    }

    SUBCASE("case folding and NFC/NFD normalization semantics")
    {
        // ASCII case folding
        CHECK(binary_compare("A", "a") < 0);
        CHECK(uni_norm_insensitive_compare("A", "a") < 0);
        CHECK(case_insensitive_compare("A", "a") == 0);
        CHECK(case_uni_norm_insensitve_compare("A", "a") == 0);

        // Unicode case folding: 'ß' (U+00DF) vs "SS", 'é' (U+00E9) vs 'É' (U+00C9)
        CHECK(binary_compare("\xC3\x9F", "SS") != 0);
        CHECK(uni_norm_insensitive_compare("\xC3\x9F", "SS") != 0);
        CHECK(case_insensitive_compare("\xC3\x9F", "SS") == 0);
        CHECK(case_uni_norm_insensitve_compare("\xC3\x9F", "SS") == 0);

        CHECK(binary_compare("\xC3\xA9", "\xC3\x89") != 0);
        CHECK(uni_norm_insensitive_compare("\xC3\xA9", "\xC3\x89") != 0);
        CHECK(case_insensitive_compare("\xC3\xA9", "\xC3\x89") == 0);
        CHECK(case_uni_norm_insensitve_compare("\xC3\xA9", "\xC3\x89") == 0);

        // Turkish capital I with dot above: U+0130 ('İ') case-folds to "i\u0307" (not plain "i").
        CHECK(case_insensitive_compare("\xC4\xB0", "i\xCC\x87") == 0);
        CHECK(case_uni_norm_insensitve_compare("\xC4\xB0", "i\xCC\x87") == 0);
        CHECK(case_insensitive_compare("\xC4\xB0", "i") != 0);
        CHECK(case_uni_norm_insensitve_compare("\xC4\xB0", "i") != 0);

        // NFC ("\xC3\xA9") vs NFD ("e\xCC\x81")
        CHECK(binary_compare("e\xCC\x81", "\xC3\xA9") != 0);
        CHECK(case_insensitive_compare("e\xCC\x81", "\xC3\xA9") != 0);
        CHECK(uni_norm_insensitive_compare("e\xCC\x81", "\xC3\xA9") == 0);
        CHECK(case_uni_norm_insensitve_compare("e\xCC\x81", "\xC3\xA9") == 0);

        // Combined case + normalization: "E\xCC\x81" vs "\xC3\xA9"
        CHECK(uni_norm_insensitive_compare("E\xCC\x81", "\xC3\xA9") != 0);
        CHECK(case_uni_norm_insensitve_compare("E\xCC\x81", "\xC3\xA9") == 0);
    }

    SUBCASE("ASCII fast-path parity with Unicode slow-path and mixed operands")
    {
        const std::vector<std::string> ascii_samples = {
            "",
            "A",
            "a",
            "Z",
            "z",
            "abc",
            "ABC",
            "ab1",
            "a_b",
            "\x7f",
        };
        for (const auto& a : ascii_samples)
        {
            for (const auto& b : ascii_samples)
            {
                const int norm_expected
                    = una::norm::to_nfd_utf8(a).compare(una::norm::to_nfd_utf8(b));
                CHECK(sign_of(uni_norm_insensitive_compare(a, b)) == sign_of(norm_expected));
                CHECK(sign_of(uni_norm_insensitive_compare(a, b)) == sign_of(binary_compare(a, b)));

                const int case_norm_expected = una::caseless::compare_utf8(
                    una::norm::to_nfd_utf8(a), una::norm::to_nfd_utf8(b));
                CHECK(sign_of(case_uni_norm_insensitve_compare(a, b))
                      == sign_of(case_norm_expected));
                CHECK(sign_of(case_uni_norm_insensitve_compare(a, b))
                      == sign_of(case_insensitive_compare(a, b)));
            }
        }

        // Mixed ASCII + non-ASCII (forces slow path even when one side is ASCII)
        CHECK(uni_norm_insensitive_compare("ab", "ab\xC3\xA9") < 0);
        CHECK(uni_norm_insensitive_compare("ab\xC3\xA9", "ab") > 0);
        CHECK(case_uni_norm_insensitve_compare("AB\xC3\xA9",
                                               "ab"
                                               "e\xCC\x81")
              == 0);
    }

    SUBCASE("invalid UTF-8 inputs do not crash and preserve antisymmetry")
    {
        const std::vector<std::string> samples = {
            "",
            "abc",
            "\xFF",
            "\xC3\x28",
            "\xED\xA0\x80",
            "\x80\x81",
            "a\xFF"
            "b",
        };
        const std::array<int (*)(std::string_view, std::string_view), 4> comparators = {
            &binary_compare,
            &case_insensitive_compare,
            &uni_norm_insensitive_compare,
            &case_uni_norm_insensitve_compare,
        };

        for (auto cmp : comparators)
        {
            for (const auto& a : samples)
            {
                CHECK(cmp(a, a) == 0);
                for (const auto& b : samples)
                {
                    CHECK(sign_of(cmp(a, b)) == -sign_of(cmp(b, a)));
                }
            }
        }
    }
}
