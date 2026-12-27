#include "crypto.h"
#include "exceptions.h"
#include "mystring.h"
#include "myutils.h"
#include "platform.h"
#include "test_common.h"
#include "unicode_facade.h"
#include <doctest/doctest.h>

#include <cryptopp/base32.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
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

    SUBCASE("invalid unpadded base32 lengths throw InvalidArgumentException")
    {
        std::string out;
        for (const size_t bad_len :
             {size_t{1}, size_t{3}, size_t{6}, size_t{9}, size_t{11}, size_t{14}})
        {
            CAPTURE(bad_len);
            const std::string all_a(bad_len, 'A');
            const std::string all_9(bad_len, '9');
            const std::string all_lower(bad_len, 'a');
            CHECK_THROWS_AS(base32_decode(all_a.data(), all_a.size(), out),
                            InvalidArgumentException);
            CHECK_THROWS_AS(base32_decode(all_9.data(), all_9.size(), out),
                            InvalidArgumentException);
            CHECK_THROWS_AS(base32_decode(all_lower.data(), all_lower.size(), out),
                            InvalidArgumentException);
        }
    }

    SUBCASE("non-canonical trailing bits are rejected across all remainder classes")
    {
        constexpr std::string_view kAlphabet = "ABCDEFGHIJKMNPQRSTUVWXYZ23456789";
        static_assert(kAlphabet.size() == 32);

        struct RemainderCase
        {
            size_t byte_len;
            size_t expected_rem;
            unsigned trailing_bits;
        };

        const std::array<RemainderCase, 8> cases = {{
            {1, 2, 2},
            {2, 4, 4},
            {3, 5, 1},
            {4, 7, 3},
            {6, 2, 2},
            {7, 4, 4},
            {8, 5, 1},
            {9, 7, 3},
        }};

        for (const auto& tc : cases)
        {
            const std::array<std::string, 3> payloads = {
                std::string(tc.byte_len, '\x00'),
                std::string(tc.byte_len, '\xff'),
                [&]()
                {
                    std::string s(tc.byte_len, '\0');
                    for (size_t i = 0; i < tc.byte_len; ++i)
                    {
                        s[i] = static_cast<char>((i * 0x5Au + 0xA5u) & 0xFFu);
                    }
                    return s;
                }(),
            };

            for (const auto& raw : payloads)
            {
                std::string canonical;
                base32_encode(reinterpret_cast<const byte*>(raw.data()), raw.size(), canonical);
                REQUIRE(canonical.size() % 8 == tc.expected_rem);

                std::string decoded;
                base32_decode(canonical.data(), canonical.size(), decoded);
                CHECK(decoded == raw);

                const size_t pos = kAlphabet.find(canonical.back());
                REQUIRE(pos != std::string_view::npos);
                const unsigned canonical_group = static_cast<unsigned>(pos);
                const unsigned trailing_mask = (1u << tc.trailing_bits) - 1u;
                REQUIRE((canonical_group & trailing_mask) == 0u);

                for (unsigned bad_bits = 1u; bad_bits <= trailing_mask; ++bad_bits)
                {
                    std::string mutated = canonical;
                    mutated.back() = kAlphabet[canonical_group | bad_bits];
                    CAPTURE(tc.byte_len);
                    CAPTURE(tc.expected_rem);
                    CAPTURE(bad_bits);
                    CAPTURE(mutated);

                    std::string out;
                    CHECK_THROWS_AS(base32_decode(mutated.data(), mutated.size(), out),
                                    InvalidArgumentException);

                    if (mutated.back() >= 'A' && mutated.back() <= 'Z')
                    {
                        mutated.back() = static_cast<char>(mutated.back() - 'A' + 'a');
                        CHECK_THROWS_AS(base32_decode(mutated.data(), mutated.size(), out),
                                        InvalidArgumentException);
                    }
                }
            }
        }
    }

    SUBCASE("canonical round-trips succeed across all length classes and reference fixtures")
    {
        for (size_t byte_len = 0; byte_len <= 20; ++byte_len)
        {
            std::string raw(byte_len, '\0');
            for (size_t i = 0; i < byte_len; ++i)
            {
                raw[i] = static_cast<char>((i * 37u + 13u) & 0xFFu);
            }
            std::string encoded;
            base32_encode(reinterpret_cast<const byte*>(raw.data()), raw.size(), encoded);
            std::string decoded;
            base32_decode(encoded.data(), encoded.size(), decoded);
            CHECK(decoded == raw);
        }

        const std::array<std::string_view, 8> reference_names = {
            "A2GUH632MZF6S8TQ9RQSSRDZRYT3DS5UDYDN86CM",
            "A8QMWPP32A5PPV7K5PCM52AQ93USB2XVIHVNDNRC9HKN85KJG9WQKDXF7XAA",
            "AVJJUV8EC2NXD9HGCTBVKT9R8V68KZEQVR8UA",
            "VGW4SA2UUXC93ER6TQ9AH2T5Q45SF5AGQ5NS",
            "BVF3SIR4PC2HWYASP6R9TRP664I2A8UNB8NJN",
            "W7F4IKJPT6WZ2IH3HGEUURDWSEBGCVPVKB295N65",
            "4TVSJ5JPZ2DCF8J4GXJG9EFNTK9K2QDDPNR8MB3W",
            "XGXEDW8YNXB5QU7CTVCMDUN3HAYBZ6M66BJHQ",
        };
        for (std::string_view name : reference_names)
        {
            std::string decoded;
            base32_decode(name.data(), name.size(), decoded);
            std::string reencoded;
            base32_encode(reinterpret_cast<const byte*>(decoded.data()), decoded.size(), reencoded);
            CHECK(reencoded == name);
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
                const int norm_expected = unicode::to_nfd_utf8(a).compare(unicode::to_nfd_utf8(b));
                CHECK(sign_of(uni_norm_insensitive_compare(a, b)) == sign_of(norm_expected));
                CHECK(sign_of(uni_norm_insensitive_compare(a, b)) == sign_of(binary_compare(a, b)));

                const int case_norm_expected = unicode::caseless_compare_utf8(
                    unicode::to_nfd_utf8(a), unicode::to_nfd_utf8(b));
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

TEST_CASE("PODArray byte sizing for multi-byte and single-byte element types")
{
    using namespace securefs;

    SUBCASE("PODArray<uint32_t, 4>")
    {
        const PODArray<uint32_t, 4> zeros;
        for (size_t i = 0; i < zeros.size(); ++i)
        {
            CHECK(zeros.data()[i] == 0u);
        }

        const PODArray<uint32_t, 4> filled(0x12345678u);
        for (size_t i = 0; i < filled.size(); ++i)
        {
            CHECK(filled.data()[i] == 0x12345678u);
        }

        const uint32_t raw[4] = {0x11223344u, 0x55667788u, 0x99aabbccu, 0xddeeff00u};
        const PODArray<uint32_t, 4> orig(raw, 4);
        CHECK_THROWS_AS((PODArray<uint32_t, 4>(raw, 3)), std::runtime_error);
        CHECK_THROWS_AS((PODArray<uint32_t, 4>(raw, 5)), std::runtime_error);

        // Copy constructor must copy all 16 bytes, not just 4 bytes.
        const PODArray<uint32_t, 4> copied(orig);
        for (size_t i = 0; i < 4; ++i)
        {
            CHECK(copied.data()[i] == raw[i]);
        }
        CHECK(copied == orig);
        CHECK_FALSE(copied != orig);

        // Copy assignment and self-assignment.
        PODArray<uint32_t, 4> assigned;
        assigned = orig;
        for (size_t i = 0; i < 4; ++i)
        {
            CHECK(assigned.data()[i] == raw[i]);
        }
        CHECK(assigned == orig);

        const PODArray<uint32_t, 4>* self_ptr = &assigned;
        assigned = *self_ptr;
        for (size_t i = 0; i < 4; ++i)
        {
            CHECK(assigned.data()[i] == raw[i]);
        }

        // operator== / operator!= must inspect elements beyond byte offset Size (indices 1..3).
        for (size_t idx = 0; idx < 4; ++idx)
        {
            PODArray<uint32_t, 4> mutated(orig);
            mutated.data()[idx] ^= 0x80000000u;
            CHECK(mutated != orig);
            CHECK_FALSE(mutated == orig);
        }
    }

    SUBCASE("PODArray<byte, 16>")
    {
        const PODArray<byte, 16> zeros;
        CHECK(is_all_zeros(zeros.data(), zeros.size()));

        const PODArray<byte, 16> filled(0xA5);
        CHECK(is_all_equal(filled.data(), filled.data() + filled.size(), byte{0xA5}));

        std::array<byte, 16> raw{};
        for (size_t i = 0; i < raw.size(); ++i)
        {
            raw[i] = static_cast<byte>(i + 1);
        }
        const PODArray<byte, 16> a(raw.data(), raw.size());
        PODArray<byte, 16> b(a);
        CHECK(a == b);
        b.data()[15] ^= 1;
        CHECK(a != b);
        b = a;
        CHECK(a == b);
    }
}

TEST_CASE("checked_cast boundaries and error messages")
{
    using namespace securefs;

    CHECK(checked_cast<size_t>(0) == 0u);
    CHECK(checked_cast<size_t>(1) == 1u);
    CHECK(checked_cast<size_t>(std::numeric_limits<int>::max())
          == static_cast<size_t>(std::numeric_limits<int>::max()));
    CHECK_THROWS_AS(checked_cast<size_t>(-1), std::range_error);
    CHECK_THROWS_AS(checked_cast<size_t>(std::numeric_limits<int>::min()), std::range_error);

    CHECK(checked_cast<int>(size_t{0}) == 0);
    CHECK(checked_cast<int>(size_t{1}) == 1);
    const size_t max_int = static_cast<size_t>(std::numeric_limits<int>::max());
    CHECK(checked_cast<int>(max_int) == std::numeric_limits<int>::max());

    for (const size_t bad_val : {max_int + 1, std::numeric_limits<size_t>::max()})
    {
        bool threw = false;
        try
        {
            (void)checked_cast<int>(bad_val);
        }
        catch (const std::range_error& ex)
        {
            threw = true;
            const std::string msg = ex.what();
            CHECK(msg.find("negative int") == std::string::npos);
            CHECK(msg.find("int") != std::string::npos);
            CHECK((msg.find("Overflow") != std::string::npos
                   || msg.find("overflow") != std::string::npos));
        }
        CHECK(threw);
    }
}

TEST_CASE("find_all_ids traverses nested directories and validates .meta files")
{
    using namespace securefs;

    SUBCASE("empty directory")
    {
        testing::TempDir tmp("find_ids_empty_");
        CHECK(find_all_ids(tmp.path()).empty());
    }

    SUBCASE("valid nested .meta files and ignored non-meta files")
    {
        testing::TempDir tmp("find_ids_valid_");
        auto os = tmp.os_service();

        id_type id1, id2, id3;
        for (size_t i = 0; i < id_type::size(); ++i)
        {
            id1.data()[i] = static_cast<byte>(i);
            id2.data()[i] = static_cast<byte>(0x10 + i);
            id3.data()[i] = static_cast<byte>(0x80 + i);
        }
        const std::string hex1 = hexify(id1);
        const std::string hex2 = hexify(id2);
        const std::string hex3 = hexify(id3);

        // 1-level directory layout (like v2/v3/v4): <2-hex>/<62-hex>.meta
        os->ensure_directory(hex1.substr(0, 2), 0755);
        os->open_file_stream(
              hex1.substr(0, 2) + "/" + hex1.substr(2) + ".meta", O_WRONLY | O_CREAT, 0644)
            ->close();
        // Matching data file without .meta extension must be ignored.
        os->open_file_stream(hex1.substr(0, 2) + "/" + hex1.substr(2), O_WRONLY | O_CREAT, 0644)
            ->close();

        // 2-level directory layout (like v1): <2-hex>/<2-hex>/<60-hex>.meta
        os->ensure_directory(hex2.substr(0, 2), 0755);
        os->ensure_directory(hex2.substr(0, 2) + "/" + hex2.substr(2, 2), 0755);
        os->open_file_stream(hex2.substr(0, 2) + "/" + hex2.substr(2, 2) + "/" + hex2.substr(4)
                                 + ".meta",
                             O_WRONLY | O_CREAT,
                             0644)
            ->close();

        // Flat layout with uppercase .META extension (EndsWithIgnoreCase)
        os->open_file_stream(hex3 + ".META", O_WRONLY | O_CREAT, 0644)->close();

        // Unrelated files must be ignored.
        os->open_file_stream(".securefs.json", O_WRONLY | O_CREAT, 0644)->close();
        os->open_file_stream("readme.txt", O_WRONLY | O_CREAT, 0644)->close();

        const auto found = find_all_ids(tmp.path());
        CHECK(found.size() == 3);
        CHECK(found.count(id1) == 1);
        CHECK(found.count(id2) == 1);
        CHECK(found.count(id3) == 1);
    }

    SUBCASE("invalid .meta filename throws")
    {
        testing::TempDir tmp("find_ids_invalid_");
        auto os = tmp.os_service();
        os->open_file_stream("not_a_valid_id.meta", O_WRONLY | O_CREAT, 0644)->close();
        CHECK_THROWS_AS(find_all_ids(tmp.path()), std::runtime_error);
    }
}

TEST_CASE("myutils bit/hash/key helpers")
{
    using namespace securefs;

    SUBCASE("popcount")
    {
        CHECK(popcount(nullptr, 0) == 0);
        const byte zeros[4] = {0, 0, 0, 0};
        CHECK(popcount(zeros, sizeof(zeros)) == 0);
        const byte ones[4] = {0xff, 0xff, 0xff, 0xff};
        CHECK(popcount(ones, sizeof(ones)) == 32);
        const byte mixed[4] = {0xAA, 0x55, 0x01, 0x80};
        CHECK(popcount(mixed, sizeof(mixed)) == 10);
    }

    SUBCASE("to_inode_number and id_hash")
    {
        const id_type zero_id;
        CHECK(to_inode_number(zero_id) == ~uint64_t{0});

        id_type id_one;
        id_one.data()[0] = 1;
        CHECK(to_inode_number(id_one) == ~uint64_t{1});

        id_type id_a, id_b;
        for (size_t i = 0; i < id_type::size(); ++i)
        {
            id_a.data()[i] = static_cast<byte>(i);
            id_b.data()[i] = static_cast<byte>(i);
        }
        id_b.data()[id_type::size() - 1] ^= 0x01;

        id_hash hasher;
        size_t expected_a = 0;
        std::memcpy(&expected_a, id_a.data() + (id_type::size() - sizeof(size_t)), sizeof(size_t));
        CHECK(hasher(id_a) == expected_a);
        CHECK(hasher(id_a) != hasher(id_b));

        std::unordered_set<id_type, id_hash> id_set;
        id_set.insert(zero_id);
        id_set.insert(id_a);
        id_set.insert(id_b);
        CHECK(id_set.size() == 3);
    }

    SUBCASE("is_all_zeros and is_all_equal")
    {
        const byte buf[4] = {0, 0, 0, 0};
        CHECK(is_all_zeros(nullptr, 0));
        CHECK(is_all_zeros(buf, sizeof(buf)));

        const byte nz_start[3] = {1, 0, 0};
        const byte nz_mid[3] = {0, 2, 0};
        const byte nz_end[3] = {0, 0, 3};
        CHECK_FALSE(is_all_zeros(nz_start, sizeof(nz_start)));
        CHECK_FALSE(is_all_zeros(nz_mid, sizeof(nz_mid)));
        CHECK_FALSE(is_all_zeros(nz_end, sizeof(nz_end)));

        const int empty_arr[1] = {42};
        CHECK(is_all_equal(empty_arr, empty_arr, 99));
        const int eq_arr[3] = {7, 7, 7};
        CHECK(is_all_equal(eq_arr, eq_arr + 3, 7));
        CHECK_FALSE(is_all_equal(eq_arr, eq_arr + 3, 8));
        const int diff_arr[3] = {7, 8, 7};
        CHECK_FALSE(is_all_equal(diff_arr, diff_arr + 3, 7));
    }

    SUBCASE("warn_if_key_not_random does not throw")
    {
        const key_type zero_key;
        const key_type ones_key(0xff);
        key_type random_key;
        generate_random(random_key.data(), random_key.size());

        warn_if_key_not_random(zero_key, __FILE__, __LINE__);
        warn_if_key_not_random(ones_key, __FILE__, __LINE__);
        warn_if_key_not_random(random_key, __FILE__, __LINE__);
        warn_if_key_not_random(zero_key.data(), zero_key.size(), __FILE__, __LINE__);
        warn_if_key_not_random(nullptr, 0, __FILE__, __LINE__);
    }

    SUBCASE("PODArray automatic alignment without tail padding")
    {
        static_assert(sizeof(PODArray<byte, 16>) == 16);
        static_assert(sizeof(PODArray<byte, 32>) == 32);
        static_assert(sizeof(PODArray<byte, 12>) == 12);
        static_assert(sizeof(PODArray<uint32_t, 4>) == 16);
        static_assert(sizeof(std::array<key_type, 4>) == 4 * KEY_LENGTH);
        static_assert(alignof(PODArray<byte, 16>)
                      == std::min<size_t>(16, alignof(std::max_align_t)));
        static_assert(alignof(PODArray<byte, 32>)
                      == std::min<size_t>(32, alignof(std::max_align_t)));
        static_assert(alignof(PODArray<byte, 12>) == 4);
        CHECK(alignof(PODArray<byte, 16>) >= std::min<size_t>(16, alignof(std::max_align_t)));
    }

    SUBCASE("big_endian_modulo")
    {
        auto ref_mod = [](const byte* data, size_t len, uint32_t mod) -> uint32_t
        {
            uint64_t rem = 0;
            for (size_t i = 0; i < len; ++i)
            {
                rem = ((rem << 8) | data[i]) % mod;
            }
            return static_cast<uint32_t>(rem);
        };

        const byte four_raw[4] = {0x12, 0x34, 0x56, 0x78};
        const PODArray<byte, 4> four(four_raw, sizeof(four_raw));
        CHECK(big_endian_modulo(four, 1) == 0);
        CHECK(big_endian_modulo(four, 97) == 0x12345678u % 97u);
        CHECK(big_endian_modulo(four, std::numeric_limits<uint32_t>::max()) == 0x12345678u);
        CHECK_THROWS_AS(big_endian_modulo(four, 0), std::invalid_argument);

        PODArray<byte, 16> max128(0xFF);
        // 2^128 - 1 is divisible by 255, 65535, and 2^32 - 1.
        CHECK(big_endian_modulo(max128, 1) == 0);
        CHECK(big_endian_modulo(max128, 2) == 1);
        CHECK(big_endian_modulo(max128, 255) == 0);
        CHECK(big_endian_modulo(max128, 65535) == 0);
        CHECK(big_endian_modulo(max128, std::numeric_limits<uint32_t>::max()) == 0);
        max128.data()[15] = 0xFE;
        CHECK(big_endian_modulo(max128, std::numeric_limits<uint32_t>::max())
              == std::numeric_limits<uint32_t>::max() - 1);

        PODArray<byte, 16> seq16;
        PODArray<byte, 32> seq32;
        for (size_t i = 0; i < seq32.size(); ++i)
        {
            const byte v = static_cast<byte>(i * 7 + 3);
            seq32.data()[i] = v;
            if (i < seq16.size())
            {
                seq16.data()[i] = v;
            }
        }
        for (uint32_t mod : {1u, 2u, 17u, 256u, 4096u, 65537u, 1000000007u, 0xFFFFFFFFu})
        {
            CHECK(big_endian_modulo(seq16, mod) == ref_mod(seq16.data(), seq16.size(), mod));
            CHECK(big_endian_modulo(seq32, mod) == ref_mod(seq32.data(), seq32.size(), mod));
        }
    }
}

TEST_CASE("unicode facade conversions, normalization, case folding, and adversarial inputs")
{
    namespace uni = securefs::unicode;

    auto sign_of = [](int v) -> int { return (v > 0) - (v < 0); };

    SUBCASE("backend_version reports active backend")
    {
        const std::string version = uni::backend_version();
        CHECK_FALSE(version.empty());
        const bool known_backend = (version == "uni-algo") || (version.rfind("ICU ", 0) == 0);
        CHECK(known_backend);
    }

    SUBCASE("default-constructed empty views (data() == nullptr, size() == 0)")
    {
        const std::string_view empty_u8{};
        const std::u16string_view empty_u16{};
        const std::u32string_view empty_u32{};
        REQUIRE(empty_u8.data() == nullptr);
        REQUIRE(empty_u8.empty());
        REQUIRE(empty_u16.data() == nullptr);
        REQUIRE(empty_u16.empty());
        REQUIRE(empty_u32.data() == nullptr);
        REQUIRE(empty_u32.empty());

        CHECK(uni::utf8_to_utf16(empty_u8).empty());
        CHECK(uni::utf16_to_utf8(empty_u16).empty());
        CHECK(uni::utf32_to_utf8(empty_u32).empty());
        CHECK(uni::to_nfc_utf8(empty_u8).empty());
        CHECK(uni::to_nfd_utf8(empty_u8).empty());
        CHECK(uni::to_casefold_utf8(empty_u8).empty());
        CHECK(uni::caseless_compare_utf8(empty_u8, empty_u8) == 0);
        CHECK(uni::caseless_compare_utf8(empty_u8, "a") < 0);
        CHECK(uni::caseless_compare_utf8("a", empty_u8) > 0);
    }

    SUBCASE("UTF-8 <-> UTF-16 and UTF-32 -> UTF-8 round-trips (ASCII, BMP, supplementary)")
    {
        // ASCII
        const std::string ascii = "hello, securefs 0123!";
        const std::u16string ascii_u16 = uni::utf8_to_utf16(ascii);
        CHECK(ascii_u16 == u"hello, securefs 0123!");
        CHECK(uni::utf16_to_utf8(ascii_u16) == ascii);

        // BMP: 'é' (U+00E9), '日' (U+65E5), '€' (U+20AC)
        const std::string bmp = "caf\xC3\xA9 \xE6\x97\xA5\xE2\x82\xAC";
        const std::u16string bmp_expected = {u'c', u'a', u'f', 0x00E9, u' ', 0x65E5, 0x20AC};
        CHECK(uni::utf8_to_utf16(bmp) == bmp_expected);
        CHECK(uni::utf16_to_utf8(bmp_expected) == bmp);

        // Supplementary: Deseret '𐐀' (U+10400 -> D801 DC00), emoji '🔐' (U+1F510 -> D83D DD10),
        // '🚀' (U+1F680 -> D83D DE80)
        const std::string supp = "\xF0\x90\x90\x80\xF0\x9F\x94\x90\xF0\x9F\x9A\x80";
        const std::u16string supp_expected = {0xD801, 0xDC00, 0xD83D, 0xDD10, 0xD83D, 0xDE80};
        CHECK(uni::utf8_to_utf16(supp) == supp_expected);
        CHECK(uni::utf16_to_utf8(supp_expected) == supp);

        // UTF-32 -> UTF-8 covering ASCII, BMP, and supplementary planes
        const std::u32string u32 = {U'A', 0x00E9, 0x65E5, 0x10400, 0x1F510};
        const std::string u32_expected = "A\xC3\xA9\xE6\x97\xA5\xF0\x90\x90\x80\xF0\x9F\x94\x90";
        CHECK(uni::utf32_to_utf8(u32) == u32_expected);
    }

    SUBCASE("embedded NUL preservation across all facade functions")
    {
        const std::string_view nul_u8("a\0b", 3);
        const std::u16string nul_u16(u"a\0b", 3);
        const std::u32string nul_u32(U"a\0b", 3);

        CHECK(uni::utf8_to_utf16(nul_u8) == nul_u16);
        CHECK(uni::utf16_to_utf8(nul_u16) == nul_u8);
        CHECK(uni::utf32_to_utf8(nul_u32) == nul_u8);

        const std::string_view single_nul("\0", 1);
        CHECK(uni::utf8_to_utf16(single_nul) == std::u16string(u"\0", 1));
        CHECK(uni::utf16_to_utf8(std::u16string_view(u"\0", 1)) == single_nul);
        CHECK(uni::utf32_to_utf8(std::u32string_view(U"\0", 1)) == single_nul);

        // NFC & NFD across embedded NUL
        const std::string_view nfd_with_nul("e\xCC\x81\0"
                                            "e\xCC\x81",
                                            7);
        const std::string_view nfc_with_nul("\xC3\xA9\0\xC3\xA9", 5);
        CHECK(uni::to_nfc_utf8(nfd_with_nul) == nfc_with_nul);
        CHECK(uni::to_nfd_utf8(nfc_with_nul) == nfd_with_nul);

        // Case folding across embedded NUL
        CHECK(uni::to_casefold_utf8(std::string_view("A\0B", 3)) == std::string("a\0b", 3));
        CHECK(uni::to_casefold_utf8(std::string_view("\xC3\x9F\0A", 4)) == std::string("ss\0a", 4));

        // Caseless compare must not truncate at NUL
        const std::string_view a_nul_b("a\0b", 3);
        const std::string_view A_nul_B("A\0B", 3);
        const std::string_view a_nul_c("a\0c", 3);
        const std::string_view just_a("a", 1);

        CHECK(uni::caseless_compare_utf8(a_nul_b, A_nul_B) == 0);
        CHECK(uni::caseless_compare_utf8(a_nul_b, a_nul_c) < 0);
        CHECK(uni::caseless_compare_utf8(a_nul_c, a_nul_b) > 0);
        CHECK(uni::caseless_compare_utf8(just_a, a_nul_b) < 0);
        CHECK(uni::caseless_compare_utf8(a_nul_b, just_a) > 0);
    }

    SUBCASE("noncharacters, surrogate/range boundaries, and Pi/Pf punctuation")
    {
        const std::string kReplacement = "\xEF\xBF\xBD";

        // Valid Unicode scalar values (including noncharacters and surrogate-adjacent boundaries)
        // must encode directly to their UTF-8 byte sequences.
        CHECK(uni::utf32_to_utf8(std::u32string{0xD7FF}) == "\xED\x9F\xBF");
        CHECK(uni::utf32_to_utf8(std::u32string{0xE000}) == "\xEE\x80\x80");
        CHECK(uni::utf32_to_utf8(std::u32string{0xFDD0}) == "\xEF\xB7\x90");
        CHECK(uni::utf32_to_utf8(std::u32string{0xFDEF}) == "\xEF\xB7\xAF");
        CHECK(uni::utf32_to_utf8(std::u32string{0xFFFE}) == "\xEF\xBF\xBE");
        CHECK(uni::utf32_to_utf8(std::u32string{0xFFFF}) == "\xEF\xBF\xBF");
        CHECK(uni::utf32_to_utf8(std::u32string{0x10FFFF}) == "\xF4\x8F\xBF\xBF");

        // Surrogates and out-of-range values must substitute U+FFFD.
        CHECK(uni::utf32_to_utf8(std::u32string{0xD800}) == kReplacement);
        CHECK(uni::utf32_to_utf8(std::u32string{0xDFFF}) == kReplacement);
        CHECK(uni::utf32_to_utf8(std::u32string{0x110000}) == kReplacement);
        CHECK(uni::utf32_to_utf8(std::u32string{0xFFFFFFFF}) == kReplacement);

        // is_graphic_codepoint: noncharacters, controls, surrogates, private-use, and out-of-range
        for (char32_t cp : {char32_t{0x0000},
                            char32_t{0x0009},
                            char32_t{0x000A},
                            char32_t{0x001F},
                            char32_t{0x007F},
                            char32_t{0x0085},
                            char32_t{0x2028},
                            char32_t{0x2029},
                            char32_t{0xD7FF},
                            char32_t{0xD800},
                            char32_t{0xDFFF},
                            char32_t{0xE000},
                            char32_t{0xFDD0},
                            char32_t{0xFDEF},
                            char32_t{0xFFFE},
                            char32_t{0xFFFF},
                            char32_t{0x10FFFF},
                            char32_t{0x110000},
                            char32_t{0xFFFFFFFF}})
        {
            CAPTURE(static_cast<uint32_t>(cp));
            CHECK_FALSE(uni::is_graphic_codepoint(cp));
        }

        // is_graphic_codepoint: space (Zs), letters (L), digits (N), marks (M), symbols (S),
        // and punctuation including Pi ('«' U+00AB) / Pf ('»' U+00BB)
        for (char32_t cp : {char32_t{0x0020},
                            char32_t{0x00A0},
                            char32_t{U'A'},
                            char32_t{0x00E9},
                            char32_t{0x65E5},
                            char32_t{0x10400},
                            char32_t{U'0'},
                            char32_t{0x0660},
                            char32_t{0x0301},
                            char32_t{U'+'},
                            char32_t{0x20AC},
                            char32_t{0x1F510},
                            char32_t{0x00AB},
                            char32_t{0x00BB}})
        {
            CAPTURE(static_cast<uint32_t>(cp));
            CHECK(uni::is_graphic_codepoint(cp));
        }
    }

    SUBCASE("overlong UTF-8, truncated sequences, and unpaired UTF-16 surrogates (maximal subpart)")
    {
        const std::string kR1 = "\xEF\xBF\xBD";
        const std::string kR2 = kR1 + kR1;
        const std::string kR3 = kR2 + kR1;
        const std::string kR4 = kR3 + kR1;
        const std::u16string kU16R1 = {0xFFFD};
        const std::u16string kU16R2 = {0xFFFD, 0xFFFD};
        const std::u16string kU16R3 = {0xFFFD, 0xFFFD, 0xFFFD};
        const std::u16string kU16R4 = {0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD};

        // Overlong UTF-8 sequences: each byte is a maximal subpart of length 1.
        CHECK(uni::utf8_to_utf16("\xC0\xAF") == kU16R2);
        CHECK(uni::utf8_to_utf16("\xE0\x80\xAF") == kU16R3);
        CHECK(uni::utf8_to_utf16("\xF0\x80\x80\xAF") == kU16R4);

        CHECK(uni::to_nfc_utf8("\xC0\xAF") == kR2);
        CHECK(uni::to_nfc_utf8("\xE0\x80\xAF") == kR3);
        CHECK(uni::to_nfc_utf8("\xF0\x80\x80\xAF") == kR4);
        CHECK(uni::to_nfd_utf8("\xC0\xAF") == kR2);
        CHECK(uni::to_nfd_utf8("\xE0\x80\xAF") == kR3);
        CHECK(uni::to_nfd_utf8("\xF0\x80\x80\xAF") == kR4);
        CHECK(uni::to_casefold_utf8("\xC0\xAF") == kR2);
        CHECK(uni::to_casefold_utf8("\xE0\x80\xAF") == kR3);
        CHECK(uni::to_casefold_utf8("\xF0\x80\x80\xAF") == kR4);

        // Truncated valid multi-byte prefixes: entire prefix is a single maximal subpart -> 1 FFFD.
        CHECK(uni::utf8_to_utf16("\xC2") == kU16R1);
        CHECK(uni::utf8_to_utf16("\xE2\x82") == kU16R1);
        CHECK(uni::utf8_to_utf16("\xF0\x9F\x94") == kU16R1);

        CHECK(uni::to_nfc_utf8("\xC2") == kR1);
        CHECK(uni::to_nfc_utf8("\xE2\x82") == kR1);
        CHECK(uni::to_nfc_utf8("\xF0\x9F\x94") == kR1);
        CHECK(uni::to_nfd_utf8("\xC2") == kR1);
        CHECK(uni::to_nfd_utf8("\xE2\x82") == kR1);
        CHECK(uni::to_nfd_utf8("\xF0\x9F\x94") == kR1);
        CHECK(uni::to_casefold_utf8("\xC2") == kR1);
        CHECK(uni::to_casefold_utf8("\xE2\x82") == kR1);
        CHECK(uni::to_casefold_utf8("\xF0\x9F\x94") == kR1);

        // Unpaired UTF-16 surrogates
        CHECK(uni::utf16_to_utf8(std::u16string{0xD800}) == kR1);
        CHECK(uni::utf16_to_utf8(std::u16string{0xDC00}) == kR1);
        CHECK(uni::utf16_to_utf8(std::u16string{0xDC00, 0xD800}) == kR2);
        CHECK(uni::utf16_to_utf8(std::u16string{u'a', 0xD800, u'b'}) == "a" + kR1 + "b");
    }

    SUBCASE("NFC/NFD normalization, full case folding, code-point ordering, and transitivity")
    {
        // NFC / NFD normalization
        CHECK(uni::to_nfc_utf8("e\xCC\x81") == "\xC3\xA9");
        CHECK(uni::to_nfd_utf8("\xC3\xA9") == "e\xCC\x81");
        CHECK(uni::to_nfc_utf8("a\xCC\xA3\xCC\x82") == uni::to_nfc_utf8("a\xCC\x82\xCC\xA3"));
        CHECK(uni::to_nfd_utf8("a\xCC\xA3\xCC\x82") == uni::to_nfd_utf8("a\xCC\x82\xCC\xA3"));

        // Full Unicode Default Case Folding
        CHECK(uni::to_casefold_utf8("\xC3\x9F") == "ss");           // 'ß' -> "ss"
        CHECK(uni::to_casefold_utf8("\xC4\xB0") == "i\xCC\x87");    // 'İ' -> "i\u0307"
        CHECK(uni::to_casefold_utf8("\xF0\x90\x90\x80") == "\xF0\x90\x90\xA8");    // '𐐀' -> '𐐨'

        // Unicode code-point ordering (critical for B-tree parity across uni-algo and ICU):
        // U+E000 < U+FFFD < U+10000 < U+10400 (folded to U+10428)
        const std::string u_e000 = "\xEE\x80\x80";
        const std::string u_fffd = "\xEF\xBF\xBD";
        const std::string u_10000 = "\xF0\x90\x80\x80";
        const std::string u_10400 = "\xF0\x90\x90\x80";
        const std::string u_10428 = "\xF0\x90\x90\xA8";

        CHECK(uni::caseless_compare_utf8(u_e000, u_10000) < 0);
        CHECK(uni::caseless_compare_utf8(u_10000, u_e000) > 0);
        CHECK(uni::caseless_compare_utf8(u_e000, u_10400) < 0);
        CHECK(uni::caseless_compare_utf8(u_10400, u_e000) > 0);
        CHECK(uni::caseless_compare_utf8(u_fffd, u_10000) < 0);
        CHECK(uni::caseless_compare_utf8(u_10000, u_fffd) > 0);
        CHECK(uni::caseless_compare_utf8(u_10400, u_10428) == 0);

        // Full reflexivity, antisymmetry, and transitivity across mixed valid + invalid UTF-8
        const std::vector<std::string> samples = {
            "",
            std::string("\0", 1),
            std::string("a\0b", 3),
            std::string("A\0c", 3),
            "a",
            "A",
            "ss",
            "\xC3\x9F",
            "i\xCC\x87",
            "\xC4\xB0",
            u_e000,
            u_fffd,
            u_10000,
            u_10400,
            u_10428,
            "\xC0\xAF",
            "\xE0\x80\xAF",
            "\xC2",
            "\xE2\x82",
            "\xF0\x9F\x94",
            "\xED\xA0\x80",
            "\xFF",
            "a\xFF"
            "b",
        };

        for (size_t i = 0; i < samples.size(); ++i)
        {
            CHECK(uni::caseless_compare_utf8(samples[i], samples[i]) == 0);
            for (size_t j = 0; j < samples.size(); ++j)
            {
                const int ij = sign_of(uni::caseless_compare_utf8(samples[i], samples[j]));
                const int ji = sign_of(uni::caseless_compare_utf8(samples[j], samples[i]));
                CHECK(ij == -ji);
                for (size_t k = 0; k < samples.size(); ++k)
                {
                    const int jk = sign_of(uni::caseless_compare_utf8(samples[j], samples[k]));
                    if (ij <= 0 && jk <= 0)
                    {
                        const int ik = sign_of(uni::caseless_compare_utf8(samples[i], samples[k]));
                        CHECK(ik <= 0);
                    }
                }
            }
        }
    }
}
