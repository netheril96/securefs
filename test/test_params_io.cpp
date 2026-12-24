#include "exceptions.h"
#include "memory_streams.h"
#include "mystring.h"
#include "params.pb.h"
#include "params_io.h"
#include "platform.h"
#include "streams.h"
#include "tags.h"

#include <absl/strings/match.h>
#include <absl/strings/str_cat.h>
#include <absl/strings/str_format.h>
#include <argon2.h>
#include <cryptopp/aes.h>
#include <cryptopp/gcm.h>
#include <doctest/doctest.h>
#include <google/protobuf/util/json_util.h>
#include <google/protobuf/util/message_differencer.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace securefs
{
namespace
{
    std::string refdir()
    {
        const char* dir = std::getenv("SECUREFS_TEST_REFERENCE");
        REQUIRE(dir != nullptr);
        return dir;
    }

    EncryptedSecurefsParams::Argon2idParams fast_argon2id_params()
    {
        EncryptedSecurefsParams::Argon2idParams p;
        p.set_memory_cost(64);
        p.set_parallelism(2);
        p.set_time_cost(2);
        return p;
    }

    DecryptedSecurefsParams make_sample_decrypted_params()
    {
        DecryptedSecurefsParams dec;
        dec.mutable_size_params()->set_block_size(4096);
        dec.mutable_size_params()->set_iv_size(12);
        dec.mutable_lite_format_params()->set_name_key(std::string(32, '\x11'));
        dec.mutable_lite_format_params()->set_content_key(std::string(32, '\x22'));
        dec.mutable_lite_format_params()->set_xattr_key(std::string(32, '\x33'));
        return dec;
    }

    LegacySecurefsJsonParams make_valid_legacy_params(unsigned version = 4)
    {
        LegacySecurefsJsonParams legacy;
        legacy.set_version(version);
        legacy.set_block_size(4096);
        legacy.set_iv_size(12);
        legacy.set_pbkdf("pkcs5-pbkdf2-hmac-sha256");
        legacy.set_iterations(2);
        legacy.set_salt(std::string(64, 'a'));
        legacy.mutable_encrypted_key()->set_iv(std::string(24, 'b'));
        legacy.mutable_encrypted_key()->set_mac(std::string(32, 'c'));
        legacy.mutable_encrypted_key()->set_ciphertext(std::string(version == 4 ? 192 : 64, 'd'));
        return legacy;
    }

    std::string to_json_string(const LegacySecurefsJsonParams& legacy)
    {
        std::string out;
        auto status = google::protobuf::util::MessageToJsonString(legacy, &out);
        REQUIRE(status.ok());
        return out;
    }

    TEST_CASE("Decrypt legacy config")
    {
        OSService root(refdir());
        auto differ = std::make_unique<google::protobuf::util::MessageDifferencer>();
        auto argon2id_params = fast_argon2id_params();
        testing::MemoryStream wrong_key_stream("not-the-real-keyfile-contents");

        unsigned total_cases = 0;
        for (int version = 1; version <= 4; ++version)
        {
            for (bool padding : {false, true})
            {
                auto dir_name
                    = padding ? absl::StrFormat("%d-padded", version) : absl::StrCat(version);
                auto traverser = root.create_traverser(dir_name);

                std::vector<DecryptedSecurefsParams> params;

                fuse_stat st{};
                std::string name;

                while (traverser->next(&name, &st))
                {
                    if (!absl::StartsWith(name, ".securefs") || !absl::EndsWith(name, ".json"))
                    {
                        continue;
                    }
                    std::string password;
                    std::shared_ptr<StreamBase> key_stream;
                    if (absl::StrContainsIgnoreCase(name, "PASSWORD"))
                    {
                        password = "abc";
                    }
                    if (absl::StrContainsIgnoreCase(name, "KEYFILE"))
                    {
                        key_stream = root.open_file_stream("keyfile", O_RDONLY, 0);
                    }
                    if (password.empty())
                    {
                        password = " ";
                    }
                    auto content
                        = root.open_file_stream(absl::StrCat(dir_name, "/", name), O_RDONLY, 0)
                              ->as_string();
                    try
                    {
                        bool is_legacy_json = false;
                        params.emplace_back(decrypt(
                            content, as_byte_span(password), key_stream.get(), &is_legacy_json));
                        CHECK(is_legacy_json);
                    }
                    catch (const PasswordOrKeyfileIncorrectException&)
                    {
                        CHECK_MESSAGE(
                            false,
                            absl::StrFormat(
                                "Decryption failed due to password/keyfile mismatch for file %s "
                                "(password %s, keyfile %v)",
                                root.norm_path_narrowed(absl::StrCat(dir_name, "/", name)),
                                password,
                                bool(key_stream)));
                    }
                    ++total_cases;

                    auto encparams = encrypt(
                        params.back(), argon2id_params, as_byte_span(password), key_stream.get());
                    auto decrypted_again
                        = decrypt(encparams, as_byte_span(password), key_stream.get());
                    CHECK(differ->Compare(decrypted_again, params.back()));

                    CHECK_THROWS_AS(decrypt(content, as_byte_span("ABC"), key_stream.get()),
                                    PasswordOrKeyfileIncorrectException);
                    if (key_stream)
                    {
                        CHECK_THROWS_AS(decrypt(content, as_byte_span(password), nullptr),
                                        PasswordOrKeyfileIncorrectException);
                        CHECK_THROWS_AS(decrypt(content, as_byte_span(password), &wrong_key_stream),
                                        PasswordOrKeyfileIncorrectException);
                    }
                    else
                    {
                        CHECK_THROWS_AS(decrypt(content, as_byte_span(password), &wrong_key_stream),
                                        PasswordOrKeyfileIncorrectException);
                    }
                }

                REQUIRE(params.size() > 1);
                for (size_t i = 1; i < params.size(); ++i)
                {
                    REQUIRE(differ->Compare(params[i - 1], params[i]));
                }
            }
        }

        REQUIRE(total_cases == 15 * 4 * 2);
    }

    TEST_CASE("Decrypt new .config.pb reference configs")
    {
        OSService root(refdir());
        auto differ = std::make_unique<google::protobuf::util::MessageDifferencer>();
        auto argon2id_params = fast_argon2id_params();
        testing::MemoryStream wrong_key_stream("wrong-keyfile-contents");

        unsigned total_cases = 0;
        for (std::string_view dir_name :
             {"new-lite", "new-lite-padded", "new-full", "new-full-padded"})
        {
            CAPTURE(dir_name);
            auto traverser = root.create_traverser(std::string(dir_name));
            std::vector<DecryptedSecurefsParams> params;

            fuse_stat st{};
            std::string name;
            while (traverser->next(&name, &st))
            {
                if (!absl::StartsWith(name, ".config.") || !absl::EndsWith(name, ".pb"))
                {
                    continue;
                }
                CAPTURE(name);

                std::string password;
                std::shared_ptr<StreamBase> key_stream;
                if (absl::StrContainsIgnoreCase(name, "PASSWORD"))
                {
                    password = "abc";
                }
                if (absl::StrContainsIgnoreCase(name, "KEYFILE"))
                {
                    key_stream = root.open_file_stream("keyfile", O_RDONLY, 0);
                }
                if (password.empty())
                {
                    password = " ";
                }

                auto content = root.open_file_stream(absl::StrCat(dir_name, "/", name), O_RDONLY, 0)
                                   ->as_string();
                bool is_legacy_json = true;
                params.emplace_back(
                    decrypt(content, as_byte_span(password), key_stream.get(), &is_legacy_json));
                CHECK_FALSE(is_legacy_json);
                ++total_cases;

                // Round-trip encrypt -> decrypt matches
                auto encparams = encrypt(
                    params.back(), argon2id_params, as_byte_span(password), key_stream.get());
                auto decrypted_again = decrypt(encparams, as_byte_span(password), key_stream.get());
                CHECK(differ->Compare(decrypted_again, params.back()));

                // Wrong password fails
                CHECK_THROWS_AS(decrypt(content, as_byte_span("ABC"), key_stream.get()),
                                PasswordOrKeyfileIncorrectException);

                // Wrong or missing keyfile fails
                if (key_stream)
                {
                    CHECK_THROWS_AS(decrypt(content, as_byte_span(password), nullptr),
                                    PasswordOrKeyfileIncorrectException);
                    CHECK_THROWS_AS(decrypt(content, as_byte_span(password), &wrong_key_stream),
                                    PasswordOrKeyfileIncorrectException);
                }
                else
                {
                    CHECK_THROWS_AS(decrypt(content, as_byte_span(password), &wrong_key_stream),
                                    PasswordOrKeyfileIncorrectException);
                }
            }

            REQUIRE(params.size() == 3);
            for (size_t i = 1; i < params.size(); ++i)
            {
                REQUIRE(differ->Compare(params[i - 1], params[i]));
            }
        }

        REQUIRE(total_cases == 4 * 3);
    }

    TEST_CASE("Malformed and adversarial config inputs fail fast")
    {
        const auto pw = as_byte_span("abc");

        SUBCASE("Empty, garbage, and truncated protobuf inputs")
        {
            CHECK_THROWS_AS(decrypt(std::string_view(""), pw, nullptr), InvalidArgumentException);
            CHECK_THROWS_AS(decrypt(std::string_view("\xff\xff\xff\x01\x02", 5), pw, nullptr),
                            InvalidArgumentException);
            CHECK_THROWS_AS(decrypt(std::string_view("\x08\x01", 2), pw, nullptr),
                            InvalidArgumentException);

            auto valid_pb
                = encrypt(make_sample_decrypted_params(), fast_argon2id_params(), pw, nullptr)
                      .SerializeAsString();
            REQUIRE(valid_pb.size() > 30);
            for (size_t len : {size_t{1}, size_t{10}, size_t{20}})
            {
                CAPTURE(len);
                CHECK_THROWS_AS(decrypt(std::string_view(valid_pb.data(), len), pw, nullptr),
                                InvalidArgumentException);
            }
        }

        SUBCASE("Corrupt JSON, empty JSON, and unknown JSON fields")
        {
            CHECK_THROWS_AS(decrypt(std::string_view("{not valid json"), pw, nullptr),
                            InvalidArgumentException);
            CHECK_THROWS_AS(decrypt(std::string_view("["), pw, nullptr), InvalidArgumentException);
            CHECK_THROWS_AS(decrypt(std::string_view("{}"), pw, nullptr), InvalidArgumentException);

            auto valid_json = to_json_string(make_valid_legacy_params());
            auto pos = valid_json.rfind('}');
            REQUIRE(pos != std::string::npos);
            auto with_unknown = valid_json;
            with_unknown.insert(pos, ",\"unknown_extra_field\":123");
            CHECK_THROWS_AS(decrypt(with_unknown, pw, nullptr), InvalidArgumentException);
        }

        SUBCASE("EncryptedSecurefsParams missing or invalid-size fields")
        {
            const auto valid_enc
                = encrypt(make_sample_decrypted_params(), fast_argon2id_params(), pw, nullptr);

            auto expect_bad_enc = [&](const EncryptedSecurefsParams& bad)
            {
                CHECK_THROWS_AS(decrypt(bad, pw, nullptr), InvalidArgumentException);
                auto serialized = bad.SerializeAsString();
                if (!serialized.empty())
                {
                    CHECK_THROWS_AS(decrypt(std::string_view(serialized), pw, nullptr),
                                    InvalidArgumentException);
                }
            };

            // Salt sizes: empty, 31, 33
            for (size_t sz : {size_t{0}, size_t{31}, size_t{33}})
            {
                auto bad = valid_enc;
                bad.set_salt(std::string(sz, '\x01'));
                expect_bad_enc(bad);
            }

            // IV sizes: empty, 11, 13
            for (size_t sz : {size_t{0}, size_t{11}, size_t{13}})
            {
                auto bad = valid_enc;
                bad.set_iv(std::string(sz, '\x02'));
                expect_bad_enc(bad);
            }

            // MAC sizes: empty, 15, 17
            for (size_t sz : {size_t{0}, size_t{15}, size_t{17}})
            {
                auto bad = valid_enc;
                bad.set_mac(std::string(sz, '\x03'));
                expect_bad_enc(bad);
            }

            // Empty ciphertext
            {
                auto bad = valid_enc;
                bad.clear_ciphertext();
                expect_bad_enc(bad);
            }

            // Missing argon2id_params
            {
                auto bad = valid_enc;
                bad.clear_argon2id_params();
                expect_bad_enc(bad);
            }

            // Zero argon2id_params fields
            {
                auto bad = valid_enc;
                bad.mutable_argon2id_params()->set_time_cost(0);
                expect_bad_enc(bad);
            }
            {
                auto bad = valid_enc;
                bad.mutable_argon2id_params()->set_memory_cost(0);
                expect_bad_enc(bad);
            }
            {
                auto bad = valid_enc;
                bad.mutable_argon2id_params()->set_parallelism(0);
                expect_bad_enc(bad);
            }
        }

        SUBCASE("LegacySecurefsJsonParams invalid fields and key lengths")
        {
            auto expect_bad_legacy = [&](const LegacySecurefsJsonParams& bad)
            {
                CHECK_THROWS_AS(decrypt(bad, pw, nullptr), InvalidArgumentException);
                CHECK_THROWS_AS(decrypt(to_json_string(bad), pw, nullptr),
                                InvalidArgumentException);
            };

            // Unknown versions
            for (unsigned bad_ver : {0u, 5u, 99u})
            {
                auto bad = make_valid_legacy_params();
                bad.set_version(bad_ver);
                expect_bad_legacy(bad);
            }

            // Unknown pbkdf
            {
                auto bad = make_valid_legacy_params();
                bad.set_pbkdf("bcrypt");
                expect_bad_legacy(bad);
            }

            // Zero iterations / KDF cost parameters
            {
                auto bad = make_valid_legacy_params();
                bad.set_iterations(0);
                expect_bad_legacy(bad);
            }
            {
                auto bad = make_valid_legacy_params();
                bad.set_pbkdf("argon2id");
                bad.set_argon2_m_cost(0);
                bad.set_argon2_p(2);
                expect_bad_legacy(bad);
            }
            {
                auto bad = make_valid_legacy_params();
                bad.set_pbkdf("scrypt");
                bad.set_scrypt_r(0);
                bad.set_scrypt_p(1);
                expect_bad_legacy(bad);
            }

            // Empty or invalid hex in salt, IV, MAC, key
            {
                auto bad = make_valid_legacy_params();
                bad.set_salt("");
                expect_bad_legacy(bad);
            }
            {
                auto bad = make_valid_legacy_params();
                bad.set_salt("abc");
                expect_bad_legacy(bad);
            }
            {
                auto bad = make_valid_legacy_params();
                bad.set_salt(std::string(62, 'a') + "zz");
                expect_bad_legacy(bad);
            }
            {
                auto bad = make_valid_legacy_params();
                bad.clear_encrypted_key();
                expect_bad_legacy(bad);
            }
            {
                auto bad = make_valid_legacy_params();
                bad.mutable_encrypted_key()->set_iv("zzzz");
                expect_bad_legacy(bad);
            }
            {
                auto bad = make_valid_legacy_params();
                bad.mutable_encrypted_key()->set_iv("");
                expect_bad_legacy(bad);
            }
            for (size_t iv_bytes : {size_t{1}, size_t{4}, size_t{8}, size_t{11}, size_t{33}})
            {
                CAPTURE(iv_bytes);
                auto bad = make_valid_legacy_params();
                bad.mutable_encrypted_key()->set_iv(std::string(iv_bytes * 2, 'b'));
                expect_bad_legacy(bad);
            }
            {
                auto bad = make_valid_legacy_params();
                bad.mutable_encrypted_key()->set_mac("zz");
                expect_bad_legacy(bad);
            }
            {
                auto bad = make_valid_legacy_params();
                bad.mutable_encrypted_key()->set_mac(std::string(30, 'c'));    // 15 bytes
                expect_bad_legacy(bad);
            }
            {
                auto bad = make_valid_legacy_params();
                bad.mutable_encrypted_key()->set_ciphertext("123");
                expect_bad_legacy(bad);
            }

            // Wrong key lengths for v1-v3 (must be 32 bytes = 64 hex chars)
            for (unsigned ver : {1u, 2u, 3u})
            {
                for (size_t hex_len : {size_t{0}, size_t{32}, size_t{128}, size_t{192}})
                {
                    auto bad = make_valid_legacy_params(ver);
                    bad.mutable_encrypted_key()->set_ciphertext(std::string(hex_len, 'd'));
                    expect_bad_legacy(bad);
                }
            }

            // Wrong key lengths for v4 (must be 96 or 128 bytes = 192 or 256 hex chars)
            for (size_t hex_len : {size_t{0}, size_t{64}, size_t{128}, size_t{320}})
            {
                auto bad = make_valid_legacy_params(4);
                bad.mutable_encrypted_key()->set_ciphertext(std::string(hex_len, 'd'));
                expect_bad_legacy(bad);
            }
        }

        SUBCASE("SizeParams bounds enforced in validate_size_params, encrypt, and decrypt")
        {
            // Valid exact boundaries pass validate_size_params and encrypt/decrypt round-trip
            for (unsigned iv_sz : {kMinIvSize, kMaxIvSize})
            {
                for (unsigned blk_sz : {kMinBlockSize, kMaxBlockSize})
                {
                    for (unsigned pad_sz : {0u, kMaxPaddingSize})
                    {
                        auto dec = make_sample_decrypted_params();
                        dec.mutable_size_params()->set_iv_size(iv_sz);
                        dec.mutable_size_params()->set_block_size(blk_sz);
                        dec.mutable_size_params()->set_max_padding_size(pad_sz);
                        CHECK_NOTHROW(validate_size_params(dec.size_params()));
                    }
                }
            }
            {
                auto dec = make_sample_decrypted_params();
                dec.mutable_size_params()->set_iv_size(kMaxIvSize);
                dec.mutable_size_params()->set_block_size(kMaxBlockSize);
                dec.mutable_size_params()->set_max_padding_size(kMaxPaddingSize);
                auto enc = encrypt(dec, fast_argon2id_params(), pw, nullptr);
                bool is_legacy_json = true;
                auto roundtrip = decrypt(enc.SerializeAsString(), pw, nullptr, &is_legacy_json);
                CHECK_FALSE(is_legacy_json);
                CHECK(roundtrip.size_params().iv_size() == kMaxIvSize);
                CHECK(roundtrip.size_params().block_size() == kMaxBlockSize);
                CHECK(roundtrip.size_params().max_padding_size() == kMaxPaddingSize);
            }

            // Helper to bypass encrypt() validation and craft an authenticated protobuf config
            // carrying out-of-range SizeParams to verify decrypt(EncryptedSecurefsParams) rejects.
            auto craft_encrypted_raw = [&](const DecryptedSecurefsParams& bad_dec)
            {
                EncryptedSecurefsParams enc;
                enc.set_salt(std::string(32, '\x11'));
                enc.set_iv(std::string(12, '\x22'));
                enc.mutable_mac()->resize(16);
                *enc.mutable_argon2id_params() = fast_argon2id_params();

                key_type key{};
                int rc = ::argon2id_hash_raw(enc.argon2id_params().time_cost(),
                                             enc.argon2id_params().memory_cost(),
                                             enc.argon2id_params().parallelism(),
                                             pw.data(),
                                             pw.size(),
                                             reinterpret_cast<const byte*>(enc.salt().data()),
                                             enc.salt().size(),
                                             key.data(),
                                             key.size());
                REQUIRE(rc == 0);

                std::string pt = bad_dec.SerializeAsString();
                enc.mutable_ciphertext()->resize(pt.size());
                CryptoPP::GCM<CryptoPP::AES>::Encryption aes;
                aes.SetKeyWithIV(key.data(),
                                 key.size(),
                                 reinterpret_cast<const byte*>(enc.iv().data()),
                                 enc.iv().size());
                aes.EncryptAndAuthenticate(
                    reinterpret_cast<byte*>(enc.mutable_ciphertext()->data()),
                    reinterpret_cast<byte*>(enc.mutable_mac()->data()),
                    16,
                    reinterpret_cast<const byte*>(enc.iv().data()),
                    12,
                    nullptr,
                    0,
                    reinterpret_cast<const byte*>(pt.data()),
                    pt.size());
                return enc;
            };

            auto expect_bad_size_params = [&](const DecryptedSecurefsParams& bad_dec)
            {
                CHECK_THROWS_AS(validate_size_params(bad_dec.size_params()),
                                InvalidArgumentException);
                CHECK_THROWS_AS(encrypt(bad_dec, fast_argon2id_params(), pw, nullptr),
                                InvalidArgumentException);
                auto crafted = craft_encrypted_raw(bad_dec);
                CHECK_THROWS_AS(decrypt(crafted, pw, nullptr), InvalidArgumentException);
                CHECK_THROWS_AS(decrypt(crafted.SerializeAsString(), pw, nullptr),
                                InvalidArgumentException);
            };

            for (unsigned bad_iv : {0u, 1u, 11u, 33u})
            {
                CAPTURE(bad_iv);
                auto bad = make_sample_decrypted_params();
                bad.mutable_size_params()->set_iv_size(bad_iv);
                expect_bad_size_params(bad);

                // Legacy JSON rejects before KDF work (huge Argon2id cost would fail/OOM if run)
                auto legacy = make_valid_legacy_params();
                legacy.set_pbkdf("argon2id");
                legacy.set_iterations(1000000);
                legacy.set_argon2_m_cost(100000000);
                legacy.set_argon2_p(1);
                legacy.set_iv_size(bad_iv);
                CHECK_THROWS_AS(decrypt(legacy, pw, nullptr), InvalidArgumentException);
                CHECK_THROWS_AS(decrypt(to_json_string(legacy), pw, nullptr),
                                InvalidArgumentException);
            }

            for (unsigned bad_block : {0u, 31u, kMaxBlockSize + 1})
            {
                CAPTURE(bad_block);
                auto bad = make_sample_decrypted_params();
                bad.mutable_size_params()->set_block_size(bad_block);
                expect_bad_size_params(bad);

                auto legacy = make_valid_legacy_params();
                legacy.set_pbkdf("argon2id");
                legacy.set_iterations(1000000);
                legacy.set_argon2_m_cost(100000000);
                legacy.set_argon2_p(1);
                legacy.set_block_size(bad_block);
                CHECK_THROWS_AS(decrypt(legacy, pw, nullptr), InvalidArgumentException);
                CHECK_THROWS_AS(decrypt(to_json_string(legacy), pw, nullptr),
                                InvalidArgumentException);
            }

            for (unsigned bad_pad : {kMaxPaddingSize + 1, std::numeric_limits<uint32_t>::max()})
            {
                CAPTURE(bad_pad);
                auto bad = make_sample_decrypted_params();
                bad.mutable_size_params()->set_max_padding_size(bad_pad);
                expect_bad_size_params(bad);

                auto legacy = make_valid_legacy_params();
                legacy.set_pbkdf("argon2id");
                legacy.set_iterations(1000000);
                legacy.set_argon2_m_cost(100000000);
                legacy.set_argon2_p(1);
                legacy.set_max_padding(bad_pad);
                CHECK_THROWS_AS(decrypt(legacy, pw, nullptr), InvalidArgumentException);
                CHECK_THROWS_AS(decrypt(to_json_string(legacy), pw, nullptr),
                                InvalidArgumentException);
            }

            // Missing size_params in decrypted protobuf fails closed
            {
                auto bad = make_sample_decrypted_params();
                bad.clear_size_params();
                expect_bad_size_params(bad);
            }
        }
    }
}    // namespace
}    // namespace securefs
