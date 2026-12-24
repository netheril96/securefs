#include <cryptopp/cryptlib.h>
#include <cryptopp/scrypt.h>
#include <doctest/doctest.h>

#include "crypto.h"
#include "exceptions.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

static void test_siv_encryption(const void* key,
                                size_t key_len,
                                const void* header,
                                size_t header_len,
                                const void* plaintext,
                                const void* ciphertext,
                                size_t text_len,
                                const void* siv)
{
    securefs::AES_SIV aes_siv(key, key_len);
    std::vector<byte> our_ciphertext(text_len);
    byte our_siv[16];
    aes_siv.encrypt_and_authenticate(
        plaintext, text_len, header, header_len, our_ciphertext.data(), our_siv);
    REQUIRE(memcmp(siv, our_siv, 16) == 0);
    REQUIRE(memcmp(ciphertext, our_ciphertext.data(), text_len) == 0);
}

static void test_siv_decryption(const void* key,
                                size_t key_len,
                                const void* header,
                                size_t header_len,
                                const void* plaintext,
                                const void* ciphertext,
                                size_t text_len,
                                const void* siv)
{
    securefs::AES_SIV aes_siv(key, key_len);
    std::vector<byte> our_plaintext(text_len);
    REQUIRE(aes_siv.decrypt_and_verify(
        ciphertext, text_len, header, header_len, our_plaintext.data(), siv));
    REQUIRE(memcmp(our_plaintext.data(), plaintext, text_len) == 0);
}

static void test_siv_all(const void* key,
                         size_t key_len,
                         const void* header,
                         size_t header_len,
                         const void* plaintext,
                         const void* ciphertext,
                         size_t text_len,
                         const void* siv)
{
    test_siv_encryption(key, key_len, header, header_len, plaintext, ciphertext, text_len, siv);
    test_siv_decryption(key, key_len, header, header_len, plaintext, ciphertext, text_len, siv);
}

TEST_CASE("Test SIV RFC")
{
    const byte key[] = {0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5,
                        0xf4, 0xf3, 0xf2, 0xf1, 0xf0, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5,
                        0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff};
    const byte ad[] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
                       0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27};
    const byte plaintext[]
        = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
    const byte siv[] = {0x85,
                        0x63,
                        0x2d,
                        0x7,
                        0xc6,
                        0xe8,
                        0xf3,
                        0x7f,
                        0x95,
                        0xa,
                        0xcd,
                        0x32,
                        0xa,
                        0x2e,
                        0xcc,
                        0x93};
    const byte ciphertext[]
        = {0x40, 0xc0, 0x2b, 0x96, 0x90, 0xc4, 0xdc, 0x4, 0xda, 0xef, 0x7f, 0x6a, 0xfe, 0x5c};

    test_siv_all(key, sizeof(key), ad, sizeof(ad), plaintext, ciphertext, sizeof(plaintext), siv);
}

TEST_CASE("Test SIV NIST")
{
    // The following AES-256 SIV tests come from:
    // http://csrc.nist.gov/groups/ST/toolkit/BCM/documents/proposedmodes/siv/siv-test-vectors.txt

    const byte siv1_key[64]
        = {0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4, 0xf3,
           0xf2, 0xf1, 0xf0, 0x6f, 0x6e, 0x6d, 0x6c, 0x6b, 0x6a, 0x69, 0x68, 0x67, 0x66,
           0x65, 0x64, 0x63, 0x62, 0x61, 0x60, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6,
           0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff, 0x00, 0x01, 0x02, 0x03,
           0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    const byte siv1_h1[24]
        = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
           0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27};
    const byte siv1_plaintext[14]
        = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
    const byte siv1_iv[16] = {0xf1,
                              0x25,
                              0x27,
                              0x4c,
                              0x59,
                              0x80,
                              0x65,
                              0xcf,
                              0xc2,
                              0x6b,
                              0x0e,
                              0x71,
                              0x57,
                              0x50,
                              0x29,
                              0x08};
    const byte siv1_ciphertext[14]
        = {0x8b, 0x03, 0x52, 0x17, 0xe3, 0x80, 0xca, 0xc8, 0x91, 0x9e, 0xe8, 0x00, 0xc1, 0x26};
    test_siv_all(siv1_key,
                 sizeof(siv1_key),
                 siv1_h1,
                 sizeof(siv1_h1),
                 siv1_plaintext,
                 siv1_ciphertext,
                 sizeof(siv1_plaintext),
                 siv1_iv);
}

TEST_CASE("Test CTR")
{
    const byte ciphertext[]
        = {0x22, 0x1d, 0xf9, 0x13, 0xf, 0xe, 0x5, 0xe7, 0xe8, 0x7c, 0x89, 0xee, 0x6a};
    const byte iv[] = {0x37,
                       0xc6,
                       0xd2,
                       0x2f,
                       0xad,
                       0xe2,
                       0x2b,
                       0x2d,
                       0x92,
                       0x45,
                       0x98,
                       0xbe,
                       0xe2,
                       0x45,
                       0x5e,
                       0xfc};
    const byte null_iv[16] = {0};
    const byte key[] = {0x7d,
                        0x9b,
                        0xb7,
                        0x22,
                        0xda,
                        0x2d,
                        0xc8,
                        0x67,
                        0x4e,
                        0x8,
                        0xc3,
                        0xd4,
                        0x4a,
                        0xae,
                        0x97,
                        0x6f};
    char plaintext[sizeof(ciphertext) + 1] = {0};

    CryptoPP::CTR_Mode<CryptoPP::AES>::Encryption enc(key, sizeof(key), null_iv);
    enc.Resynchronize(iv, sizeof(iv));
    enc.ProcessData(reinterpret_cast<byte*>(plaintext), ciphertext, sizeof(ciphertext));
    REQUIRE(strcmp(plaintext, "CTR Mode Test") == 0);
}

TEST_CASE("Test SIV other")
{
    const byte siv2_ciphertext[]
        = {0x7d, 0xf,  0x75, 0x43, 0xc7, 0xf2, 0x46, 0xb7, 0x61, 0x3f, 0x97, 0xad,
           0x91, 0x5d, 0x78, 0x98, 0xd1, 0x37, 0x68, 0xa2, 0xe7, 0xb,  0x22, 0xd8,
           0xd0, 0x1a, 0xa7, 0x1c, 0xe0, 0xa1, 0x20, 0x93, 0x3d, 0x4d, 0xc7, 0x8a,
           0x56, 0x19, 0x9,  0xa8, 0xed, 0x78, 0x87, 0xfd, 0x57, 0x29, 0xb2};
    const byte siv2_iv[] = {0x73,
                            0x74,
                            0xc6,
                            0x6c,
                            0xf5,
                            0xa8,
                            0x6a,
                            0x82,
                            0x4d,
                            0x27,
                            0x1a,
                            0x30,
                            0x9f,
                            0x77,
                            0xdf,
                            0x26};
    const byte siv2_key[64]
        = {0x7f, 0x7e, 0x7d, 0x7c, 0x7b, 0x7a, 0x79, 0x78, 0x77, 0x76, 0x75, 0x74, 0x73,
           0x72, 0x71, 0x70, 0x6f, 0x6e, 0x6d, 0x6c, 0x6b, 0x6a, 0x69, 0x68, 0x67, 0x66,
           0x65, 0x64, 0x63, 0x62, 0x61, 0x60, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46,
           0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53,
           0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5b, 0x5d, 0x5e, 0x5f};
    const byte siv2_h1[40]
        = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
           0xee, 0xff, 0xde, 0xad, 0xda, 0xda, 0xde, 0xad, 0xda, 0xda, 0xff, 0xee, 0xdd, 0xcc,
           0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00};
    const byte siv2_plaintext[47]
        = {0x74, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x73, 0x6f, 0x6d, 0x65,
           0x20, 0x70, 0x6c, 0x61, 0x69, 0x6e, 0x74, 0x65, 0x78, 0x74, 0x20, 0x74,
           0x6f, 0x20, 0x65, 0x6e, 0x63, 0x72, 0x79, 0x70, 0x74, 0x20, 0x75, 0x73,
           0x69, 0x6e, 0x67, 0x20, 0x53, 0x49, 0x56, 0x2d, 0x41, 0x45, 0x53};
    test_siv_all(siv2_key,
                 sizeof(siv2_key),
                 siv2_h1,
                 sizeof(siv2_h1),
                 siv2_plaintext,
                 siv2_ciphertext,
                 sizeof(siv2_plaintext),
                 siv2_iv);
}

TEST_CASE("Test hkdf")
{
    const byte key[] = {0x1d,
                        0x8e,
                        0x2a,
                        0xec,
                        0x9,
                        0xd3,
                        0x29,
                        0x1a,
                        0x15,
                        0xa5,
                        0x8,
                        0x78,
                        0x6a,
                        0x2f,
                        0xdc,
                        0x28};
    const byte salt[] = {0x0,
                         0x32,
                         0xb2,
                         0x36,
                         0x1,
                         0x41,
                         0x5b,
                         0x4f,
                         0x93,
                         0x96,
                         0xff,
                         0xde,
                         0x5e,
                         0xb7,
                         0xa5,
                         0x3c};
    const byte true_derived_key[]
        = {0x49, 0x68, 0xbe, 0xf9, 0x9c, 0x95, 0x12, 0x73, 0xd0, 0x76, 0x4d, 0x66, 0x71, 0x37, 0xb,
           0x6d, 0x76, 0xa8, 0xc9, 0xd7, 0xee, 0x7f, 0x64, 0xe3, 0xc0, 0xb7, 0x13, 0x4f, 0xff, 0xf9,
           0xa3, 0x15, 0x1c, 0x2c, 0x72, 0x86, 0x47, 0x72, 0xdb, 0xd2, 0xf3, 0x22, 0x7d, 0xd2, 0xb6,
           0x7d, 0x83, 0x33, 0xad, 0x64, 0xf2, 0xe7, 0xb9, 0xcd, 0x7b, 0x7,  0xa,  0x86, 0xa4, 0xa3,
           0x6d, 0x20, 0xa4, 0xc5, 0x43, 0x9d, 0x90, 0x0,  0xe5, 0xcd, 0x6,  0x53, 0x1d, 0xe5, 0xbb,
           0x1e, 0xe0, 0xdb, 0x65, 0x2d, 0x75, 0x21, 0xbe, 0x2e, 0xc9, 0xbd, 0x5a, 0x8f, 0xa2, 0xf7,
           0x5,  0x1d, 0x88, 0xc,  0x26, 0x3a, 0x71, 0x5,  0x2d, 0x2};
    byte test_derived[sizeof(true_derived_key)];
    const char* info = "hkdf-example";
    securefs::hkdf(key,
                   sizeof(key),
                   salt,
                   sizeof(salt),
                   info,
                   strlen(info),
                   test_derived,
                   sizeof(test_derived));
    REQUIRE(memcmp(test_derived, true_derived_key, sizeof(test_derived)) == 0);
}

static void test_scrypt(const char* password,
                        const char* salt,
                        uint64_t N,
                        uint32_t r,
                        uint32_t p,
                        size_t dkLen,
                        const char* expected)
{
    std::vector<byte> output(dkLen);
    CryptoPP::Scrypt scrypt;
    scrypt.DeriveKey(output.data(),
                     output.size(),
                     reinterpret_cast<const byte*>(password),
                     strlen(password),
                     reinterpret_cast<const byte*>(salt),
                     strlen(salt),
                     N,
                     r,
                     p);
    CAPTURE(password);
    CAPTURE(salt);
    CHECK(memcmp(expected, output.data(), dkLen) == 0);
}

TEST_CASE("scrypt")
{
    test_scrypt("",
                "",
                16,
                1,
                1,
                64,
                "\x77\xd6\x57\x62\x38\x65\x7b\x20\x3b\x19\xca\x42\xc1\x8a\x04"
                "\x97\xf1\x6b\x48\x44\xe3\x07\x4a\xe8\xdf\xdf\xfa\x3f\xed\xe2"
                "\x14\x42\xfc\xd0\x06\x9d\xed\x09\x48\xf8\x32\x6a\x75\x3a\x0f"
                "\xc8\x1f\x17\xe8\xd3\xe0\xfb\x2e\x0d\x36\x28\xcf\x35\xe2\x0c"
                "\x38\xd1\x89\x06");
    test_scrypt("password",
                "NaCl",
                1024,
                8,
                16,
                64,
                "\xfd\xba\xbe\x1c\x9d\x34\x72\x00\x78\x56\xe7"
                "\x19\x0d\x01\xe9\xfe\x7c\x6a\xd7\xcb\xc8\x23"
                "\x78\x30\xe7\x73\x76\x63\x4b\x37\x31\x62\x2e"
                "\xaf\x30\xd9\x2e\x22\xa3\x88\x6f\xf1\x09\x27"
                "\x9d\x98\x30\xda\xc7\x27\xaf\xb9\x4a\x83\xee"
                "\x6d\x83\x60\xcb\xdf\xa2\xcc\x06\x40");
    test_scrypt("pleaseletmein",
                "SodiumChloride",
                16384,
                8,
                1,
                64,
                "\x70\x23\xbd\xcb\x3a\xfd\x73\x48\x46"
                "\x1c\x06\xcd\x81\xfd\x38\xeb\xfd\xa8"
                "\xfb\xba\x90\x4f\x8e\x3e\xa9\xb5\x43"
                "\xf6\x54\x5d\xa1\xf2\xd5\x43\x29\x55"
                "\x61\x3f\x0f\xcf\x62\xd4\x97\x05\x24"
                "\x2a\x9a\xf9\xe6\x1e\x85\xdc\x0d\x65"
                "\x1e\x40\xdf\xcf\x01\x7b\x45\x57\x58"
                "\x87");

    /** This is too expensive
    test_scrypt("pleaseletmein", "SodiumChloride", 1048576, 8, 1, 64,
    "\x21\x01\xcb\x9b\x6a\x51\x1a\xae\xad\xdb\xbe\x09\xcf\x70\xf8\x81\xec\x56\x8d\x57\x4a\x2f\xfd\x4d\xab\xe5\xee\x98\x20\xad\xaa\x47\x8e\x56\xfd\x8f\x4b\xa5\xd0\x9f\xfa\x1c\x6d\x92\x7c\x40\xf4\xc3\x37\x30\x40\x49\xe8\xa9\x52\xfb\xcb\xf4\x5c\x6f\xa7\x7a\x41\xa4");
     **/
}

namespace
{
void verify_siv_tamper_cases(size_t key_len)
{
    CAPTURE(key_len);
    std::vector<byte> key(key_len);
    for (size_t i = 0; i < key_len; ++i)
    {
        key[i] = static_cast<byte>(0x10u + i);
    }

    const byte ad[] = {0x01,
                       0x02,
                       0x03,
                       0x04,
                       0x05,
                       0x06,
                       0x07,
                       0x08,
                       0x09,
                       0x0a,
                       0x0b,
                       0x0c,
                       0x0d,
                       0x0e,
                       0x0f,
                       0x10};
    const byte plaintext[]
        = {0x41, 0x45, 0x53, 0x2d, 0x53, 0x49, 0x56, 0x20, 0x74, 0x61, 0x6d, 0x70,
           0x65, 0x72, 0x20, 0x74, 0x65, 0x73, 0x74, 0x20, 0x64, 0x61, 0x74, 0x61};

    securefs::AES_SIV cipher(key.data(), key.size());
    std::vector<byte> ciphertext(sizeof(plaintext));
    std::array<byte, securefs::AES_SIV::IV_SIZE> siv{};
    cipher.encrypt_and_authenticate(
        plaintext, sizeof(plaintext), ad, sizeof(ad), ciphertext.data(), siv.data());

    std::vector<byte> decrypted(sizeof(plaintext));
    REQUIRE(cipher.decrypt_and_verify(
        ciphertext.data(), ciphertext.size(), ad, sizeof(ad), decrypted.data(), siv.data()));
    REQUIRE(memcmp(decrypted.data(), plaintext, sizeof(plaintext)) == 0);

    // Flip every bit in ciphertext
    for (size_t i = 0; i < ciphertext.size(); ++i)
    {
        for (unsigned bit = 0; bit < 8; ++bit)
        {
            auto tampered_ct = ciphertext;
            tampered_ct[i] ^= static_cast<byte>(1u << bit);
            CAPTURE(i);
            CAPTURE(bit);
            CHECK_FALSE(cipher.decrypt_and_verify(tampered_ct.data(),
                                                  tampered_ct.size(),
                                                  ad,
                                                  sizeof(ad),
                                                  decrypted.data(),
                                                  siv.data()));
        }
    }

    // Flip every bit in AD
    for (size_t i = 0; i < sizeof(ad); ++i)
    {
        for (unsigned bit = 0; bit < 8; ++bit)
        {
            std::array<byte, sizeof(ad)> tampered_ad{};
            memcpy(tampered_ad.data(), ad, sizeof(ad));
            tampered_ad[i] ^= static_cast<byte>(1u << bit);
            CAPTURE(i);
            CAPTURE(bit);
            CHECK_FALSE(cipher.decrypt_and_verify(ciphertext.data(),
                                                  ciphertext.size(),
                                                  tampered_ad.data(),
                                                  tampered_ad.size(),
                                                  decrypted.data(),
                                                  siv.data()));
        }
    }

    // Modify AD length (shorter, longer, empty)
    CHECK_FALSE(cipher.decrypt_and_verify(
        ciphertext.data(), ciphertext.size(), ad, sizeof(ad) - 1, decrypted.data(), siv.data()));
    std::array<byte, sizeof(ad) + 1> longer_ad{};
    memcpy(longer_ad.data(), ad, sizeof(ad));
    CHECK_FALSE(cipher.decrypt_and_verify(ciphertext.data(),
                                          ciphertext.size(),
                                          longer_ad.data(),
                                          longer_ad.size(),
                                          decrypted.data(),
                                          siv.data()));
    CHECK_FALSE(cipher.decrypt_and_verify(
        ciphertext.data(), ciphertext.size(), nullptr, 0, decrypted.data(), siv.data()));

    // Flip every bit in SIV (including cleared bit 31 at byte 8 and bit 63 at byte 12)
    for (size_t i = 0; i < siv.size(); ++i)
    {
        for (unsigned bit = 0; bit < 8; ++bit)
        {
            auto tampered_siv = siv;
            tampered_siv[i] ^= static_cast<byte>(1u << bit);
            CAPTURE(i);
            CAPTURE(bit);
            CHECK_FALSE(cipher.decrypt_and_verify(ciphertext.data(),
                                                  ciphertext.size(),
                                                  ad,
                                                  sizeof(ad),
                                                  decrypted.data(),
                                                  tampered_siv.data()));
        }
    }

    // Wrong key: flip 1 bit in MAC half
    {
        auto wrong_mac_key = key;
        wrong_mac_key[0] ^= 0x01;
        securefs::AES_SIV wrong_cipher(wrong_mac_key.data(), wrong_mac_key.size());
        CHECK_FALSE(wrong_cipher.decrypt_and_verify(
            ciphertext.data(), ciphertext.size(), ad, sizeof(ad), decrypted.data(), siv.data()));
    }

    // Wrong key: flip 1 bit in CTR half
    {
        auto wrong_ctr_key = key;
        wrong_ctr_key[key_len / 2] ^= 0x01;
        securefs::AES_SIV wrong_cipher(wrong_ctr_key.data(), wrong_ctr_key.size());
        CHECK_FALSE(wrong_cipher.decrypt_and_verify(
            ciphertext.data(), ciphertext.size(), ad, sizeof(ad), decrypted.data(), siv.data()));
    }
}
}    // namespace

TEST_CASE("AES_SIV valid key sizes and tamper detection")
{
    verify_siv_tamper_cases(32);
    verify_siv_tamper_cases(48);
    verify_siv_tamper_cases(64);
}

TEST_CASE("AES_SIV invalid key sizes throw")
{
    std::array<byte, 66> key{};
    for (size_t bad_len : {size_t{0},
                           size_t{16},
                           size_t{31},
                           size_t{33},
                           size_t{34},
                           size_t{49},
                           size_t{65},
                           size_t{66}})
    {
        CAPTURE(bad_len);
        CHECK_THROWS_AS(securefs::AES_SIV(key.data(), bad_len), securefs::InvalidArgumentException);
    }
    CHECK_THROWS_AS(securefs::AES_SIV(nullptr, 32), securefs::InvalidArgumentException);
}

TEST_CASE("AES_SIV s2v boundary lengths and determinism")
{
    const std::array<byte, 32> key
        = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
           0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
           0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    securefs::AES_SIV cipher(key.data(), key.size());

    const std::array<size_t, 8> text_lengths = {0, 1, 15, 16, 17, 31, 32, 33};
    const std::array<size_t, 4> ad_lengths = {0, 15, 16, 17};

    for (size_t ad_len : ad_lengths)
    {
        std::vector<byte> ad(ad_len);
        for (size_t i = 0; i < ad_len; ++i)
        {
            ad[i] = static_cast<byte>(0xa0u + i);
        }
        const void* ad_ptr = ad_len == 0 ? nullptr : ad.data();

        for (size_t text_len : text_lengths)
        {
            CAPTURE(ad_len);
            CAPTURE(text_len);

            std::vector<byte> pt(text_len);
            for (size_t i = 0; i < text_len; ++i)
            {
                pt[i] = static_cast<byte>((i * 31u + 7u) & 0xffu);
            }
            byte dummy = 0;
            const void* pt_ptr = text_len == 0 ? static_cast<const void*>(&dummy) : pt.data();

            std::vector<byte> ct1(text_len);
            std::vector<byte> ct2(text_len);
            std::array<byte, securefs::AES_SIV::IV_SIZE> siv1{};
            std::array<byte, securefs::AES_SIV::IV_SIZE> siv2{};
            void* ct1_ptr = text_len == 0 ? static_cast<void*>(&dummy) : ct1.data();
            void* ct2_ptr = text_len == 0 ? static_cast<void*>(&dummy) : ct2.data();

            cipher.encrypt_and_authenticate(pt_ptr, text_len, ad_ptr, ad_len, ct1_ptr, siv1.data());
            cipher.encrypt_and_authenticate(pt_ptr, text_len, ad_ptr, ad_len, ct2_ptr, siv2.data());

            CHECK(siv1 == siv2);
            CHECK(ct1 == ct2);

            std::vector<byte> recovered(text_len);
            void* rec_ptr = text_len == 0 ? static_cast<void*>(&dummy) : recovered.data();
            REQUIRE(
                cipher.decrypt_and_verify(ct1_ptr, text_len, ad_ptr, ad_len, rec_ptr, siv1.data()));
            if (text_len > 0)
            {
                CHECK(recovered == pt);
            }

            // Flipping SIV fails even for empty plaintext
            auto bad_siv = siv1;
            bad_siv[0] ^= 0x01;
            CHECK_FALSE(cipher.decrypt_and_verify(
                ct1_ptr, text_len, ad_ptr, ad_len, rec_ptr, bad_siv.data()));
        }
    }

    // Explicit (nullptr, 0) plaintext/ciphertext round-trip and tamper check
    {
        const std::array<byte, 8> ad = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};
        std::array<byte, securefs::AES_SIV::IV_SIZE> siv_no_ad{};
        std::array<byte, securefs::AES_SIV::IV_SIZE> siv_with_ad{};

        cipher.encrypt_and_authenticate(nullptr, 0, nullptr, 0, nullptr, siv_no_ad.data());
        CHECK(cipher.decrypt_and_verify(nullptr, 0, nullptr, 0, nullptr, siv_no_ad.data()));

        auto bad_siv_no_ad = siv_no_ad;
        bad_siv_no_ad[15] ^= 0x01;
        CHECK_FALSE(
            cipher.decrypt_and_verify(nullptr, 0, nullptr, 0, nullptr, bad_siv_no_ad.data()));
        CHECK_FALSE(
            cipher.decrypt_and_verify(nullptr, 0, ad.data(), ad.size(), nullptr, siv_no_ad.data()));

        cipher.encrypt_and_authenticate(
            nullptr, 0, ad.data(), ad.size(), nullptr, siv_with_ad.data());
        CHECK(siv_with_ad != siv_no_ad);
        CHECK(cipher.decrypt_and_verify(
            nullptr, 0, ad.data(), ad.size(), nullptr, siv_with_ad.data()));

        auto bad_ad = ad;
        bad_ad[0] ^= 0x01;
        CHECK_FALSE(cipher.decrypt_and_verify(
            nullptr, 0, bad_ad.data(), bad_ad.size(), nullptr, siv_with_ad.data()));
        CHECK_FALSE(cipher.decrypt_and_verify(nullptr, 0, nullptr, 0, nullptr, siv_with_ad.data()));

        auto bad_siv_with_ad = siv_with_ad;
        bad_siv_with_ad[8] ^= 0x80;    // cleared bit 31
        CHECK_FALSE(cipher.decrypt_and_verify(
            nullptr, 0, ad.data(), ad.size(), nullptr, bad_siv_with_ad.data()));
    }
}

TEST_CASE("AES_SIV doubling exercises both MSB=0 and MSB=1 paths")
{
    auto ref_dbl = [](std::array<byte, 16>& block) -> bool
    {
        const bool msb = (block[0] & 0x80u) != 0;
        for (size_t i = 0; i < 15; ++i)
        {
            block[i] = static_cast<byte>((block[i] << 1u) | (block[i + 1] >> 7u));
        }
        block[15] = static_cast<byte>(block[15] << 1u);
        if (msb)
        {
            block[15] ^= 0x87u;
        }
        return msb;
    };

    auto ref_s2v = [&](const byte* mac_key,
                       size_t half_key_len,
                       const byte* plaintext,
                       size_t text_len,
                       const byte* ad,
                       size_t ad_len,
                       int& first_msb,
                       int& second_msb) -> std::array<byte, 16>
    {
        CryptoPP::CMAC<CryptoPP::AES> cmac(mac_key, half_key_len);
        const std::array<byte, 16> zero_block{};
        std::array<byte, 16> d{};
        cmac.CalculateDigest(d.data(), zero_block.data(), zero_block.size());

        first_msb = -1;
        second_msb = -1;
        if (ad && ad_len > 0)
        {
            first_msb = ref_dbl(d) ? 1 : 0;
            std::array<byte, 16> ad_mac{};
            cmac.CalculateDigest(ad_mac.data(), ad, ad_len);
            for (size_t i = 0; i < 16; ++i)
            {
                d[i] ^= ad_mac[i];
            }
        }

        std::array<byte, 16> siv{};
        if (text_len >= 16)
        {
            std::vector<byte> t(plaintext, plaintext + text_len);
            for (size_t i = 0; i < 16; ++i)
            {
                t[text_len - 16 + i] ^= d[i];
            }
            cmac.CalculateDigest(siv.data(), t.data(), t.size());
        }
        else
        {
            const int msb = ref_dbl(d) ? 1 : 0;
            if (first_msb < 0)
            {
                first_msb = msb;
            }
            else
            {
                second_msb = msb;
            }
            std::array<byte, 16> padded{};
            if (text_len > 0)
            {
                memcpy(padded.data(), plaintext, text_len);
            }
            padded[text_len] = 0x80u;
            for (size_t i = 0; i < 16; ++i)
            {
                d[i] ^= padded[i];
            }
            cmac.CalculateDigest(siv.data(), d.data(), d.size());
        }
        return siv;
    };

    const std::array<byte, 12> ad_data
        = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c};
    const std::array<byte, 7> short_pt = {0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67};
    const std::array<byte, 20> long_pt
        = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
           0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23};

    for (size_t key_len : {size_t{32}, size_t{48}, size_t{64}})
    {
        size_t seen_pair[2][2] = {{0, 0}, {0, 0}};
        size_t seen_single[2] = {0, 0};

        for (unsigned seed = 0; seed < 32; ++seed)
        {
            std::vector<byte> key(key_len);
            for (size_t i = 0; i < key_len; ++i)
            {
                key[i] = static_cast<byte>((seed * 29u + i * 7u + 3u) & 0xFFu);
            }
            securefs::AES_SIV cipher(key.data(), key.size());

            // 1. Short plaintext with AD -> exercises dbl twice
            {
                int first_msb = -1;
                int second_msb = -1;
                const auto expected_siv = ref_s2v(key.data(),
                                                  key_len / 2,
                                                  short_pt.data(),
                                                  short_pt.size(),
                                                  ad_data.data(),
                                                  ad_data.size(),
                                                  first_msb,
                                                  second_msb);
                REQUIRE(first_msb >= 0);
                REQUIRE(second_msb >= 0);
                ++seen_pair[first_msb][second_msb];

                std::array<byte, short_pt.size()> ct{};
                std::array<byte, 16> actual_siv{};
                cipher.encrypt_and_authenticate(short_pt.data(),
                                                short_pt.size(),
                                                ad_data.data(),
                                                ad_data.size(),
                                                ct.data(),
                                                actual_siv.data());
                CHECK(actual_siv == expected_siv);

                std::array<byte, short_pt.size()> recovered{};
                CHECK(cipher.decrypt_and_verify(ct.data(),
                                                ct.size(),
                                                ad_data.data(),
                                                ad_data.size(),
                                                recovered.data(),
                                                actual_siv.data()));
                CHECK(recovered == short_pt);
            }

            // 2. Short plaintext without AD -> exercises dbl once on CMAC(K1, 0^128)
            {
                int first_msb = -1;
                int second_msb = -1;
                const auto expected_siv = ref_s2v(key.data(),
                                                  key_len / 2,
                                                  short_pt.data(),
                                                  short_pt.size(),
                                                  nullptr,
                                                  0,
                                                  first_msb,
                                                  second_msb);
                REQUIRE(first_msb >= 0);
                REQUIRE(second_msb == -1);
                ++seen_single[first_msb];

                std::array<byte, short_pt.size()> ct{};
                std::array<byte, 16> actual_siv{};
                cipher.encrypt_and_authenticate(
                    short_pt.data(), short_pt.size(), nullptr, 0, ct.data(), actual_siv.data());
                CHECK(actual_siv == expected_siv);

                std::array<byte, short_pt.size()> recovered{};
                CHECK(cipher.decrypt_and_verify(
                    ct.data(), ct.size(), nullptr, 0, recovered.data(), actual_siv.data()));
                CHECK(recovered == short_pt);
            }

            // 3. Long plaintext with AD -> exercises dbl once before AD XOR
            {
                int first_msb = -1;
                int second_msb = -1;
                const auto expected_siv = ref_s2v(key.data(),
                                                  key_len / 2,
                                                  long_pt.data(),
                                                  long_pt.size(),
                                                  ad_data.data(),
                                                  ad_data.size(),
                                                  first_msb,
                                                  second_msb);
                REQUIRE(first_msb >= 0);
                REQUIRE(second_msb == -1);

                std::array<byte, long_pt.size()> ct{};
                std::array<byte, 16> actual_siv{};
                cipher.encrypt_and_authenticate(long_pt.data(),
                                                long_pt.size(),
                                                ad_data.data(),
                                                ad_data.size(),
                                                ct.data(),
                                                actual_siv.data());
                CHECK(actual_siv == expected_siv);

                std::array<byte, long_pt.size()> recovered{};
                CHECK(cipher.decrypt_and_verify(ct.data(),
                                                ct.size(),
                                                ad_data.data(),
                                                ad_data.size(),
                                                recovered.data(),
                                                actual_siv.data()));
                CHECK(recovered == long_pt);
            }
        }

        CAPTURE(key_len);
        REQUIRE(seen_single[0] > 0);
        REQUIRE(seen_single[1] > 0);
        REQUIRE(seen_pair[0][0] > 0);
        REQUIRE(seen_pair[0][1] > 0);
        REQUIRE(seen_pair[1][0] > 0);
        REQUIRE(seen_pair[1][1] > 0);
    }
}

TEST_CASE("hmac_sha256_calculate and hmac_sha256_verify")
{
    // RFC 4231 Test Case 1
    {
        const std::array<byte, 20> key
            = {0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
               0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};
        const char msg[] = "Hi There";
        const std::array<byte, 32> expected
            = {0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf,
               0xce, 0xaf, 0x0b, 0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83,
               0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7};

        std::array<byte, 32> mac{};
        securefs::hmac_sha256_calculate(
            msg, strlen(msg), key.data(), key.size(), mac.data(), mac.size());
        CHECK(mac == expected);
        CHECK(securefs::hmac_sha256_verify(
            msg, strlen(msg), key.data(), key.size(), mac.data(), mac.size()));
    }

    // RFC 4231 Test Case 2 + negative / truncation / bounds tests
    const char key_str[] = "Jefe";
    const char msg_str[] = "what do ya want for nothing?";
    const std::array<byte, 32> expected
        = {0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24,
           0x26, 0x08, 0x95, 0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27,
           0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43};

    std::array<byte, 32> mac{};
    securefs::hmac_sha256_calculate(
        msg_str, strlen(msg_str), key_str, strlen(key_str), mac.data(), mac.size());
    CHECK(mac == expected);
    CHECK(securefs::hmac_sha256_verify(
        msg_str, strlen(msg_str), key_str, strlen(key_str), mac.data(), mac.size()));

    // 1-bit flip in message
    {
        std::string bad_msg(msg_str);
        bad_msg[0] ^= 0x01;
        CHECK_FALSE(securefs::hmac_sha256_verify(
            bad_msg.data(), bad_msg.size(), key_str, strlen(key_str), mac.data(), mac.size()));
    }

    // 1-bit flip in key
    {
        std::string bad_key(key_str);
        bad_key[0] ^= 0x01;
        CHECK_FALSE(securefs::hmac_sha256_verify(
            msg_str, strlen(msg_str), bad_key.data(), bad_key.size(), mac.data(), mac.size()));
    }

    // 1-bit flip in mac
    {
        auto bad_mac = mac;
        bad_mac[31] ^= 0x01;
        CHECK_FALSE(securefs::hmac_sha256_verify(
            msg_str, strlen(msg_str), key_str, strlen(key_str), bad_mac.data(), bad_mac.size()));
    }

    // Empty message works cleanly
    {
        std::array<byte, 32> empty_mac1{};
        std::array<byte, 32> empty_mac2{};
        securefs::hmac_sha256_calculate(
            nullptr, 0, key_str, strlen(key_str), empty_mac1.data(), empty_mac1.size());
        securefs::hmac_sha256_calculate(
            "", 0, key_str, strlen(key_str), empty_mac2.data(), empty_mac2.size());
        CHECK(empty_mac1 == empty_mac2);
        CHECK(securefs::hmac_sha256_verify(
            nullptr, 0, key_str, strlen(key_str), empty_mac1.data(), empty_mac1.size()));
        auto bad_empty_mac = empty_mac1;
        bad_empty_mac[0] ^= 0x01;
        CHECK_FALSE(securefs::hmac_sha256_verify(
            nullptr, 0, key_str, strlen(key_str), bad_empty_mac.data(), bad_empty_mac.size()));
    }

    // Truncated verification (mac_len = 16)
    {
        std::array<byte, 16> trunc_mac{};
        securefs::hmac_sha256_calculate(
            msg_str, strlen(msg_str), key_str, strlen(key_str), trunc_mac.data(), trunc_mac.size());
        CHECK(memcmp(trunc_mac.data(), expected.data(), trunc_mac.size()) == 0);
        CHECK(securefs::hmac_sha256_verify(msg_str,
                                           strlen(msg_str),
                                           key_str,
                                           strlen(key_str),
                                           trunc_mac.data(),
                                           trunc_mac.size()));

        auto bad_trunc = trunc_mac;
        bad_trunc[15] ^= 0x80;
        CHECK_FALSE(securefs::hmac_sha256_verify(msg_str,
                                                 strlen(msg_str),
                                                 key_str,
                                                 strlen(key_str),
                                                 bad_trunc.data(),
                                                 bad_trunc.size()));
    }

    // Oversized mac_len = 33 (> DIGESTSIZE) throws CryptoPP::InvalidArgument
    {
        std::array<byte, 33> oversized_mac{};
        CHECK_THROWS_AS(securefs::hmac_sha256_calculate(msg_str,
                                                        strlen(msg_str),
                                                        key_str,
                                                        strlen(key_str),
                                                        oversized_mac.data(),
                                                        oversized_mac.size()),
                        CryptoPP::InvalidArgument);
        CHECK_THROWS_AS(securefs::hmac_sha256_verify(msg_str,
                                                     strlen(msg_str),
                                                     key_str,
                                                     strlen(key_str),
                                                     oversized_mac.data(),
                                                     oversized_mac.size()),
                        CryptoPP::InvalidArgument);
    }
}

TEST_CASE("hkdf RFC 5869 and boundary cases")
{
    // RFC 5869 Test Case 1
    {
        const std::array<byte, 22> ikm
            = {0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
               0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};
        const std::array<byte, 13> salt
            = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};
        const std::array<byte, 10> info
            = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9};
        const std::array<byte, 42> expected_okm
            = {0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
               0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
               0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65};

        std::array<byte, 42> okm{};
        securefs::hkdf(ikm.data(),
                       ikm.size(),
                       salt.data(),
                       salt.size(),
                       info.data(),
                       info.size(),
                       okm.data(),
                       okm.size());
        CHECK(okm == expected_okm);
    }

    // RFC 5869 Test Case 2 (salted, 80-byte IKM/salt/info -> 82-byte OKM) and determinism
    {
        std::array<byte, 80> ikm{};
        std::array<byte, 80> salt{};
        std::array<byte, 80> info{};
        for (size_t i = 0; i < 80; ++i)
        {
            ikm[i] = static_cast<byte>(i);
            salt[i] = static_cast<byte>(0x60u + i);
            info[i] = static_cast<byte>(0xb0u + i);
        }
        const std::array<byte, 82> expected_okm
            = {0xb1, 0x1e, 0x39, 0x8d, 0xc8, 0x03, 0x27, 0xa1, 0xc8, 0xe7, 0xf7, 0x8c, 0x59, 0x6a,
               0x49, 0x34, 0x4f, 0x01, 0x2e, 0xda, 0x2d, 0x4e, 0xfa, 0xd8, 0xa0, 0x50, 0xcc, 0x4c,
               0x19, 0xaf, 0xa9, 0x7c, 0x59, 0x04, 0x5a, 0x99, 0xca, 0xc7, 0x82, 0x72, 0x71, 0xcb,
               0x41, 0xc6, 0x5e, 0x59, 0x0e, 0x09, 0xda, 0x32, 0x75, 0x60, 0x0c, 0x2f, 0x09, 0xb8,
               0x36, 0x77, 0x93, 0xa9, 0xac, 0xa3, 0xdb, 0x71, 0xcc, 0x30, 0xc5, 0x81, 0x79, 0xec,
               0x3e, 0x87, 0xc1, 0x4c, 0x01, 0xd5, 0xc1, 0xf3, 0x43, 0x4f, 0x1d, 0x87};

        std::array<byte, 82> okm1{};
        std::array<byte, 82> okm2{};
        securefs::hkdf(ikm.data(),
                       ikm.size(),
                       salt.data(),
                       salt.size(),
                       info.data(),
                       info.size(),
                       okm1.data(),
                       okm1.size());
        securefs::hkdf(ikm.data(),
                       ikm.size(),
                       salt.data(),
                       salt.size(),
                       info.data(),
                       info.size(),
                       okm2.data(),
                       okm2.size());
        CHECK(okm1 == expected_okm);
        CHECK(okm1 == okm2);

        // Changing a single bit in salt produces distinct output
        auto alt_salt = salt;
        alt_salt[0] ^= 0x01u;
        std::array<byte, 82> okm_alt{};
        securefs::hkdf(ikm.data(),
                       ikm.size(),
                       alt_salt.data(),
                       alt_salt.size(),
                       info.data(),
                       info.size(),
                       okm_alt.data(),
                       okm_alt.size());
        CHECK(okm_alt != okm1);

        // Oversized output length with salt throws (unwinding PODArray<byte, 32> distilled_key)
        std::vector<byte> too_long(255 * 32 + 1);
        CHECK_THROWS_AS(securefs::hkdf(ikm.data(),
                                       ikm.size(),
                                       salt.data(),
                                       salt.size(),
                                       info.data(),
                                       info.size(),
                                       too_long.data(),
                                       too_long.size()),
                        securefs::InvalidArgumentException);
    }

    const std::array<byte, 32> key
        = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
           0xcc, 0xdd, 0xee, 0xff, 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
           0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01};

    // Saltless and empty-info
    {
        std::array<byte, 32> out_null{};
        std::array<byte, 32> out_empty{};
        std::array<byte, 32> out_salted{};
        const byte dummy_salt[] = {0xaa, 0xbb};

        securefs::hkdf(
            key.data(), key.size(), nullptr, 0, nullptr, 0, out_null.data(), out_null.size());
        securefs::hkdf(
            key.data(), key.size(), dummy_salt, 0, "", 0, out_empty.data(), out_empty.size());
        securefs::hkdf(key.data(),
                       key.size(),
                       dummy_salt,
                       sizeof(dummy_salt),
                       nullptr,
                       0,
                       out_salted.data(),
                       out_salted.size());

        CHECK(out_null == out_empty);
        CHECK(out_null != out_salted);

        // Verify saltless 32-byte expand equals HMAC-SHA256(key, 0x01)
        const byte counter = 0x01;
        std::array<byte, 32> expected_hmac{};
        securefs::hmac_sha256_calculate(&counter,
                                        sizeof(counter),
                                        key.data(),
                                        key.size(),
                                        expected_hmac.data(),
                                        expected_hmac.size());
        CHECK(out_null == expected_hmac);
    }

    // Zero output length is a safe no-op
    {
        std::array<byte, 8> sentinel{};
        sentinel.fill(0xA5);
        securefs::hkdf(key.data(), key.size(), nullptr, 0, nullptr, 0, nullptr, 0);
        securefs::hkdf(key.data(), key.size(), nullptr, 0, nullptr, 0, sentinel.data(), 0);
        CHECK(std::all_of(sentinel.begin(), sentinel.end(), [](byte b) { return b == 0xA5; }));
    }

    // Exact maximum output length 255 * 32 = 8160 succeeds; 255 * 32 + 1 = 8161 throws
    {
        constexpr size_t kMaxOutLen = 255 * 32;
        std::vector<byte> max_out1(kMaxOutLen);
        std::vector<byte> max_out2(kMaxOutLen);
        const char info[] = "max-len";

        securefs::hkdf(key.data(),
                       key.size(),
                       nullptr,
                       0,
                       info,
                       strlen(info),
                       max_out1.data(),
                       max_out1.size());
        securefs::hkdf(key.data(),
                       key.size(),
                       nullptr,
                       0,
                       info,
                       strlen(info),
                       max_out2.data(),
                       max_out2.size());
        CHECK(max_out1 == max_out2);

        std::vector<byte> too_long(kMaxOutLen + 1);
        CHECK_THROWS_AS(securefs::hkdf(key.data(),
                                       key.size(),
                                       nullptr,
                                       0,
                                       info,
                                       strlen(info),
                                       too_long.data(),
                                       too_long.size()),
                        securefs::InvalidArgumentException);
    }
}

TEST_CASE("pbkdf_hmac_sha256")
{
    const char password[] = "password";
    const char salt[] = "salt";

    // PBKDF2-HMAC-SHA256 known vectors (iterations = 1, 2, 4096)
    const std::array<byte, 32> expected_iter1
        = {0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22,
           0x52, 0x56, 0xc4, 0xf8, 0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc,
           0x35, 0x48, 0x08, 0x05, 0x98, 0x7c, 0xb7, 0x0b, 0xe1, 0x7b};
    const std::array<byte, 32> expected_iter2
        = {0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3, 0x2d, 0x0a, 0xdf,
           0xf9, 0x28, 0xf0, 0x6d, 0xd0, 0x2a, 0x30, 0x3f, 0x8e, 0xf3, 0xc2,
           0x51, 0xdf, 0xd6, 0xe2, 0xd8, 0x5a, 0x95, 0x47, 0x4c, 0x43};
    const std::array<byte, 32> expected_iter4096
        = {0xc5, 0xe4, 0x78, 0xd5, 0x92, 0x88, 0xc8, 0x41, 0xaa, 0x53, 0x0d,
           0xb6, 0x84, 0x5c, 0x4c, 0x8d, 0x96, 0x28, 0x93, 0xa0, 0x01, 0xce,
           0x4e, 0x11, 0xa4, 0x96, 0x38, 0x73, 0xaa, 0x98, 0x13, 0x4a};

    std::array<byte, 32> out1{};
    std::array<byte, 32> out2{};
    std::array<byte, 32> out4096{};

    CHECK(securefs::pbkdf_hmac_sha256(
              password, strlen(password), salt, strlen(salt), 1, 0.0, out1.data(), out1.size())
          == 1);
    CHECK(out1 == expected_iter1);

    CHECK(securefs::pbkdf_hmac_sha256(
              password, strlen(password), salt, strlen(salt), 2, 0.0, out2.data(), out2.size())
          == 2);
    CHECK(out2 == expected_iter2);

    CHECK(securefs::pbkdf_hmac_sha256(password,
                                      strlen(password),
                                      salt,
                                      strlen(salt),
                                      4096,
                                      0.0,
                                      out4096.data(),
                                      out4096.size())
          == 4096);
    CHECK(out4096 == expected_iter4096);

    // Iterations sensitivity
    CHECK(out1 != out2);
    CHECK(out2 != out4096);

    // Output length variations (16, 32, 48 bytes)
    std::array<byte, 16> out16{};
    std::array<byte, 48> out48{};
    CHECK(securefs::pbkdf_hmac_sha256(
              password, strlen(password), salt, strlen(salt), 2, 0.0, out16.data(), out16.size())
          == 2);
    CHECK(securefs::pbkdf_hmac_sha256(
              password, strlen(password), salt, strlen(salt), 2, 0.0, out48.data(), out48.size())
          == 2);
    CHECK(memcmp(out16.data(), out2.data(), out16.size()) == 0);
    CHECK(memcmp(out48.data(), out2.data(), out2.size()) == 0);
    CHECK(std::any_of(out48.begin() + 32, out48.end(), [](byte b) { return b != 0; }));
}

TEST_CASE("generate_random")
{
    securefs::generate_random(nullptr, 0);

    std::array<byte, 8> sentinel{};
    sentinel.fill(0x5A);
    securefs::generate_random(sentinel.data(), 0);
    CHECK(std::all_of(sentinel.begin(), sentinel.end(), [](byte b) { return b == 0x5A; }));

    std::array<byte, 32> buf1{};
    std::array<byte, 32> buf2{};
    securefs::generate_random(buf1.data(), buf1.size());
    securefs::generate_random(buf2.data(), buf2.size());

    CHECK(std::any_of(buf1.begin(), buf1.end(), [](byte b) { return b != 0; }));
    CHECK(std::any_of(buf2.begin(), buf2.end(), [](byte b) { return b != 0; }));
    CHECK(buf1 != buf2);
}
