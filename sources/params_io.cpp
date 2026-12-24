#include "params_io.h"

#include "crypto.h"
#include "exceptions.h"
#include "mystring.h"
#include "myutils.h"
#include "params.pb.h"
#include "streams.h"

#include <absl/functional/function_ref.h>
#include <absl/strings/escaping.h>
#include <absl/strings/str_format.h>
#include <absl/types/span.h>
#include <algorithm>
#include <argon2.h>
#include <cryptopp/aes.h>
#include <cryptopp/gcm.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/scrypt.h>
#include <cryptopp/secblock.h>
#include <cryptopp/sha.h>
#include <cstdint>
#include <google/protobuf/util/json_util.h>
#include <limits>

#include <string>
#include <string_view>
#include <vector>

namespace securefs
{
namespace
{
    const char* const PBKDF_ALGO_PKCS5 = "pkcs5-pbkdf2-hmac-sha256";
    const char* const PBKDF_ALGO_SCRYPT = "scrypt";
    const char* const PBKDF_ALGO_ARGON2ID = "argon2id";
    constexpr size_t kParamIvSize = 12, kParamMacSize = 16, kParamSaltSize = 32;

    key_type legacy_compute_password_derived_key(const LegacySecurefsJsonParams& legacy,
                                                 absl::Span<const byte> password,
                                                 absl::Span<const byte> effective_salt)
    {
        key_type result;
        if (legacy.pbkdf() == PBKDF_ALGO_ARGON2ID)
        {
            int rc = ::argon2id_hash_raw(legacy.iterations(),
                                         legacy.argon2_m_cost(),
                                         legacy.argon2_p(),
                                         password.data(),
                                         password.size(),
                                         effective_salt.data(),
                                         effective_salt.size(),
                                         result.data(),
                                         result.size());
            if (rc != 0)
            {
                throw_runtime_error(absl::StrFormat("Argon2id hash failure: %d", rc));
            }
        }
        else if (legacy.pbkdf() == PBKDF_ALGO_SCRYPT)
        {
            CryptoPP::Scrypt scrypt;
            scrypt.DeriveKey(result.data(),
                             result.size(),
                             password.data(),
                             password.size(),
                             effective_salt.data(),
                             effective_salt.size(),
                             legacy.iterations(),
                             legacy.scrypt_r(),
                             legacy.scrypt_p());
        }
        else if (legacy.pbkdf() == PBKDF_ALGO_PKCS5 || legacy.pbkdf().empty())
        {
            CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA256> kdf;
            kdf.DeriveKey(result.data(),
                          result.size(),
                          0,
                          password.data(),
                          password.size(),
                          effective_salt.data(),
                          effective_salt.size(),
                          legacy.iterations());
        }
        else
        {
            throwInvalidArgumentException(
                absl::StrFormat("Unknown pbkdf algorithm %s", legacy.pbkdf()));
        }
        return result;
    }

    std::string get_version_header(unsigned version)
    {
        switch (version)
        {
        case 1:
        case 2:
        case 3:
            return "version=1";    // These headers are all the same for backwards compatible
                                   // behavior with old mistakes
        case 4:
            return "version=4";
        default:
            throwInvalidArgumentException("Unknown format version");
        }
    }

    void validate_legacy_params(const LegacySecurefsJsonParams& legacy,
                                std::vector<byte>& out_salt,
                                std::vector<byte>& out_iv,
                                std::vector<byte>& out_mac,
                                std::vector<byte>& out_ciphertext)
    {
        (void)get_version_header(legacy.version());

        if (legacy.pbkdf() == PBKDF_ALGO_ARGON2ID)
        {
            if (legacy.iterations() == 0 || legacy.argon2_m_cost() == 0 || legacy.argon2_p() == 0)
            {
                throwInvalidArgumentException("Invalid argon2id parameters in legacy config");
            }
        }
        else if (legacy.pbkdf() == PBKDF_ALGO_SCRYPT)
        {
            if (legacy.iterations() == 0 || legacy.scrypt_r() == 0 || legacy.scrypt_p() == 0)
            {
                throwInvalidArgumentException("Invalid scrypt parameters in legacy config");
            }
        }
        else if (legacy.pbkdf() == PBKDF_ALGO_PKCS5 || legacy.pbkdf().empty())
        {
            if (legacy.iterations() == 0)
            {
                throwInvalidArgumentException("PBKDF iterations must be positive");
            }
        }
        else
        {
            throwInvalidArgumentException(
                absl::StrFormat("Unknown pbkdf algorithm %s", legacy.pbkdf()));
        }

        if (legacy.salt().empty())
        {
            throwInvalidArgumentException("Empty salt in legacy config");
        }
        out_salt = parse_hex(legacy.salt());

        if (!legacy.has_encrypted_key())
        {
            throwInvalidArgumentException("Missing encrypted_key in legacy config");
        }
        out_iv = parse_hex(legacy.encrypted_key().iv());
        out_mac = parse_hex(legacy.encrypted_key().mac());
        out_ciphertext = parse_hex(legacy.encrypted_key().ciphertext());

        if (out_iv.size() < kMinIvSize || out_iv.size() > kMaxIvSize)
        {
            throwInvalidArgumentException("Invalid IV size in legacy config");
        }
        if (out_mac.size() != kParamMacSize)
        {
            throwInvalidArgumentException("Invalid MAC size in legacy config");
        }
        if (legacy.version() == 4)
        {
            if (out_ciphertext.size() != 3 * key_type::size()
                && out_ciphertext.size() != 4 * key_type::size())
            {
                throwInvalidArgumentException("Invalid encrypted key size for version 4");
            }
        }
        else if (out_ciphertext.size() != key_type::size())
        {
            throwInvalidArgumentException("Invalid encrypted key size");
        }
    }

    void validate_encrypted_params(const EncryptedSecurefsParams& encparams)
    {
        if (encparams.salt().size() != kParamSaltSize)
        {
            throwInvalidArgumentException("Invalid salt size in encrypted config");
        }
        if (encparams.iv().size() != kParamIvSize)
        {
            throwInvalidArgumentException("Invalid IV size in encrypted config");
        }
        if (encparams.mac().size() != kParamMacSize)
        {
            throwInvalidArgumentException("Invalid MAC size in encrypted config");
        }
        if (encparams.ciphertext().empty())
        {
            throwInvalidArgumentException("Empty ciphertext in encrypted config");
        }
        if (!encparams.has_argon2id_params())
        {
            throwInvalidArgumentException("Missing argon2id parameters in encrypted config");
        }
        const auto& a2 = encparams.argon2id_params();
        if (a2.time_cost() == 0 || a2.memory_cost() == 0 || a2.parallelism() == 0)
        {
            throwInvalidArgumentException("Invalid argon2id parameters in encrypted config");
        }
    }

    key_type hmac_sha256(absl::Span<const byte> base_key, StreamBase& key_stream)
    {
        key_type result;
        CryptoPP::HMAC<CryptoPP::SHA256> hmac(base_key.data(), base_key.size());
        std::vector<byte> buffer(4096);
        for (offset_type off = 0;;)
        {
            auto sz = key_stream.read(buffer.data(), off, buffer.size());
            if (sz <= 0)
            {
                break;
            }
            hmac.Update(buffer.data(), sz);
            off += sz;
        }
        hmac.TruncatedFinal(result.data(), result.size());
        return result;
    }

    // Because we have had two historical ways of key derivation when key file is present, we need
    // to try them in sequence.
    bool try_legacy_password_derived_key(const LegacySecurefsJsonParams& legacy,
                                         absl::Span<const byte> original_salt,
                                         absl::Span<const byte> password,
                                         /* nullable */ StreamBase* key_stream,
                                         absl::FunctionRef<bool(const key_type&)> try_func)
    {
        if (key_stream == nullptr)
        {
            return try_func(legacy_compute_password_derived_key(legacy, password, original_salt));
        }
        return try_func(legacy_compute_password_derived_key(
                   legacy, password, hmac_sha256(original_salt, *key_stream)))
            || try_func(hmac_sha256(
                legacy_compute_password_derived_key(legacy, password, original_salt), *key_stream));
    }

    void assign(std::string* str, absl::Span<const byte> span)
    {
        str->assign(reinterpret_cast<const char*>(span.data()), span.size());
    }
    void randomize(std::string* str, size_t size)
    {
        str->resize(size);
        generate_random(str->data(), str->size());
    }
    key_type compute_password_derived_key(const EncryptedSecurefsParams& encparams,
                                          absl::Span<const byte> password,
                                          /* nullable */ StreamBase* key_stream)
    {
        key_type key,
            effective_salt(reinterpret_cast<const byte*>(encparams.salt().data()),
                           encparams.salt().size());
        if (key_stream)
        {
            effective_salt = hmac_sha256(as_byte_span(encparams.salt()), *key_stream);
        }

        int rc = ::argon2id_hash_raw(encparams.argon2id_params().time_cost(),
                                     encparams.argon2id_params().memory_cost(),
                                     encparams.argon2id_params().parallelism(),
                                     password.data(),
                                     password.size(),
                                     effective_salt.data(),
                                     effective_salt.size(),
                                     key.data(),
                                     key.size());
        if (rc)
        {
            throw_runtime_error(
                absl::StrFormat("argon2id key derivation fails with error code %d", rc));
        }
        return key;
    }
}    // namespace

void validate_size_params(const DecryptedSecurefsParams::SizeParams& size_params)
{
    if (size_params.iv_size() < kMinIvSize || size_params.iv_size() > kMaxIvSize)
    {
        throwInvalidArgumentException("IV size must be between 12 and 32 bytes");
    }
    if (size_params.block_size() < kMinBlockSize || size_params.block_size() > kMaxBlockSize)
    {
        throwInvalidArgumentException("Block size must be between 32 bytes and 16 MiB");
    }
    if (size_params.max_padding_size() > kMaxPaddingSize)
    {
        throwInvalidArgumentException("Max padding size exceeds 64 MiB");
    }
}

DecryptedSecurefsParams decrypt(const LegacySecurefsJsonParams& legacy,
                                absl::Span<const byte> password,
                                /* nullable */ StreamBase* key_stream)
{
    std::vector<byte> original_salt, iv, mac, ciphertext;
    validate_legacy_params(legacy, original_salt, iv, mac, ciphertext);
    auto header = get_version_header(legacy.version());

    DecryptedSecurefsParams result;
    result.mutable_size_params()->set_block_size(legacy.has_block_size() ? legacy.block_size()
                                                                         : 4096);
    result.mutable_size_params()->set_iv_size(legacy.has_iv_size() ? legacy.iv_size() : 32);
    result.mutable_size_params()->set_max_padding_size(legacy.max_padding());
    validate_size_params(result.size_params());

    CryptoPP::AlignedSecByteBlock master_key;

    bool success = try_legacy_password_derived_key(
        legacy,
        original_salt,
        password,
        key_stream,
        [&](const key_type& wrapping_key)
        {
            CryptoPP::GCM<CryptoPP::AES>::Decryption dec;
            dec.SetKeyWithIV(wrapping_key.data(), wrapping_key.size(), iv.data(), iv.size());
            master_key.resize(ciphertext.size());
            return dec.DecryptAndVerify(master_key.data(),
                                        mac.data(),
                                        mac.size(),
                                        iv.data(),
                                        static_cast<int>(iv.size()),
                                        reinterpret_cast<const byte*>(header.data()),
                                        header.size(),
                                        ciphertext.data(),
                                        ciphertext.size());
        });

    if (!success)
    {
        throw PasswordOrKeyfileIncorrectException();
    }
    if (legacy.version() == 4)
    {
        if (master_key.size() != 3 * key_type::size() && master_key.size() != 4 * key_type::size())
        {
            throwInvalidArgumentException("Invalid master key size");
        }
        assign(result.mutable_lite_format_params()->mutable_name_key(),
               {master_key.data(), key_type::size()});
        assign(result.mutable_lite_format_params()->mutable_content_key(),
               {master_key.data() + key_type::size(), key_type::size()});
        assign(result.mutable_lite_format_params()->mutable_xattr_key(),
               {master_key.data() + 2 * key_type::size(), key_type::size()});
        if (master_key.size() == 4 * key_type::size())
        {
            assign(result.mutable_lite_format_params()->mutable_padding_key(),
                   {master_key.data() + 3 * key_type::size(), key_type::size()});
        }
    }
    else
    {
        if (master_key.size() != key_type::size())
        {
            throwInvalidArgumentException("Invalid master key size");
        }
        assign(result.mutable_full_format_params()->mutable_master_key(),
               {master_key.data(), master_key.size()});
    }
    if (legacy.version() == 1)
    {
        result.mutable_full_format_params()->set_legacy_file_table_io(true);
    }
    if (legacy.version() == 3)
    {
        result.mutable_full_format_params()->set_store_time(true);
    }
    if (result.has_lite_format_params() && legacy.long_name_component())
    {
        result.mutable_lite_format_params()->set_long_name_threshold(128);
    }
    if (result.has_lite_format_params())
    {
        warn_if_key_not_random(
            as_byte_span(result.lite_format_params().name_key()), __FILE__, __LINE__);
        warn_if_key_not_random(
            as_byte_span(result.lite_format_params().content_key()), __FILE__, __LINE__);
        warn_if_key_not_random(
            as_byte_span(result.lite_format_params().xattr_key()), __FILE__, __LINE__);
        if (!result.lite_format_params().padding_key().empty())
        {
            warn_if_key_not_random(
                as_byte_span(result.lite_format_params().padding_key()), __FILE__, __LINE__);
        }
    }
    else
    {
        warn_if_key_not_random(
            as_byte_span(result.full_format_params().master_key()), __FILE__, __LINE__);
    }
    return result;
}
DecryptedSecurefsParams decrypt(const EncryptedSecurefsParams& encparams,
                                absl::Span<const byte> password,
                                /* nullable */ StreamBase* key_stream)
{
    validate_encrypted_params(encparams);
    auto wrapping_key = compute_password_derived_key(encparams, password, key_stream);
    CryptoPP::GCM<CryptoPP::AES>::Decryption dec;
    dec.SetKeyWithIV(wrapping_key.data(),
                     wrapping_key.size(),
                     reinterpret_cast<const byte*>(encparams.iv().data()),
                     encparams.iv().size());
    CryptoPP::AlignedSecByteBlock plaintext(encparams.ciphertext().size());
    if (!dec.DecryptAndVerify(plaintext.data(),
                              reinterpret_cast<const byte*>(encparams.mac().data()),
                              encparams.mac().size(),
                              reinterpret_cast<const byte*>(encparams.iv().data()),
                              static_cast<int>(encparams.iv().size()),
                              nullptr,
                              0,
                              reinterpret_cast<const byte*>(encparams.ciphertext().data()),
                              encparams.ciphertext().size()))
    {
        throw PasswordOrKeyfileIncorrectException();
    }
    DecryptedSecurefsParams result;
    if (!result.ParseFromArray(plaintext.data(), plaintext.size()))
    {
        throwInvalidArgumentException(
            "The config file has an invalid format, even though it decrypted successfully");
    }
    validate_size_params(result.size_params());
    return result;
}
EncryptedSecurefsParams encrypt(const DecryptedSecurefsParams& decparams,
                                const EncryptedSecurefsParams::Argon2idParams& argon2id_params,
                                absl::Span<const byte> password,
                                /* nullable */ StreamBase* key_stream)
{
    validate_size_params(decparams.size_params());

    EncryptedSecurefsParams result;
    randomize(result.mutable_iv(), kParamIvSize);
    randomize(result.mutable_salt(), kParamSaltSize);
    result.mutable_mac()->resize(kParamMacSize);
    result.mutable_argon2id_params()->CopyFrom(argon2id_params);

    auto plaintext = decparams.SerializeAsString();
    DEFER(CryptoPP::SecureWipeBuffer(reinterpret_cast<byte*>(plaintext.data()), plaintext.size()));
    result.mutable_ciphertext()->resize(plaintext.size());

    auto wrapping_key = compute_password_derived_key(result, password, key_stream);
    CryptoPP::GCM<CryptoPP::AES>::Encryption enc;
    enc.SetKeyWithIV(wrapping_key.data(),
                     wrapping_key.size(),
                     reinterpret_cast<const byte*>(result.iv().data()),
                     result.iv().size());
    enc.EncryptAndAuthenticate(reinterpret_cast<byte*>(result.mutable_ciphertext()->data()),
                               reinterpret_cast<byte*>(result.mutable_mac()->data()),
                               kParamMacSize,
                               reinterpret_cast<const byte*>(result.iv().data()),
                               kParamIvSize,
                               nullptr,
                               0,
                               reinterpret_cast<const byte*>(plaintext.data()),
                               plaintext.size());
    return result;
}

DecryptedSecurefsParams decrypt(std::string_view content,
                                absl::Span<const byte> password,
                                /* nullable */ StreamBase* key_stream,
                                /* nullable */ bool* is_legacy_json)
{
    if (content.empty())
    {
        throwInvalidArgumentException("Empty configuration content");
    }
    EncryptedSecurefsParams encparams;
    if (content.size() <= static_cast<size_t>(std::numeric_limits<int>::max())
        && encparams.ParseFromArray(content.data(), static_cast<int>(content.size())))
    {
        auto result = decrypt(encparams, password, key_stream);
        if (is_legacy_json)
        {
            *is_legacy_json = false;
        }
        return result;
    }
    LegacySecurefsJsonParams legacy;
    google::protobuf::util::JsonParseOptions parse_options;
    parse_options.ignore_unknown_fields = false;
    auto status = google::protobuf::util::JsonStringToMessage(content, &legacy, parse_options);
    if (!status.ok())
    {
        throwInvalidArgumentException(
            "The configuration file can neither be parsed as protobuf nor as JSON");
    }
    auto result = decrypt(legacy, password, key_stream);
    if (is_legacy_json)
    {
        *is_legacy_json = true;
    }
    return result;
}
}    // namespace securefs
