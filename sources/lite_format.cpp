#include "lite_format.h"
#include "crypto.h"
#include "exceptions.h"
#include "lite_long_name_lookup_table.h"
#include "lock_guard.h"
#include "logger.h"
#include "mystring.h"
#include "myutils.h"
#include "params.pb.h"
#include "platform.h"
#include "tags.h"
#include "xattr_name.h"

#include <absl/base/thread_annotations.h>
#include <absl/container/inlined_vector.h>
#include <absl/strings/match.h>
#include <absl/strings/str_cat.h>
#include <absl/strings/str_format.h>
#include <absl/strings/str_join.h>
#include <absl/strings/str_split.h>
#include <absl/utility/utility.h>
#include <cryptopp/blake2.h>
#include <cryptopp/sha.h>
#include <cstdio>
#include <uni_algo/case.h>
#include <uni_algo/norm.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace securefs::lite_format
{
std::unique_ptr<securefs::lite::AESGCMCryptStream>
StreamOpener::open(std::shared_ptr<StreamBase> base, StreamOpenMode mode)
{
    return std::make_unique<securefs::lite::AESGCMCryptStream>(
        std::move(base), *this, block_size_, iv_size_, verify_, mode);
}

void StreamOpener::compute_session_key(const std::array<unsigned char, 16>& id,
                                       std::array<unsigned char, 16>& outkey)
{
    content_ecb.get().ProcessData(outkey.data(), id.data(), id.size());
}

unsigned StreamOpener::compute_padding(const std::array<unsigned char, 16>& id)
{
    if (max_padding_size_ <= 0)
    {
        return 0;
    }
    return lite::default_compute_padding(
        max_padding_size_, padding_ecb.get(), id.data(), id.size());
}

void StreamOpener::validate()
{
    if (iv_size_ < kMinIvSize || iv_size_ > kMaxIvSize)
    {
        throwInvalidArgumentException("IV size must be between 12 and 32 bytes");
    }
    if (block_size_ < kMinBlockSize || block_size_ > kMaxBlockSize)
    {
        throwInvalidArgumentException("Block size must be between 32 bytes and 16 MiB");
    }
    if (max_padding_size_ > kMaxPaddingSize)
    {
        throwInvalidArgumentException("Max padding size exceeds 64 MiB");
    }
    warn_if_key_not_random(content_master_key_, __FILE__, __LINE__);
    if (max_padding_size_ > 0)
    {
        warn_if_key_not_random(padding_master_key_, __FILE__, __LINE__);
        if (padding_master_key_ == decltype(padding_master_key_)())
        {
            throw_runtime_error("Padding key is empty");
        }
    }
}

std::vector<byte> XattrCryptor::encrypt(const char* value, size_t size)
{
    std::vector<byte> result(infer_encrypted_size(size));
    generate_random(result.data(), iv_size_);
    crypt_.get().enc.EncryptAndAuthenticate(result.data() + iv_size_,
                                            result.data() + (result.size() - kMacSize),
                                            kMacSize,
                                            result.data(),
                                            static_cast<int>(iv_size_),
                                            nullptr,
                                            0,
                                            reinterpret_cast<const byte*>(value),
                                            size);
    return result;
}
void XattrCryptor::decrypt(const byte* input, size_t size, byte* output, size_t out_size)
{
    if (size < iv_size_ + kMacSize)
    {
        throw XattrVerificationException();
    }
    const size_t plaintext_size = size - iv_size_ - kMacSize;
    if (plaintext_size > out_size)
    {
        throwInvalidArgumentException("Insufficient output buffer size");
    }
    bool success = crypt_.get().dec.DecryptAndVerify(output,
                                                     input + (size - kMacSize),
                                                     kMacSize,
                                                     input,
                                                     static_cast<int>(iv_size_),
                                                     nullptr,
                                                     0,
                                                     input + iv_size_,
                                                     plaintext_size);
    if (!success && verify_)
    {
        throw XattrVerificationException();
    }
}
size_t XattrCryptor::infer_decrypted_size(size_t encrypted_size)
{
    if (encrypted_size >= iv_size_ + kMacSize)
    {
        return encrypted_size - (iv_size_ + kMacSize);
    }
    return 0;
}
size_t XattrCryptor::infer_encrypted_size(size_t decrypted_size)
{
    if (decrypted_size > std::numeric_limits<size_t>::max() - iv_size_ - kMacSize)
    {
        throwInvalidArgumentException("Decrypted xattr size too large");
    }
    return decrypted_size + iv_size_ + kMacSize;
}

namespace
{
    bool is_valid_virtual_filename_component(std::string_view name) noexcept
    {
        return !name.empty() && name != "." && name != ".." && !absl::StrContains(name, '/')
            && !absl::StrContains(name, '\0');
    }

    class InvalidFilenameException : public VerificationException
    {
    private:
        std::string m_filename;

    public:
        explicit InvalidFilenameException(std::string filename) : m_filename(std::move(filename)) {}

        std::string message() const override
        {
            return absl::StrFormat("Invalid filename \"%s\"", m_filename);
        }
        int error_number() const noexcept override { return EINVAL; }
    };

    class AESSIVBasedNameTranslator : public NameTranslator
    {
    public:
        static constexpr size_t kSIVSize = AES_SIV::IV_SIZE;

        explicit AESSIVBasedNameTranslator(const key_type& name_master_key)
            : name_master_key_(name_master_key)
            , name_aes_siv_(
                  [this]()
                  {
                      return std::make_unique<AES_SIV>(name_master_key_.data(),
                                                       name_master_key_.size());
                  })
        {
        }

    protected:
        AES_SIV& get_siv() const { return name_aes_siv_.get(); }

    protected:
        key_type name_master_key_;
        mutable ThreadLocal<AES_SIV> name_aes_siv_;
    };

    class LegacyNameTranslator : public AESSIVBasedNameTranslator
    {
    public:
        LegacyNameTranslator(const key_type& name_master_key)
            : AESSIVBasedNameTranslator(name_master_key)
        {
        }

        std::string encrypt_full_path(std::string_view path,
                                      std::string* out_encrypted_last_component) override
        {
            if (path.empty())
            {
                return {};
            }
            else if (path.size() == 1 && path[0] == '/')
            {
                return ".";
            }
            auto str = legacy_encrypt_path(get_siv(), path);
            if (!str.empty() && str.front() == '/')
            {
                str.erase(str.begin());
                return str;
            }
            return str;
        }

        std::variant<InvalidNameTag, LongNameTag, std::string>
        decrypt_path_component(std::string_view path) override
        {
            std::string decoded_bytes;
            decoded_bytes.reserve(path.size());
            base32_decode(path.data(), path.size(), decoded_bytes);
            if (decoded_bytes.size() <= kSIVSize)
            {
                WARN_LOG("Skipping too small encrypted filename %s", path);
                return InvalidNameTag{};
            }
            std::string result(decoded_bytes.size() - kSIVSize, '\0');
            bool success = get_siv().decrypt_and_verify(&decoded_bytes[kSIVSize],
                                                        result.size(),
                                                        nullptr,
                                                        0,
                                                        result.data(),
                                                        decoded_bytes.data());
            if (success)
            {
                if (!is_valid_virtual_filename_component(result))
                {
                    WARN_LOG("Skipping invalid decrypted filename for %s", path);
                    return InvalidNameTag{};
                }
                return result;
            }
            return InvalidNameTag{};
        }

        std::string encrypt_path_for_symlink(std::string_view path) override
        {
            if (path.empty())
            {
                return {};
            }
            else if (path.size() == 1 && path[0] == '/')
            {
                return ".";
            }
            return legacy_encrypt_path(get_siv(), path);
        }
        std::string decrypt_path_from_symlink(std::string_view path) override
        {
            if (path.empty())
            {
                return {};
            }
            else if (path == ".")
            {
                return "/";
            }
            return legacy_decrypt_path(get_siv(), path);
        }

        unsigned max_virtual_path_component_size(unsigned physical_path_component_size) override
        {
            if (physical_path_component_size <= kSIVSize * 8 / 5)
            {
                return 0;
            }
            return physical_path_component_size * 5 / 8 - kSIVSize;
        }

    private:
        static std::string legacy_encrypt_path(AES_SIV& encryptor, std::string_view path)
        {
            byte buffer[2032];
            std::string result;
            result.reserve((path.size() * 8 + 4) / 5);
            size_t last_nonseparator_index = 0;
            std::string encoded_part;

            for (size_t i = 0; i <= path.size(); ++i)
            {
                if (i >= path.size() || path[i] == '/')
                {
                    if (i > last_nonseparator_index)
                    {
                        const char* slice = path.data() + last_nonseparator_index;
                        size_t slice_size = i - last_nonseparator_index;
                        if (slice_size > 2000)
                            throwVFSException(ENAMETOOLONG);
                        encryptor.encrypt_and_authenticate(
                            slice, slice_size, nullptr, 0, buffer + kSIVSize, buffer);
                        base32_encode(buffer, slice_size + kSIVSize, encoded_part);
                        result.append(encoded_part);
                    }
                    if (i < path.size())
                        result.push_back('/');
                    last_nonseparator_index = i + 1;
                }
            }
            return result;
        }

        static std::string legacy_decrypt_path(AES_SIV& decryptor, std::string_view path)
        {
            constexpr size_t kMaxDecodedPartSize = 2032;
            std::string result, decoded_part, decrypted_part;
            result.reserve(path.size() * 5 / 8 + 10);
            size_t last_nonseparator_index = 0;

            for (size_t i = 0; i <= path.size(); ++i)
            {
                if (i >= path.size() || path[i] == '/')
                {
                    if (i > last_nonseparator_index)
                    {
                        const char* slice = path.data() + last_nonseparator_index;
                        size_t slice_size = i - last_nonseparator_index;

                        base32_decode(slice, slice_size, decoded_part);
                        if (decoded_part.size() >= kMaxDecodedPartSize)
                            throwVFSException(ENAMETOOLONG);
                        if (decoded_part.size() <= kSIVSize)
                            throw InvalidFilenameException(std::string(path));

                        decrypted_part.resize(decoded_part.size() - kSIVSize);
                        bool success = decryptor.decrypt_and_verify(&decoded_part[kSIVSize],
                                                                    decrypted_part.size(),
                                                                    nullptr,
                                                                    0,
                                                                    decrypted_part.data(),
                                                                    &decoded_part[0]);
                        if (!success)
                            throw InvalidFilenameException(std::string(path));
                        result.append(decrypted_part);
                    }
                    if (i < path.size())
                        result.push_back('/');
                    last_nonseparator_index = i + 1;
                }
            }
            return result;
        }
    };

    class NewStyleNameTranslator : public AESSIVBasedNameTranslator
    {
    private:
        std::string long_name_suffix_;
        unsigned threshold_;

    public:
        static constexpr size_t kHashSize = 32;
        static constexpr size_t kComponentSizeInSymlink = 60;

        static constexpr std::string_view kLegacyLongNameSuffix = "...";
        // Default to "..." for backward compatibility if not specified.
        NewStyleNameTranslator(const key_type& name_master_key,
                               unsigned long_name_threshold,
                               std::string long_name_suffix)
            : AESSIVBasedNameTranslator(name_master_key)
            , long_name_suffix_(std::move(long_name_suffix))
            , threshold_(long_name_threshold)
        {
            if (long_name_suffix_.empty())
            {
                long_name_suffix_ = kLegacyLongNameSuffix;
            }
        }

        std::string encrypt_full_path(std::string_view path,
                                      std::string* out_encrypted_last_component) override
        {
            absl::InlinedVector<std::string_view, 7> splits = absl::StrSplit(path, '/');
            std::string result;
            result.reserve(path.size() * 3);
            result.push_back('.');

            absl::InlinedVector<unsigned char, 256> aes_buffer;
            std::string part;
            part.reserve(260);

            auto&& siv = get_siv();

            for (std::string_view view : splits)
            {
                result.push_back('/');
                if (view.empty())
                {
                    continue;
                }
                if (view.size() <= threshold_)
                {
                    aes_buffer.resize(view.size() + kSIVSize);
                    siv.encrypt_and_authenticate(view.data(),
                                                 view.size(),
                                                 nullptr,
                                                 0,
                                                 aes_buffer.data() + kSIVSize,
                                                 aes_buffer.data());
                    base32_encode(aes_buffer.data(), aes_buffer.size(), part);
                    result.append(part);
                }
                else
                {
                    result.append(compute_long_name_physical_component(view));
                }
            }
            if (out_encrypted_last_component != nullptr && !splits.empty()
                && splits.back().size() > threshold_)
            {
                auto view = splits.back();
                aes_buffer.resize(view.size() + kSIVSize);
                siv.encrypt_and_authenticate(view.data(),
                                             view.size(),
                                             nullptr,
                                             0,
                                             aes_buffer.data() + kSIVSize,
                                             aes_buffer.data());
                base32_encode(aes_buffer.data(), aes_buffer.size(), *out_encrypted_last_component);
            }
            return result;
        }

        std::variant<InvalidNameTag, LongNameTag, std::string>
        decrypt_path_component(std::string_view path) override
        {
            if (absl::EndsWith(path, long_name_suffix_))
            {
                return LongNameTag{};
            }
            std::string decoded_bytes;
            decoded_bytes.reserve(path.size());
            base32_decode(path.data(), path.size(), decoded_bytes);
            if (decoded_bytes.size() <= kSIVSize)
            {
                WARN_LOG("Skipping too small encrypted filename %s", path);
                return InvalidNameTag{};
            }
            std::string result(decoded_bytes.size() - kSIVSize, '\0');
            bool success = get_siv().decrypt_and_verify(&decoded_bytes[kSIVSize],
                                                        result.size(),
                                                        nullptr,
                                                        0,
                                                        result.data(),
                                                        decoded_bytes.data());
            if (success)
            {
                if (!is_valid_virtual_filename_component(result))
                {
                    WARN_LOG("Skipping invalid decrypted filename for %s", path);
                    return InvalidNameTag{};
                }
                return result;
            }
            return InvalidNameTag{};
        }

        std::string encrypt_path_for_symlink(std::string_view path) override
        {
            if (path.empty())
            {
                return {};
            }
            std::vector<unsigned char> buffer(path.size() + kSIVSize);
            get_siv().encrypt_and_authenticate(
                path.data(), path.size(), nullptr, 0, buffer.data() + kSIVSize, buffer.data());
            std::string result, part;
            result.reserve(path.size() * 2);
            part.reserve(255);
            for (size_t i = 0; i < buffer.size(); i += kComponentSizeInSymlink)
            {
                base32_encode(
                    buffer.data() + i, std::min(kComponentSizeInSymlink, buffer.size() - i), part);
                result.push_back('/');
                result.append(part);
            }
            return result;
        }

        std::string decrypt_path_from_symlink(std::string_view path) override
        {
            if (path.empty())
            {
                return {};
            }
            std::string tmp, decoded;
            tmp.reserve(path.size());
            decoded.reserve(path.size());
            for (char c : path)
            {
                if (c != '/')
                {
                    tmp.push_back(c);
                }
            }
            base32_decode(tmp.data(), tmp.size(), decoded);
            if (decoded.size() <= kSIVSize)
            {
                throw InvalidFilenameException(std::string(path));
            }
            tmp.resize(decoded.size() - kSIVSize);
            if (!get_siv().decrypt_and_verify(decoded.data() + kSIVSize,
                                              decoded.size() - kSIVSize,
                                              nullptr,
                                              0,
                                              tmp.data(),
                                              decoded.data()))
            {
                throw InvalidFilenameException(std::string(path));
            }
            return tmp;
        }

        bool verify_long_name_mapping(std::string_view physical_name,
                                      std::string_view decrypted_name) const override
        {
            if (decrypted_name.size() <= threshold_)
            {
                return false;
            }
            return compute_long_name_physical_component(decrypted_name) == physical_name;
        }

        unsigned max_virtual_path_component_size(unsigned physical_path_component_size) override
        {
            if (physical_path_component_size * 5 / 8 <= kSIVSize)
            {
                return 0;
            }
            if (physical_path_component_size <= (threshold_ + kSIVSize) * 8 / 5)
            {
                return physical_path_component_size * 5 / 8 - kSIVSize;
            }
            return 65535;
        }

    private:
        std::string compute_long_name_physical_component(std::string_view component) const
        {
            std::array<unsigned char, kHashSize + kSIVSize> aes_buffer;
            CryptoPP::BLAKE2b blake(reinterpret_cast<const byte*>(name_master_key_.data()),
                                    name_master_key_.size(),
                                    nullptr,
                                    0,
                                    nullptr,
                                    0,
                                    false,
                                    kHashSize);
            blake.Update(reinterpret_cast<const byte*>(component.data()), component.size());
            std::array<unsigned char, kHashSize> digest;
            blake.TruncatedFinal(digest.data(), digest.size());
            get_siv().encrypt_and_authenticate(digest.data(),
                                               digest.size(),
                                               nullptr,
                                               0,
                                               aes_buffer.data() + kSIVSize,
                                               aes_buffer.data());
            std::string physical;
            base32_encode(aes_buffer.data(), aes_buffer.size(), physical);
            physical.append(long_name_suffix_);
            return physical;
        }
    };

    class NoOpNameTranslator : public NameTranslator
    {
    public:
        NoOpNameTranslator() = default;
        bool is_no_op() const noexcept override { return true; }
        std::string encrypt_full_path(std::string_view path,
                                      std::string* out_encrypted_last_component) override
        {
            if (absl::StartsWith(path, "/"))
            {
                return absl::StrCat(".", path);
            }
            return absl::StrCat("./", path);
        }

        absl::variant<InvalidNameTag, LongNameTag, std::string>
        decrypt_path_component(std::string_view path) override
        {
            return std::string{path.data(), path.size()};
        }

        std::string encrypt_path_for_symlink(std::string_view path) override
        {
            return {path.data(), path.size()};
        }
        std::string decrypt_path_from_symlink(std::string_view path) override
        {
            return {path.data(), path.size()};
        }

        unsigned max_virtual_path_component_size(unsigned physical_path_component_size) override
        {
            return physical_path_component_size;
        }
    };

    class PathNormalizingNameTranslator : public NameTranslator
    {
    public:
        PathNormalizingNameTranslator(std::shared_ptr<NameTranslator> delegate,
                                      bool case_fold,
                                      bool nfc)
            : delegate_(std::move(delegate)), case_fold_(case_fold), nfc_(nfc)
        {
        }

        std::string encrypt_full_path(std::string_view path,
                                      std::string* out_encrypted_last_component) override
        {
            try
            {
                std::string normed_string;
                std::string_view subject = path;
                if (nfc_)
                {
                    normed_string = una::norm::to_nfc_utf8(subject);
                    subject = normed_string;
                }
                if (case_fold_)
                {
                    normed_string = una::cases::to_casefold_utf8(subject);
                    subject = normed_string;
                }
                return delegate_->encrypt_full_path(normed_string, out_encrypted_last_component);
            }
            catch (const std::exception& e)
            {
                WARN_LOG("Failed to normalize path %s: %s", path, e.what());
                return delegate_->encrypt_full_path(path, out_encrypted_last_component);
            }
        }

        absl::variant<InvalidNameTag, LongNameTag, std::string>
        decrypt_path_component(std::string_view path) override
        {
            return delegate_->decrypt_path_component(path);
        }

        std::string encrypt_path_for_symlink(std::string_view path) override
        {
            return delegate_->encrypt_path_for_symlink(path);
        }
        std::string decrypt_path_from_symlink(std::string_view path) override
        {
            return delegate_->decrypt_path_from_symlink(path);
        }

        bool verify_long_name_mapping(std::string_view physical_name,
                                      std::string_view decrypted_name) const override
        {
            return delegate_->verify_long_name_mapping(physical_name, decrypted_name);
        }

        unsigned max_virtual_path_component_size(unsigned physical_path_component_size) override
        {
            return delegate_->max_virtual_path_component_size(physical_path_component_size);
        }

    private:
        std::shared_ptr<NameTranslator> delegate_;
        bool case_fold_;
        bool nfc_;
    };

    class DirectoryImpl : public Directory
    {
    public:
        DirectoryImpl(std::string dir_abs_path, NameTranslator& name_trans, StreamOpener& opener)
            : dir_abs_path_(std::move(dir_abs_path)), name_trans_(name_trans), opener_(opener)
        {
            under_traverser_ = OSService::get_default().create_traverser(dir_abs_path_);
        }

        void fstat(fuse_stat* stat) override ABSL_EXCLUSIVE_LOCKS_REQUIRED(*this)
        {
            under_traverser_->fstat(stat);
        }

        void chmod(fuse_mode_t mode) override ABSL_EXCLUSIVE_LOCKS_REQUIRED(*this)
        {
            under_traverser_->chmod(mode);
        }

        void chown(fuse_uid_t uid, fuse_gid_t gid) override ABSL_EXCLUSIVE_LOCKS_REQUIRED(*this)
        {
            under_traverser_->chown(uid, gid);
        }

        void utimens(const fuse_timespec ts[2]) override ABSL_EXCLUSIVE_LOCKS_REQUIRED(*this)
        {
            under_traverser_->utimens(ts);
        }

        bool next(std::string* name,
                  fuse_stat* stbuf,
                  bool request_plus,
                  bool* out_has_full_stat) override ABSL_EXCLUSIVE_LOCKS_REQUIRED(*this)
        {
            const bool do_plus
                = request_plus && stbuf != nullptr && opener_.can_compute_virtual_size();
            std::string under_name;

            while (true)
            {
                if (out_has_full_stat)
                {
                    *out_has_full_stat = false;
                }
                if (stbuf)
                {
                    memset(stbuf, 0, sizeof(*stbuf));
                }
                if (!under_traverser_->next(&under_name, stbuf))
                    return false;
                if (!name)
                    return true;

                if (under_name.empty())
                    continue;

                // Never call stat_entry() on "." or "..": on mount root "/", fstatat(dirfd, "..")
                // would stat the host parent directory outside the encrypted repository. Always
                // emit FillDirFlags::kNone for "." and "..".
                if (under_name == "." || under_name == "..")
                {
                    name->swap(under_name);
                    return true;
                }

                // Filter and decrypt names BEFORE calling stat_entry(), so dotfiles
                // (.long_names.db, .securefs.json, foreign files) and undecryptable entries never
                // incur an extra fstatat().
                std::string virtual_name;
                if (name_trans_.is_no_op())
                {
                    // Plain text name mode
                    virtual_name = under_name;
                }
                else
                {
                    if (under_name[0] == '.')
                        continue;
                    try
                    {
                        // Returning false skips foreign/undecryptable physical entries
                        // (InvalidNameTag) and missing/corrupt .long_names.db lookups instead of
                        // returning true with a stale *name or throwing std::bad_variant_access.
                        bool ok = std::visit(
                            Overload{
                                [&](std::string&& decoded)
                                {
                                    decoded.swap(virtual_name);
                                    return true;
                                },
                                [](const InvalidNameTag&) { return false; },
                                [&](const LongNameTag&) ABSL_EXCLUSIVE_LOCKS_REQUIRED(*this)
                                {
                                    constexpr size_t kMaxEncryptedLongNameSize = 65536;
                                    auto&& table = lazy_get_table();
                                    std::string encrypted_name;
                                    {
                                        LockGuard<LongNameLookupTable> lg(table);
                                        encrypted_name = table.lookup(under_name);
                                    }
                                    if (encrypted_name.empty())
                                    {
                                        return false;
                                    }
                                    if (encrypted_name.size() > kMaxEncryptedLongNameSize)
                                    {
                                        WARN_LOG("Skipping oversized long-name mapping for %s/%s "
                                                 "(size %zu)",
                                                 dir_abs_path_,
                                                 under_name,
                                                 encrypted_name.size());
                                        return false;
                                    }
                                    auto decoded
                                        = name_trans_.decrypt_path_component(encrypted_name);
                                    if (auto* str = std::get_if<std::string>(&decoded))
                                    {
                                        if (!name_trans_.verify_long_name_mapping(under_name, *str))
                                        {
                                            WARN_LOG("Skipping unverified long-name mapping "
                                                     "for %s/%s",
                                                     dir_abs_path_,
                                                     under_name);
                                            return false;
                                        }
                                        str->swap(virtual_name);
                                        return true;
                                    }
                                    return false;
                                }},
                            name_trans_.decrypt_path_component(under_name));
                        if (!ok)
                        {
                            continue;
                        }
                    }
                    catch (const std::exception& e)
                    {
                        WARN_LOG("Skipping filename %s/%s due to exception in decoding: %s",
                                 dir_abs_path_,
                                 under_name,
                                 e.what());
                        continue;
                    }
                }

                if (do_plus)
                {
                    const fuse_mode_t d_type_mode = stbuf->st_mode & S_IFMT;
                    // Symlinks require readlink + AES-SIV decryption to compute virtual target
                    // length; skip stat_entry() when d_type is already DT_LNK and let getattr
                    // handle them with FillDirFlags::kNone.
                    if (d_type_mode == S_IFLNK)
                    {
                        stbuf->st_size = 0;
                    }
                    else
                    {
                        bool have_stat = under_traverser_->next_populates_full_stat();
                        if (!have_stat)
                        {
                            fuse_stat full_st{};
                            if (under_traverser_->stat_entry(under_name, &full_st))
                            {
                                *stbuf = full_st;
                                have_stat = true;
                            }
                            else
                            {
                                // Concurrent unlink/rename race: fall back to getattr (kNone).
                                stbuf->st_size = 0;
                            }
                        }

                        if (have_stat)
                        {
                            const fuse_mode_t actual_type = stbuf->st_mode & S_IFMT;
                            if (actual_type == S_IFDIR)
                            {
                                if (out_has_full_stat)
                                {
                                    *out_has_full_stat = true;
                                }
                            }
                            else if (actual_type == S_IFREG)
                            {
                                const bool too_small = stbuf->st_size < static_cast<fuse_off_t>(
                                                           lite::AESGCMCryptStream::get_id_size());
                                const bool bad_trailing = !too_small
                                    && opener_.has_corrupted_trailing_block(
                                        static_cast<length_type>(stbuf->st_size));
                                if (too_small || bad_trailing)
                                {
                                    // Fail-closed: emit FillDirFlags::kNone with st_size == 0 so
                                    // vgetattr/vopen handles verification failure (-EPERM) or
                                    // --insecure mode consistently.
                                    stbuf->st_size = 0;
                                }
                                else
                                {
                                    stbuf->st_size
                                        = static_cast<fuse_off_t>(opener_.compute_virtual_size(
                                            static_cast<length_type>(stbuf->st_size)));
                                    if (out_has_full_stat)
                                    {
                                        *out_has_full_stat = true;
                                    }
                                }
                            }
                            else
                            {
                                // S_IFLNK (discovered after DT_UNKNOWN stat) or special file:
                                // let vgetattr handle it.
                                stbuf->st_size = 0;
                            }
                        }
                    }
                }

                name->swap(virtual_name);
                return true;
            }
        }
        void rewind() override ABSL_EXCLUSIVE_LOCKS_REQUIRED(*this) { under_traverser_->rewind(); }
        void fsync() override ABSL_EXCLUSIVE_LOCKS_REQUIRED(*this) { under_traverser_->fsync(); }

    private:
        LongNameLookupTable& lazy_get_table() ABSL_EXCLUSIVE_LOCKS_REQUIRED(*this)
        {
            if (long_table_.has_value())
            {
                return *long_table_;
            }
            long_table_.emplace(
                OSService::concat_and_norm_narrowed(dir_abs_path_, kLongNameTableFileName), true);
            return *long_table_;
        }

    private:
        std::optional<LongNameLookupTable> long_table_ ABSL_GUARDED_BY(*this);
        std::string dir_abs_path_;
        std::unique_ptr<DirectoryTraverser> under_traverser_ ABSL_GUARDED_BY(*this);
        NameTranslator& name_trans_;
        StreamOpener& opener_;
    };

    Base* get_base(fuse_file_info* info)
    {
        return reinterpret_cast<Base*>(static_cast<uintptr_t>(info->fh));
    }

    File* get_file_checked(fuse_file_info* info)
    {
        auto fp = get_base(info)->as_file();
        if (!fp)
        {
            throwVFSException(EISDIR);
        }
        return fp;
    }

    Directory* get_dir_checked(fuse_file_info* info)
    {
        auto fp = get_base(info)->as_dir();
        if (!fp)
        {
            throwVFSException(ENOTDIR);
        }
        return fp;
    }

    // Returns true iff `enc_path` contains `.long_names.db` and no other non-dot entries.
    // The traverser is closed on return so open handles do not block deletion on Windows.
    bool has_only_long_name_table(const OSService& root, const std::string& enc_path)
    {
        bool found_table = false;
        auto traverser = root.create_traverser(enc_path);
        std::string entry_name;
        while (traverser->next(&entry_name, nullptr))
        {
            if (entry_name == "." || entry_name == "..")
            {
                continue;
            }
            if (entry_name == kLongNameTableFileName)
            {
                found_table = true;
                continue;
            }
            return false;
        }
        return found_table;
    }
}    // namespace

void FuseHighLevelOps::initialize(fuse_conn_info* info,
                                  absl::FunctionRef<void(uint64_t)> enable_cap)
{
    (void)info;
    (void)enable_cap;
    // READDIRPLUS is deliberately disabled when max_padding_size > 0: computing exact virtual
    // plaintext st_size for padded files requires opening each file and reading its 16-byte ID
    // header to derive the per-file random padding length, which negates READDIRPLUS's benefit.
    if (!opener_->can_compute_virtual_size() || info == nullptr)
    {
        return;
    }
    auto is_capable = [info](uint64_t cap) -> bool
    {
#if !defined(_WIN32) && defined(FUSE_MAKE_VERSION) && FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
        return (info->capable_ext & cap) != 0 || (static_cast<uint64_t>(info->capable) & cap) != 0;
#else
        return (static_cast<uint64_t>(info->capable) & cap) != 0;
#endif
    };
#ifdef FSP_FUSE_CAP_READDIR_PLUS
    if (is_capable(FSP_FUSE_CAP_READDIR_PLUS))
    {
        enable_cap(FSP_FUSE_CAP_READDIR_PLUS);
        read_dir_plus_ = true;
    }
#endif
#ifndef _WIN32
#ifdef FUSE_CAP_READDIRPLUS
    if (is_capable(FUSE_CAP_READDIRPLUS))
    {
        enable_cap(FUSE_CAP_READDIRPLUS);
    }
#endif
#ifdef FUSE_CAP_READDIRPLUS_AUTO
    if (is_capable(FUSE_CAP_READDIRPLUS_AUTO))
    {
        enable_cap(FUSE_CAP_READDIRPLUS_AUTO);
    }
#endif
#endif
}

int FuseHighLevelOps::vstatfs(const char* path, fuse_statvfs* buf, const fuse_context* ctx)
{
    root_->statfs(buf);
    buf->f_namemax = name_trans_->max_virtual_path_component_size(buf->f_namemax);
    return 0;
}
int FuseHighLevelOps::vgetattr(const char* path,
                               fuse_stat* buf,
                               fuse_file_info* info,
                               const fuse_context* ctx)
{
    if (info != nullptr)
    {
        auto fp = get_base(info);
        LockGuard<Base> lg(*fp);
        fp->fstat(buf);
        return 0;
    }
    if (!path)
    {
        return -EINVAL;
    }
    auto enc_path = name_trans_->encrypt_full_path(path, nullptr);
    if (!root_->stat(enc_path, buf))
        return -ENOENT;
    switch (buf->st_mode & S_IFMT)
    {
    case S_IFLNK:
    {
        if (buf->st_size <= 0)
            return 0;
        // This is a workaround for Interix symbolic links on NTFS volumes
        // (https://github.com/netheril96/securefs/issues/43).

        // 'buf->st_size' is the expected link size, but on NTFS volumes the link starts with
        // 'IntxLNK\1' followed by the UTF-16 encoded target.
        std::string buffer(buf->st_size, '\0');
        ssize_t link_size = root_->readlink(enc_path, &buffer[0], buffer.size());
        if (link_size != buf->st_size && link_size != (buf->st_size - 8) / 2)
            throwVFSException(EIO);

        if (!name_trans_->is_no_op())
        {
            // Resize to actual size
            buffer.resize(static_cast<size_t>(link_size));
            auto resolved = name_trans_->decrypt_path_from_symlink(buffer);
            buf->st_size = resolved.size();
        }
        else
        {
            buf->st_size = link_size;
        }
        break;
    }
    case S_IFDIR:
        break;
    case S_IFREG:
        if (buf->st_size < static_cast<fuse_off_t>(lite::AESGCMCryptStream::get_id_size()))
        {
            if (opener_->is_verify_enabled())
            {
                throw LiteMessageVerificationException();
            }
            buf->st_size = 0;
            break;
        }
        if (opener_->can_compute_virtual_size())
        {
            if (opener_->is_verify_enabled()
                && opener_->has_corrupted_trailing_block(static_cast<length_type>(buf->st_size)))
            {
                throw LiteMessageVerificationException();
            }
            buf->st_size = opener_->compute_virtual_size(static_cast<length_type>(buf->st_size));
        }
        else
        {
            try
            {
                auto physical_file = root_->open_file_stream(enc_path, O_RDONLY, 0);
                physical_file->lock(true);
                DEFER(physical_file->unlock());
                auto virtual_file = opener_->open(physical_file, StreamOpenMode::kOpenExisting);
                buf->st_size = virtual_file->size();
            }
            catch (const std::exception& e)
            {
                ERROR_LOG("Encountered exception %s when opening file %s for read: %s",
                          get_type_name(e).get(),
                          path,
                          e.what());
                throw;
            }
        }
        break;
    default:
        throwVFSException(ENOTSUP);
    }
    return 0;
}
int FuseHighLevelOps::vopendir(const char* path, fuse_file_info* info, const fuse_context* ctx)
{
    auto dir = std::make_unique<DirectoryImpl>(
        root_->norm_path_narrowed(name_trans_->encrypt_full_path(path, nullptr)),
        *name_trans_,
        *opener_);
    info->fh = reinterpret_cast<uintptr_t>(dir.release());
    return 0;
}
int FuseHighLevelOps::vreleasedir(const char* path, fuse_file_info* info, const fuse_context* ctx)
{
    delete get_base(info);
    return 0;
}
int FuseHighLevelOps::vreaddir(const char* path,
                               DirFiller filler,
                               fuse_off_t off,
                               fuse_file_info* info,
                               ReaddirFlags flags,
                               const fuse_context* ctx)
{
    auto dir = get_dir_checked(info);
    LockGuard<Directory> lg(*dir);

    const bool want_plus
        = opener_->can_compute_virtual_size() && ((flags == ReaddirFlags::kPlus) || read_dir_plus_);

    std::string name;
    fuse_stat st{};
    bool has_full_stat = false;
    dir->rewind();

    while (dir->next(&name, &st, want_plus, &has_full_stat))
    {
        const FillDirFlags fill_flags = has_full_stat ? FillDirFlags::kPlus : FillDirFlags::kNone;
        int rc = filler(name.c_str(), &st, 0, fill_flags);
        if (rc != 0)
        {
            return -std::abs(rc);
        }
    }

    return 0;
}
int FuseHighLevelOps::vcreate(const char* path,
                              fuse_mode_t mode,
                              fuse_file_info* info,
                              const fuse_context* ctx)
{
    info->fh = reinterpret_cast<uintptr_t>(open(path, O_CREAT | O_EXCL | O_RDWR, mode).release());
    return 0;
}
int FuseHighLevelOps::vopen(const char* path, fuse_file_info* info, const fuse_context* ctx)
{
    info->fh = reinterpret_cast<uintptr_t>(open(path, info->flags, 0).release());
    return 0;
}
int FuseHighLevelOps::vrelease(const char* path, fuse_file_info* info, const fuse_context* ctx)
{
    delete get_base(info);
    return 0;
}
int FuseHighLevelOps::vread(const char* path,
                            char* buf,
                            size_t size,
                            fuse_off_t offset,
                            fuse_file_info* info,
                            const fuse_context* ctx)
{
    if (offset < 0)
    {
        return -EINVAL;
    }
    auto fp = get_file_checked(info);
    LockGuard<File> lg(*fp);
    return static_cast<int>(fp->read(buf, static_cast<offset_type>(offset), size));
}
int FuseHighLevelOps::vwrite(const char* path,
                             const char* buf,
                             size_t size,
                             fuse_off_t offset,
                             fuse_file_info* info,
                             const fuse_context* ctx)
{
    if (offset < 0)
    {
        return -EINVAL;
    }
    auto fp = get_file_checked(info);
    LockGuard<File> lg(*fp);
    fp->write(buf, static_cast<offset_type>(offset), size);
    return static_cast<int>(size);
}
int FuseHighLevelOps::vflush(const char* path, fuse_file_info* info, const fuse_context* ctx)
{
    auto fp = get_file_checked(info);
    LockGuard<File> lg(*fp);
    fp->flush();
    return 0;
}
int FuseHighLevelOps::vunlink(const char* path, const fuse_context* ctx)
{
    process_possible_long_name(path,
                               LongNameComponentAction::kDelete,
                               [&](std::string&& enc_path) { root_->remove_file(enc_path); });
    return 0;
};
int FuseHighLevelOps::vmkdir(const char* path, fuse_mode_t mode, const fuse_context* ctx)
{
    process_possible_long_name(path,
                               LongNameComponentAction::kCreate,
                               [&](std::string&& enc_path) { root_->mkdir(enc_path, mode); });
    return 0;
}
int FuseHighLevelOps::vrmdir(const char* path, const fuse_context* ctx)
{
    process_possible_long_name(
        path,
        LongNameComponentAction::kDelete,
        [&](std::string&& enc_path)
        {
            try
            {
                root_->remove_directory(enc_path);
                return;
            }
            catch (const ExceptionBase& e)
            {
                if (e.error_number() != ENOTEMPTY && e.error_number() != EEXIST)
                {
                    throw;
                }
            }
            // libfuse's high-level API (fuse_lib_rmdir) does not check emptiness before calling
            // rmdir (unlike WinFsp's CanDelete). Only delete .long_names.db when long-name mode is
            // active (!is_no_op()) and .long_names.db is the sole remaining entry, so a failed
            // rmdir on a non-empty dir cannot destroy its long-name mappings or a user file in
            // plain-text mode.
            if (name_trans_->is_no_op() || !has_only_long_name_table(*root_, enc_path))
            {
                throwVFSException(ENOTEMPTY);
            }
            root_->remove_file_nothrow(absl::StrCat(enc_path, "/", kLongNameTableFileName));
            root_->remove_directory(enc_path);
        });
    return 0;
}
int FuseHighLevelOps::vchmod(const char* path,
                             fuse_mode_t mode,
                             fuse_file_info* info,
                             const fuse_context* ctx)
{
    if (info != nullptr)
    {
        auto fp = get_base(info);
        LockGuard<Base> lg(*fp);
        fp->chmod(mode);
        return 0;
    }
    if (!path)
    {
        return -EINVAL;
    }
    root_->chmod(name_trans_->encrypt_full_path(path, nullptr), mode);
    return 0;
}
int FuseHighLevelOps::vchown(
    const char* path, fuse_uid_t uid, fuse_gid_t gid, fuse_file_info* info, const fuse_context* ctx)
{
    if (info != nullptr)
    {
        auto fp = get_base(info);
        LockGuard<Base> lg(*fp);
        fp->chown(uid, gid);
        return 0;
    }
    if (!path)
    {
        return -EINVAL;
    }
    root_->chown(name_trans_->encrypt_full_path(path, nullptr), uid, gid);
    return 0;
}
int FuseHighLevelOps::vsymlink(const char* to, const char* from, const fuse_context* ctx)
{
    process_possible_long_name(
        from,
        LongNameComponentAction::kCreate,
        [&](std::string&& enc_path)
        { root_->symlink(name_trans_->encrypt_path_for_symlink(to), enc_path); });
    return 0;
}
int FuseHighLevelOps::vlink(const char* src, const char* dest, const fuse_context* ctx)
{
    process_possible_long_name(
        dest,
        LongNameComponentAction::kCreate,
        [&](std::string&& enc_path)
        { root_->link(name_trans_->encrypt_full_path(src, nullptr), enc_path); });
    return 0;
}
std::optional<std::string> readlink_bounded(absl::FunctionRef<ssize_t(char*, size_t)> readlink_fn,
                                            size_t max_link_size)
{
    if (max_link_size == std::numeric_limits<size_t>::max())
    {
        throwInvalidArgumentException("Max symlink target size overflow");
    }
    const size_t max_buf_size = max_link_size + 1;
    std::string buffer(std::min<size_t>(4096, max_buf_size), '\0');
    ssize_t rc = 0;
    while (true)
    {
        rc = readlink_fn(buffer.data(), buffer.size());
        if (rc < 0)
        {
            return std::nullopt;
        }
        if (static_cast<size_t>(rc) < buffer.size() || buffer.size() >= max_buf_size)
        {
            break;
        }
        const size_t next_size
            = buffer.size() >= max_buf_size - buffer.size() ? max_buf_size : buffer.size() * 2;
        buffer.resize(next_size);
    }
    if (static_cast<size_t>(rc) >= buffer.size())
    {
        return std::nullopt;
    }
    buffer.resize(static_cast<size_t>(rc));
    return buffer;
}

int FuseHighLevelOps::vreadlink(const char* path, char* buf, size_t size, const fuse_context* ctx)
{
    if (!buf || !size)
    {
        return -EFAULT;
    }

    auto enc_path = name_trans_->encrypt_full_path(path, nullptr);
    // Call readlink directly without a pre-stat(): non-symlinks and missing paths fail inside
    // OSService::readlink() (EINVAL / ENOENT), avoiding an extra syscall and stat() pitfalls on
    // dangling symlinks or huge regular files.
    auto raw_target = readlink_bounded([&](char* out, size_t len)
                                       { return root_->readlink(enc_path, out, len); });
    if (!raw_target.has_value())
    {
        return -ENAMETOOLONG;
    }

    // NoOpNameTranslator::decrypt_path_from_symlink() already returns the input unchanged, so no
    // is_no_op() branch is needed here.
    std::string resolved = name_trans_->decrypt_path_from_symlink(*raw_target);
    memset(buf, 0, size);
    memcpy(buf, resolved.data(), std::min(resolved.size(), size - 1));
    return 0;
}
int FuseHighLevelOps::vrename(const char* from,
                              const char* to,
                              RenameFlags flags,
                              const fuse_context* ctx)
{
    if (flags != RenameFlags::kNone && flags != RenameFlags::kNoReplace
        && flags != RenameFlags::kExchange)
    {
        return -EINVAL;
    }
    if (flags == RenameFlags::kNoReplace && !OSService::supports_rename_noreplace())
    {
        return -EINVAL;
    }
    std::string encrypted_last_component_from, encrypted_last_component_to;
    auto enc_from = name_trans_->encrypt_full_path(from, &encrypted_last_component_from);
    auto enc_to = name_trans_->encrypt_full_path(to, &encrypted_last_component_to);

    if (flags == RenameFlags::kExchange)
    {
        // RENAME_EXCHANGE requires both source and destination to already exist and swaps their
        // backing inodes in place without changing either pathname (short or long). Both
        // .long_names.db mappings (if any) already exist before the swap and remain identically
        // valid afterwards, so zero .long_names.db mutations are needed (and missing targets fail
        // with ENOENT without creating or touching any .long_names.db file).
        // RENAME_WHITEOUT / RENAME_SECLUDE are rejected at static_rename().
        root_->rename_exchange(enc_from, enc_to);
        return 0;
    }

    auto do_rename = [&]()
    {
        if (flags == RenameFlags::kNoReplace)
        {
            root_->rename_noreplace(enc_from, enc_to);
        }
        else
        {
            root_->rename(enc_from, enc_to);
        }
    };

    if (encrypted_last_component_from.empty() && encrypted_last_component_to.empty())
    {
        // Neither are long name, so fast path.
        do_rename();
        return 0;
    }

    if (flags == RenameFlags::kNoReplace && enc_from == enc_to)
    {
        // Same path under RENAME_NOREPLACE / RENAME_EXCL either fails (EEXIST / ENOENT on Linux,
        // EINVAL on platforms without atomic noreplace) or is a no-op (0 on macOS if the entry
        // exists); avoid touching .long_names.db at all.
        root_->rename_noreplace(enc_from, enc_to);
        return 0;
    }

    DoubleLongNameLookupTable table(long_name_table_file_name(enc_from),
                                    long_name_table_file_name(enc_to));
    LockGuard<decltype(table)> lg(table);

    if (!encrypted_last_component_from.empty())
    {
        table.remove_mapping_from_from_db(name_trans_->get_last_component(enc_from));
    }
    if (!encrypted_last_component_to.empty())
    {
        table.update_mapping_to_to_db(name_trans_->get_last_component(enc_to),
                                      encrypted_last_component_to);
    }
    do_rename();
    return 0;
}
int FuseHighLevelOps::vfsync(const char* path,
                             int datasync,
                             fuse_file_info* info,
                             const fuse_context* ctx)
{
    auto fp = get_file_checked(info);
    LockGuard<File> lg(*fp);
    fp->flush();
    fp->fsync();
    return 0;
}
int FuseHighLevelOps::vfsyncdir(const char* path,
                                int datasync,
                                fuse_file_info* info,
                                const fuse_context* ctx)
{
    (void)path;
    (void)datasync;
    (void)ctx;
    auto dir = get_base(info)->as_dir();
    if (!dir)
    {
        return -ENOTDIR;
    }
    LockGuard<Directory> lg(*dir);
    dir->fsync();
    return 0;
}
int FuseHighLevelOps::vtruncate(const char* path,
                                fuse_off_t len,
                                fuse_file_info* info,
                                const fuse_context* ctx)
{
    if (len < 0)
    {
        return -EINVAL;
    }
    if (info != nullptr)
    {
        auto fp = get_base(info)->as_file();
        if (!fp)
        {
            return -EISDIR;
        }
        LockGuard<File> lg(*fp);
        fp->resize(static_cast<length_type>(len));
        return 0;
    }
    if (!path)
    {
        return -EINVAL;
    }
    auto fp = open(path, O_WRONLY, 0);
    LockGuard<File> lg(*fp);
    fp->resize(static_cast<length_type>(len));
    return 0;
}
int FuseHighLevelOps::vutimens(const char* path,
                               const fuse_timespec* ts,
                               fuse_file_info* info,
                               const fuse_context* ctx)
{
    if (info != nullptr)
    {
        auto fp = get_base(info);
        LockGuard<Base> lg(*fp);
        fp->utimens(ts);
        return 0;
    }
    if (!path)
    {
        return -EINVAL;
    }
    root_->utimens(name_trans_->encrypt_full_path(path, nullptr), ts);
    return 0;
}
int FuseHighLevelOps::vlistxattr(const char* path, char* list, size_t size, const fuse_context* ctx)
{
    auto encrypted_path = name_trans_->encrypt_full_path(path, nullptr);

    return generic_xattr::wrapped_listxattr(
        [&](char* buffer, size_t size)
        { return root_->listxattr(encrypted_path.c_str(), buffer, size); },
        xattr_name_cryptor_.get(),
        list,
        size);
}
int FuseHighLevelOps::vgetxattr(const char* path,
                                const char* name,
                                char* value,
                                size_t size,
                                uint32_t position,
                                const fuse_context* ctx)
{
    if (position != 0)
    {
        return -EINVAL;
    }
    std::string wrapped_name = generic_xattr::encrypt_xattr_name(xattr_name_cryptor_.get(), name);

    if (!value || size == 0)
    {
        ssize_t rc = root_->getxattr(name_trans_->encrypt_full_path(path, nullptr).c_str(),
                                     wrapped_name.c_str(),
                                     nullptr,
                                     0);
        if (rc < 0)
        {
            return static_cast<int>(rc);
        }
        const size_t encrypted_size = static_cast<size_t>(rc);
        if (encrypted_size < xattr_->infer_encrypted_size(0))
        {
            throw XattrVerificationException();
        }
        return static_cast<int>(xattr_->infer_decrypted_size(encrypted_size));
    }
    std::vector<byte> underlying_data(xattr_->infer_encrypted_size(size));
    auto rc = root_->getxattr(name_trans_->encrypt_full_path(path, nullptr).c_str(),
                              wrapped_name.c_str(),
                              underlying_data.data(),
                              underlying_data.size());
    if (rc < 0)
    {
        return static_cast<int>(rc);
    }
    const size_t encrypted_size = static_cast<size_t>(rc);
    xattr_->decrypt(underlying_data.data(), encrypted_size, reinterpret_cast<byte*>(value), size);
    return static_cast<int>(xattr_->infer_decrypted_size(encrypted_size));
}
int FuseHighLevelOps::vsetxattr(const char* path,
                                const char* name,
                                const char* value,
                                size_t size,
                                int flags,
                                uint32_t position,
                                const fuse_context* ctx)
{
    if (position != 0)
    {
        return -EINVAL;
    }
    if (!value || size == 0)
    {
        return 0;
    }

    std::string wrapped_name = generic_xattr::encrypt_xattr_name(xattr_name_cryptor_.get(), name);

    auto data = xattr_->encrypt(value, size);
    return root_->setxattr(name_trans_->encrypt_full_path(path, nullptr).c_str(),
                           wrapped_name.c_str(),
                           data.data(),
                           data.size(),
                           flags);
}
int FuseHighLevelOps::vremovexattr(const char* path, const char* name, const fuse_context* ctx)
{
    std::string wrapped_name = generic_xattr::encrypt_xattr_name(xattr_name_cryptor_.get(), name);

    return root_->removexattr(name_trans_->encrypt_full_path(path, nullptr).c_str(),
                              wrapped_name.c_str());
}
std::unique_ptr<File> FuseHighLevelOps::open(std::string_view path, int flags, unsigned mode)
{
    if (flags & O_APPEND)
    {
        flags &= ~((unsigned)O_APPEND);
        // Clear append flags. Workaround for FUSE bug.
        // See https://github.com/netheril96/securefs/issues/58.
    }

    const bool truncate = (flags & O_TRUNC) != 0;
    flags &= ~O_TRUNC;

    // Files cannot be opened write-only because the header must be read in order to derive the
    // session key
    if ((flags & O_ACCMODE) == O_WRONLY)
    {
        flags = (flags & ~O_ACCMODE) | O_RDWR;
    }
    if ((flags & O_CREAT))
    {
        mode |= S_IRUSR;
    }
    std::unique_ptr<File> fp;

    auto open_existing = [&](const std::string& enc_path, int existing_flags)
    {
        return std::make_unique<File>(root_->open_file_stream(enc_path, existing_flags, mode),
                                      *opener_,
                                      StreamOpenMode::kOpenExisting);
    };
    auto create_new = [&](const std::string& enc_path, int create_flags)
    {
        return std::make_unique<File>(root_->open_file_stream(enc_path, create_flags, mode),
                                      *opener_,
                                      StreamOpenMode::kCreateNew);
    };

    process_possible_long_name(path,
                               (flags & O_CREAT) ? LongNameComponentAction::kCreate
                                                 : LongNameComponentAction::kIgnore,
                               [&](std::string&& enc_path)
                               {
                                   if ((flags & O_CREAT) && (flags & O_EXCL))
                                   {
                                       fp = create_new(enc_path, flags);
                                   }
                                   else if (flags & O_CREAT)
                                   {
                                       const int existing_flags = flags & ~O_CREAT;
                                       try
                                       {
                                           fp = open_existing(enc_path, existing_flags);
                                       }
                                       catch (const ExceptionBase& e)
                                       {
                                           if (e.error_number() != ENOENT)
                                           {
                                               throw;
                                           }
                                           try
                                           {
                                               fp = create_new(enc_path, flags | O_EXCL);
                                           }
                                           catch (const ExceptionBase& create_err)
                                           {
                                               if (create_err.error_number() != EEXIST)
                                               {
                                                   throw;
                                               }
                                               fp = open_existing(enc_path, existing_flags);
                                           }
                                       }
                                   }
                                   else
                                   {
                                       fp = open_existing(enc_path, flags);
                                   }
                               });

    if (truncate)
    {
        LockGuard<File> lock_guard(*fp, true);
        fp->resize(0);
    }
    return fp;
}
std::string FuseHighLevelOps::long_name_table_file_name(absl::string_view enc_path)
{
    return root_->norm_path_narrowed(
        absl::StrCat(name_trans_->remove_last_component(enc_path), "/", kLongNameTableFileName));
}
void FuseHighLevelOps::process_possible_long_name(
    absl::string_view path,
    LongNameComponentAction action,
    absl::FunctionRef<void(std::string&& enc_path)> callback)
{
    if (action == LongNameComponentAction::kIgnore)
    {
        callback(name_trans_->encrypt_full_path(path, nullptr));
        return;
    }
    std::string encrypted_last_component, enc_path;
    enc_path = name_trans_->encrypt_full_path(path, &encrypted_last_component);

    if (encrypted_last_component.empty())
    {
        callback(std::move(enc_path));
        return;
    }
    LongNameLookupTable table(long_name_table_file_name(enc_path), false);
    // Open a transaction so that we will rollback properly if the following operations fail.
    LockGuard<LongNameLookupTable> table_lg(table);
    switch (action)
    {
    case LongNameComponentAction::kCreate:
        table.update_mapping(name_trans_->get_last_component(enc_path), encrypted_last_component);
        break;
    case LongNameComponentAction::kDelete:
        table.remove_mapping(name_trans_->get_last_component(enc_path));
        break;
    default:
        throw_runtime_error("Unspecified action");
    }
    callback(std::move(enc_path));
}

std::shared_ptr<NameTranslator>
make_name_translator(const NameNormalizationFlags& flags,
                     const StrongType<key_type, tNameMasterKey>& name_master_key)
{
    if (flags.no_op)
    {
        return std::make_shared<NoOpNameTranslator>();
    }
    std::shared_ptr<NameTranslator> inner;
    if (flags.long_name_threshold > 0)
    {
        inner = std::make_shared<NewStyleNameTranslator>(
            name_master_key.get(), flags.long_name_threshold, flags.long_name_suffix);
    }
    else
    {
        inner = std::make_shared<LegacyNameTranslator>(name_master_key.get());
    }
    if (flags.should_case_fold || flags.should_normalize_nfc)
    {
        return std::make_shared<PathNormalizingNameTranslator>(
            inner, flags.should_case_fold, flags.should_normalize_nfc);
    }
    return inner;
}

std::string_view NameTranslator::get_last_component(std::string_view path)
{
    return path.substr(path.rfind('/') + 1);
}

std::string_view NameTranslator::remove_last_component(std::string_view path)
{
    return path.substr(0, path.rfind('/') + 1);
}

void change_long_name_suffix(const std::string& data_dir,
                             DecryptedSecurefsParams& mutable_params,
                             const std::string& new_long_name_suffix)
{
    if (new_long_name_suffix.empty())
    {
        throwInvalidArgumentException("new_long_name_suffix cannot be empty");
    }
    std::string_view old_suffix = mutable_params.lite_format_params().long_name_suffix();
    if (old_suffix.empty())
    {
        old_suffix = NewStyleNameTranslator::kLegacyLongNameSuffix;
    }
    if (old_suffix == new_long_name_suffix)
    {
        return;
    }

    OSService root(data_dir);
    std::vector<std::string> dirs_with_long_name_table;
    root.recursive_traverse(".",
                            [&](const std::string& dir, const std::string& name, int)
                            {
                                if (name == kLongNameTableFileName)
                                {
                                    dirs_with_long_name_table.push_back(dir);
                                }
                            });

    // Process deepest directories first so child .long_names.db tables and files are migrated
    // before any ancestor renames the directory itself.
    std::sort(dirs_with_long_name_table.begin(),
              dirs_with_long_name_table.end(),
              [](const std::string& a, const std::string& b) { return a.size() > b.size(); });

    for (const auto& dir : dirs_with_long_name_table)
    {
        auto full_dir_name = root.norm_path_narrowed(dir);
        auto full_table_file_name
            = root.norm_path_narrowed(absl::StrCat(dir, "/", kLongNameTableFileName));

        LongNameLookupTable table(full_table_file_name, false);
        LockGuard<LongNameLookupTable> lg(table);
        auto hashes = table.list_hashes();
        for (const auto& hash : hashes)
        {
            if (!absl::EndsWith(hash, old_suffix))
            {
                continue;
            }
            auto new_hash = absl::StrCat(hash.substr(0, hash.size() - old_suffix.size()),
                                         new_long_name_suffix);
            auto old_value = table.lookup(hash);
            table.update_mapping(new_hash, old_value);
            table.remove_mapping(hash);
            root.rename(absl::StrCat(dir, "/", hash), absl::StrCat(dir, "/", new_hash));
        }
    }

    mutable_params.mutable_lite_format_params()->set_long_name_suffix(new_long_name_suffix);
}
}    // namespace securefs::lite_format
