#include <cstring>
#include <doctest/doctest.h>

#include "crypto.h"
#include "exceptions.h"
#include "lite_stream.h"
#include "logger.h"
#include "memory_streams.h"
#include "myutils.h"
#include "platform.h"
#include "streams.h"
#include "test_common.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <random>
#include <string.h>
#include <vector>

using securefs::OSService;

static void test(securefs::StreamBase& stream, unsigned times)
{
    std::string_view stream_type_name = typeid(stream).name();
    CAPTURE(stream_type_name);
    securefs::testing::MemoryStream memory_stream;
    stream.resize(0);

    std::vector<byte> data(4096 * 5);
    std::vector<byte> buffer(data), memory_buffer(data);
    auto& mt = get_random_number_engine();

    {
        std::uniform_int_distribution<unsigned> dist(0, 255);
        for (auto&& b : data)
            b = static_cast<byte>(dist(mt));
    }

    std::uniform_int_distribution<int> flags_dist(0, 4);
    std::uniform_int_distribution<int> length_dist(0, 7 * 4096 + 1);
    size_t write_count = 0;
    size_t read_count = 0;
    size_t resize_grow_count = 0;
    size_t resize_shrink_count = 0;
    size_t flush_count = 0;
    for (size_t i = 0; i < times; ++i)
    {
        auto a = length_dist(mt);
        auto b = length_dist(mt);

        switch (flags_dist(mt))
        {
        case 0:
            stream.write(data.data(), a, std::min<size_t>(b, data.size()));
            memory_stream.write(data.data(), a, std::min<size_t>(b, data.size()));
            ++write_count;
            break;

        case 1:
        {
            memory_buffer = buffer;
            auto read_sz = stream.read(buffer.data(), a, std::min<size_t>(b, buffer.size()));
            auto memory_read_sz = memory_stream.read(
                memory_buffer.data(), a, std::min<size_t>(b, memory_buffer.size()));
            CHECK(read_sz == memory_read_sz);
            if (read_sz == memory_read_sz)
                CHECK(memcmp(buffer.data(), memory_buffer.data(), read_sz) == 0);
            ++read_count;
            break;
        }

        case 2:
            CHECK(stream.size() == memory_stream.size());
            break;

        case 3:
        {
            auto old_size = memory_stream.size();
            stream.resize(a);
            memory_stream.resize(a);
            CHECK(stream.size() == size_t(a));
            CHECK(memory_stream.size() == size_t(a));
            if (size_t(a) > old_size)
                ++resize_grow_count;
            else if (size_t(a) < old_size)
                ++resize_shrink_count;
            break;
        }

        case 4:
            stream.flush();
            memory_stream.flush();
            ++flush_count;
            break;

        default:
            break;
        }
    }
    CHECK(write_count > 0);
    CHECK(read_count > 0);
    CHECK(resize_grow_count > 0);
    CHECK(resize_shrink_count > 0);
    CHECK(flush_count > 0);
}

namespace securefs::dummy
{

class DummyBlockStream : public BlockBasedStream
{
private:
    static const size_t BLOCK_SIZE;
    std::vector<std::vector<byte>> m_buffer;

public:
    explicit DummyBlockStream() : BlockBasedStream(BLOCK_SIZE) {}
    ~DummyBlockStream() {}

    length_type size() const override
    {
        if (m_buffer.empty())
            return 0;
        return (m_buffer.size() - 1) * BLOCK_SIZE + m_buffer.back().size();
    }

    void flush() override { return; }

    bool is_sparse() const noexcept override { return false; }

protected:
    length_type
    read_multi_blocks(offset_type start_block, offset_type end_block, void* output) override
    {
        length_type result = 0;
        for (offset_type b = start_block; b < end_block; ++b)
        {
            if (b >= m_buffer.size())
            {
                return result;
            }
            memcpy(output, m_buffer[b].data(), m_buffer[b].size());
            result += m_buffer[b].size();
            output = static_cast<char*>(output) + m_buffer[b].size();
        }
        return result;
    }
    void write_multi_blocks(offset_type start_block,
                            offset_type end_block,
                            offset_type end_residue,
                            const void* input) override
    {
        for (size_t i = m_buffer.size(); i < end_block; ++i)
        {
            m_buffer.emplace_back(BLOCK_SIZE, static_cast<byte>(0));
        }
        for (offset_type b = start_block; b < end_block; ++b)
        {
            m_buffer.at(b).resize(BLOCK_SIZE);
            memcpy(m_buffer[b].data(), input, BLOCK_SIZE);
            input = static_cast<const char*>(input) + BLOCK_SIZE;
        }
        if (end_residue > 0)
        {
            if (m_buffer.size() <= end_block)
            {
                m_buffer.emplace_back(end_residue, static_cast<byte>(0));
            }
            auto&& end_buffer = m_buffer[end_block];
            if (end_buffer.size() < end_residue)
            {
                end_buffer.resize(end_residue);
            }
            memcpy(end_buffer.data(), input, end_residue);
        }
    }
    void adjust_logical_size(length_type length) override
    {
        if (length == 0)
        {
            m_buffer.clear();
            return;
        }
        auto num_blocks = (length + (BLOCK_SIZE - 1)) / BLOCK_SIZE;
        auto residue = length % BLOCK_SIZE;
        if (num_blocks > m_buffer.size())
        {
            for (auto i = m_buffer.size(); i < num_blocks; ++i)
            {
                m_buffer.emplace_back(BLOCK_SIZE, 0);
            }
        }
        else if (num_blocks < m_buffer.size())
        {
            m_buffer.resize(num_blocks);
        }
        m_buffer.back().resize(residue ? residue : BLOCK_SIZE);
    }
};

const size_t DummyBlockStream::BLOCK_SIZE = 1000;
}    // namespace securefs::dummy

// Used for debugging
void dump_contents(const std::vector<byte>& bytes, const char* filename, size_t max_size)
{
    auto fs = securefs::OSService::get_default().open_file_stream(
        filename, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    fs->write(bytes.data(), 0, max_size);
}

TEST_CASE("Test streams")
{
    securefs::key_type key(0xf4);
    securefs::id_type id(0xee);
    {
        securefs::testing::TempDir temp_dir("securefs_streams_");
        auto root = temp_dir.os_service();
        auto filename = OSService::temp_name("", ".stream");
        auto posix_stream = root->open_file_stream(filename, O_RDWR | O_CREAT | O_EXCL, 0644);
        test(*posix_stream, 4000);
    }
    {
        auto hmac_stream
            = securefs::make_stream_hmac(key,
                                         id,
                                         std::make_shared<securefs::testing::MemoryStream>(),
                                         true,
                                         securefs::StreamOpenMode::kCreateNew);
        test(*hmac_stream, 5000);
    }
    {
        auto aes_gcm_stream = securefs::make_cryptstream_aes_gcm(
            std::make_shared<securefs::testing::MemoryStream>(),
            std::make_shared<securefs::testing::MemoryStream>(),
            key,
            key,
            id,
            true,
            4096,
            12,
            securefs::StreamOpenMode::kCreateNew);
        std::vector<byte> header(aes_gcm_stream.second->max_header_length() - 1, 5);
        aes_gcm_stream.second->write_header(header.data(), header.size());
        test(*aes_gcm_stream.first, 1000);
        aes_gcm_stream.second->flush_header();
        aes_gcm_stream.second->read_header(header.data(), header.size());
        REQUIRE(securefs::is_all_equal(header.begin(), header.end(), 5));
        test(*aes_gcm_stream.first, 3000);
    }
    {
        securefs::dummy::DummyBlockStream dbs;
        test(dbs, 3001);
    }
    {
        securefs::PaddedStream ps(std::make_shared<securefs::testing::MemoryStream>(),
                                  16,
                                  securefs::StreamOpenMode::kCreateNew);
        test(ps, 1000);
    }
    CryptoPP::ECB_Mode<CryptoPP::AES>::Encryption padding_aes(key.data(), key.size());
    auto test_lite_stream = [&](unsigned block_size, unsigned iv_size, unsigned padding_size)
    {
        CAPTURE(block_size);
        CAPTURE(iv_size);
        CAPTURE(padding_size);

        auto memory_stream = std::make_shared<securefs::testing::MemoryStream>();
        {
            securefs::lite::AESGCMCryptStream lite_stream(memory_stream,
                                                          key,
                                                          block_size,
                                                          iv_size,
                                                          true,
                                                          securefs::StreamOpenMode::kCreateNew,
                                                          padding_size,
                                                          &padding_aes);
            INFO_LOG("Actual padding size: %u", lite_stream.get_padding_size());

            const byte test_data[] = "Hello, world";
            byte output[4096];
            lite_stream.write(test_data, 0, sizeof(test_data));
            REQUIRE(lite_stream.read(output, 0, sizeof(output)) == sizeof(test_data));
            REQUIRE(memcmp(test_data, output, sizeof(test_data)) == 0);
            test(lite_stream, 1001);
        }
        {
            securefs::lite::AESGCMCryptStream lite_stream(memory_stream,
                                                          key,
                                                          block_size,
                                                          iv_size,
                                                          true,
                                                          securefs::StreamOpenMode::kOpenExisting,
                                                          padding_size,
                                                          &padding_aes);
            INFO_LOG("Actual padding size: %u", lite_stream.get_padding_size());
            test(lite_stream, 1001);
        }
    };

    test_lite_stream(4096, 12, 0);
    test_lite_stream(333, 16, 0);
    test_lite_stream(333, 12, 14);
    test_lite_stream(4096, 12, 1);
    test_lite_stream(4096, 12, 32);

    {
        // Test that the `padding_aes` is stateless
        CryptoPP::ECB_Mode<CryptoPP::AES>::Encryption second_padding_aes(key.data(), key.size());
        byte plaintext[16], ciphertext[16], second_ciphertext[16];
        securefs::generate_random(plaintext, sizeof(plaintext));
        padding_aes.ProcessData(ciphertext, plaintext, sizeof(ciphertext));
        second_padding_aes.ProcessData(second_ciphertext, plaintext, sizeof(second_ciphertext));
        REQUIRE(memcmp(ciphertext, second_ciphertext, sizeof(ciphertext)) == 0);
    }
}

TEST_CASE("AESGCMCryptStream header AEAD verification and check=false")
{
    securefs::key_type data_key{};
    securefs::key_type meta_key{};
    securefs::id_type id{};
    securefs::generate_random(data_key.data(), data_key.size());
    securefs::generate_random(meta_key.data(), meta_key.size());
    securefs::generate_random(id.data(), id.size());

    static constexpr unsigned kBlockSize = 64;
    static constexpr unsigned kIvSize = 12;
    static constexpr unsigned kHeaderSize = 32;
    static constexpr securefs::offset_type kHmacPrefixSize = 32;

    auto make_populated = [&](std::shared_ptr<securefs::testing::MemoryStream>& data_mem,
                              std::shared_ptr<securefs::testing::MemoryStream>& meta_mem,
                              bool check)
    {
        data_mem = std::make_shared<securefs::testing::MemoryStream>();
        meta_mem = std::make_shared<securefs::testing::MemoryStream>();
        auto pair = securefs::make_cryptstream_aes_gcm(data_mem,
                                                       meta_mem,
                                                       data_key,
                                                       meta_key,
                                                       id,
                                                       check,
                                                       kBlockSize,
                                                       kIvSize,
                                                       securefs::StreamOpenMode::kCreateNew,
                                                       kHeaderSize);
        std::array<byte, kHeaderSize> header{};
        for (size_t i = 0; i < header.size(); ++i)
            header[i] = static_cast<byte>(0xA0u + i);
        pair.second->write_header(header.data(), header.size());
        pair.second->flush_header();
        return pair;
    };

    // Layout inside meta_mem: [32B HMACStream MAC][12B header IV][16B header MAC][32B header ct]
    const std::array<securefs::offset_type, 3> tamper_offsets = {
        kHmacPrefixSize,                   // header IV
        kHmacPrefixSize + kIvSize + 16,    // header ciphertext
        kHmacPrefixSize + kIvSize,         // header MAC
    };

    for (auto tamper_off : tamper_offsets)
    {
        CAPTURE(tamper_off);
        std::shared_ptr<securefs::testing::MemoryStream> data_mem;
        std::shared_ptr<securefs::testing::MemoryStream> meta_mem;

        auto checked_pair = make_populated(data_mem, meta_mem, true);
        meta_mem->flip_byte(tamper_off);
        std::array<byte, kHeaderSize> out{};
        CHECK_THROWS_AS(checked_pair.second->read_header(out.data(), out.size()),
                        securefs::CorruptedMetaDataException);
        CHECK_THROWS_AS(checked_pair.second->read_header(out.data(), kHeaderSize - 1),
                        securefs::CorruptedMetaDataException);

        // When check == false, reading tampered header does not throw
        auto unchecked_pair
            = securefs::make_cryptstream_aes_gcm(data_mem,
                                                 meta_mem,
                                                 data_key,
                                                 meta_key,
                                                 id,
                                                 false,
                                                 kBlockSize,
                                                 kIvSize,
                                                 securefs::StreamOpenMode::kOpenExisting,
                                                 kHeaderSize);
        CHECK_NOTHROW(unchecked_pair.second->read_header(out.data(), out.size()));
        CHECK_NOTHROW(unchecked_pair.second->read_header(out.data(), kHeaderSize - 1));
    }

    // Truncated header field still throws CorruptedMetaDataException
    {
        std::shared_ptr<securefs::testing::MemoryStream> data_mem;
        std::shared_ptr<securefs::testing::MemoryStream> meta_mem;
        auto pair = make_populated(data_mem, meta_mem, true);
        meta_mem->resize(kHmacPrefixSize + kIvSize + 16 + kHeaderSize - 1);
        std::array<byte, kHeaderSize> out{};
        CHECK_THROWS_AS(pair.second->read_header(out.data(), out.size()),
                        securefs::CorruptedMetaDataException);
    }
}

TEST_CASE("Stream tamper detection and verify=false behavior")
{
    securefs::key_type data_key{};
    securefs::key_type meta_key{};
    securefs::id_type id{};
    securefs::generate_random(data_key.data(), data_key.size());
    securefs::generate_random(meta_key.data(), meta_key.size());
    securefs::generate_random(id.data(), id.size());

    const std::array<byte, 40> payload
        = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
           0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
           0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28};

    SUBCASE("HMACStream")
    {
        auto make_raw = [&]()
        {
            auto mem = std::make_shared<securefs::testing::MemoryStream>();
            auto hs = securefs::make_stream_hmac(
                data_key, id, mem, true, securefs::StreamOpenMode::kCreateNew);
            hs->write(payload.data(), 0, payload.size());
            hs->flush();
            return mem;
        };

        // Tamper data byte (offset >= 32)
        {
            auto mem = make_raw();
            mem->flip_byte(32);
            CHECK_THROWS_AS(securefs::make_stream_hmac(
                                data_key, id, mem, true, securefs::StreamOpenMode::kOpenExisting),
                            securefs::InvalidFormatException);
            std::shared_ptr<securefs::StreamBase> unchecked;
            REQUIRE_NOTHROW(unchecked = securefs::make_stream_hmac(
                                data_key, id, mem, false, securefs::StreamOpenMode::kOpenExisting));
            std::array<byte, 40> out{};
            CHECK(unchecked->read(out.data(), 0, out.size()) == out.size());
        }

        // Tamper MAC byte (offset < 32)
        {
            auto mem = make_raw();
            mem->flip_byte(0);
            CHECK_THROWS_AS(securefs::make_stream_hmac(
                                data_key, id, mem, true, securefs::StreamOpenMode::kOpenExisting),
                            securefs::InvalidFormatException);
            CHECK_NOTHROW(securefs::make_stream_hmac(
                data_key, id, mem, false, securefs::StreamOpenMode::kOpenExisting));
        }

        // Truncate below MAC size (0 < size < 32)
        {
            auto mem = make_raw();
            mem->resize(16);
            CHECK_THROWS_AS(securefs::make_stream_hmac(
                                data_key, id, mem, true, securefs::StreamOpenMode::kOpenExisting),
                            securefs::InvalidFormatException);
            CHECK_NOTHROW(securefs::make_stream_hmac(
                data_key, id, mem, false, securefs::StreamOpenMode::kOpenExisting));
        }

        // Wrong key
        {
            auto mem = make_raw();
            auto wrong_key = data_key;
            wrong_key.data()[0] ^= 0x01;
            CHECK_THROWS_AS(securefs::make_stream_hmac(
                                wrong_key, id, mem, true, securefs::StreamOpenMode::kOpenExisting),
                            securefs::InvalidFormatException);
            std::shared_ptr<securefs::StreamBase> unchecked;
            REQUIRE_NOTHROW(
                unchecked = securefs::make_stream_hmac(
                    wrong_key, id, mem, false, securefs::StreamOpenMode::kOpenExisting));
            std::array<byte, 40> out{};
            CHECK(unchecked->read(out.data(), 0, out.size()) == out.size());
        }
    }

    SUBCASE("AESGCMCryptStream")
    {
        constexpr unsigned kBlockSize = 64;
        constexpr unsigned kIvSize = 12;
        constexpr unsigned kHeaderSize = 32;
        constexpr securefs::offset_type kHmacPrefix = 32;
        constexpr securefs::offset_type kEncHeaderSize = kHeaderSize + kIvSize + 16;

        auto make_populated = [&](std::shared_ptr<securefs::testing::MemoryStream>& data_mem,
                                  std::shared_ptr<securefs::testing::MemoryStream>& meta_mem)
        {
            data_mem = std::make_shared<securefs::testing::MemoryStream>();
            meta_mem = std::make_shared<securefs::testing::MemoryStream>();
            auto pair = securefs::make_cryptstream_aes_gcm(data_mem,
                                                           meta_mem,
                                                           data_key,
                                                           meta_key,
                                                           id,
                                                           true,
                                                           kBlockSize,
                                                           kIvSize,
                                                           securefs::StreamOpenMode::kCreateNew,
                                                           kHeaderSize);
            pair.first->write(payload.data(), 0, payload.size());
            pair.first->flush();
            return pair;
        };

        // Tamper data ciphertext byte
        {
            std::shared_ptr<securefs::testing::MemoryStream> data_mem, meta_mem;
            make_populated(data_mem, meta_mem);
            data_mem->flip_byte(0);

            auto checked
                = securefs::make_cryptstream_aes_gcm(data_mem,
                                                     meta_mem,
                                                     data_key,
                                                     meta_key,
                                                     id,
                                                     true,
                                                     kBlockSize,
                                                     kIvSize,
                                                     securefs::StreamOpenMode::kOpenExisting,
                                                     kHeaderSize);
            std::array<byte, 40> out{};
            CHECK_THROWS_AS(checked.first->read(out.data(), 0, out.size()),
                            securefs::MessageVerificationException);

            auto unchecked
                = securefs::make_cryptstream_aes_gcm(data_mem,
                                                     meta_mem,
                                                     data_key,
                                                     meta_key,
                                                     id,
                                                     false,
                                                     kBlockSize,
                                                     kIvSize,
                                                     securefs::StreamOpenMode::kOpenExisting,
                                                     kHeaderSize);
            CHECK_NOTHROW(unchecked.first->read(out.data(), 0, out.size()));
        }

        // Tamper meta block IV byte (while stream open, bypassing HMACStream ctor)
        {
            std::shared_ptr<securefs::testing::MemoryStream> data_mem, meta_mem;
            auto open_pair = make_populated(data_mem, meta_mem);
            meta_mem->flip_byte(kHmacPrefix + kEncHeaderSize);
            std::array<byte, 40> out{};
            CHECK_THROWS_AS(open_pair.first->read(out.data(), 0, out.size()),
                            securefs::MessageVerificationException);

            auto unchecked
                = securefs::make_cryptstream_aes_gcm(data_mem,
                                                     meta_mem,
                                                     data_key,
                                                     meta_key,
                                                     id,
                                                     false,
                                                     kBlockSize,
                                                     kIvSize,
                                                     securefs::StreamOpenMode::kOpenExisting,
                                                     kHeaderSize);
            CHECK_NOTHROW(unchecked.first->read(out.data(), 0, out.size()));
        }

        // Tamper meta block MAC byte
        {
            std::shared_ptr<securefs::testing::MemoryStream> data_mem, meta_mem;
            auto open_pair = make_populated(data_mem, meta_mem);
            meta_mem->flip_byte(kHmacPrefix + kEncHeaderSize + kIvSize);
            std::array<byte, 40> out{};
            CHECK_THROWS_AS(open_pair.first->read(out.data(), 0, out.size()),
                            securefs::MessageVerificationException);

            auto unchecked
                = securefs::make_cryptstream_aes_gcm(data_mem,
                                                     meta_mem,
                                                     data_key,
                                                     meta_key,
                                                     id,
                                                     false,
                                                     kBlockSize,
                                                     kIvSize,
                                                     securefs::StreamOpenMode::kOpenExisting,
                                                     kHeaderSize);
            CHECK_NOTHROW(unchecked.first->read(out.data(), 0, out.size()));
        }

        // Wrong data key
        {
            std::shared_ptr<securefs::testing::MemoryStream> data_mem, meta_mem;
            make_populated(data_mem, meta_mem);
            auto wrong_data_key = data_key;
            wrong_data_key.data()[0] ^= 0x01;

            auto checked
                = securefs::make_cryptstream_aes_gcm(data_mem,
                                                     meta_mem,
                                                     wrong_data_key,
                                                     meta_key,
                                                     id,
                                                     true,
                                                     kBlockSize,
                                                     kIvSize,
                                                     securefs::StreamOpenMode::kOpenExisting,
                                                     kHeaderSize);
            std::array<byte, 40> out{};
            CHECK_THROWS_AS(checked.first->read(out.data(), 0, out.size()),
                            securefs::MessageVerificationException);

            auto unchecked
                = securefs::make_cryptstream_aes_gcm(data_mem,
                                                     meta_mem,
                                                     wrong_data_key,
                                                     meta_key,
                                                     id,
                                                     false,
                                                     kBlockSize,
                                                     kIvSize,
                                                     securefs::StreamOpenMode::kOpenExisting,
                                                     kHeaderSize);
            CHECK_NOTHROW(unchecked.first->read(out.data(), 0, out.size()));
        }

        // Wrong id (rejected by HMACStream metadata check in ctor when check == true)
        {
            std::shared_ptr<securefs::testing::MemoryStream> data_mem, meta_mem;
            make_populated(data_mem, meta_mem);
            auto wrong_id = id;
            wrong_id.data()[0] ^= 0x01;

            CHECK_THROWS_AS(
                securefs::make_cryptstream_aes_gcm(data_mem,
                                                   meta_mem,
                                                   data_key,
                                                   meta_key,
                                                   wrong_id,
                                                   true,
                                                   kBlockSize,
                                                   kIvSize,
                                                   securefs::StreamOpenMode::kOpenExisting,
                                                   kHeaderSize),
                securefs::InvalidFormatException);

            auto unchecked
                = securefs::make_cryptstream_aes_gcm(data_mem,
                                                     meta_mem,
                                                     data_key,
                                                     meta_key,
                                                     wrong_id,
                                                     false,
                                                     kBlockSize,
                                                     kIvSize,
                                                     securefs::StreamOpenMode::kOpenExisting,
                                                     kHeaderSize);
            std::array<byte, 40> out{};
            CHECK_NOTHROW(unchecked.first->read(out.data(), 0, out.size()));
        }

        // Truncate meta_mem mid-block-meta (meta_read_len % get_meta_size() != 0)
        {
            std::shared_ptr<securefs::testing::MemoryStream> data_mem, meta_mem;
            auto open_pair = make_populated(data_mem, meta_mem);
            meta_mem->resize(kHmacPrefix + kEncHeaderSize + kIvSize);
            std::array<byte, 40> out{};
            CHECK_THROWS_AS(open_pair.first->read(out.data(), 0, out.size()),
                            securefs::MessageVerificationException);
        }

        // Truncate data_mem mid-block while meta_mem retains full block MAC
        {
            std::shared_ptr<securefs::testing::MemoryStream> data_mem, meta_mem;
            make_populated(data_mem, meta_mem);
            data_mem->resize(20);

            auto checked
                = securefs::make_cryptstream_aes_gcm(data_mem,
                                                     meta_mem,
                                                     data_key,
                                                     meta_key,
                                                     id,
                                                     true,
                                                     kBlockSize,
                                                     kIvSize,
                                                     securefs::StreamOpenMode::kOpenExisting,
                                                     kHeaderSize);
            std::array<byte, 40> out{};
            CHECK_THROWS_AS(checked.first->read(out.data(), 0, out.size()),
                            securefs::MessageVerificationException);

            auto unchecked
                = securefs::make_cryptstream_aes_gcm(data_mem,
                                                     meta_mem,
                                                     data_key,
                                                     meta_key,
                                                     id,
                                                     false,
                                                     kBlockSize,
                                                     kIvSize,
                                                     securefs::StreamOpenMode::kOpenExisting,
                                                     kHeaderSize);
            CHECK_NOTHROW(unchecked.first->read(out.data(), 0, out.size()));
        }
    }

    SUBCASE("lite::AESGCMCryptStream")
    {
        constexpr unsigned kBlockSize = 64;
        constexpr unsigned kIvSize = 12;
        constexpr securefs::offset_type kHeaderIdSize = 16;

        auto make_populated = [&]()
        {
            auto mem = std::make_shared<securefs::testing::MemoryStream>();
            securefs::lite::AESGCMCryptStream stream(
                mem, data_key, kBlockSize, kIvSize, true, securefs::StreamOpenMode::kCreateNew);
            stream.write(payload.data(), 0, payload.size());
            stream.flush();
            return mem;
        };

        // Block IV, block ciphertext, block MAC, and header ID tampering
        const std::array<securefs::offset_type, 4> tamper_offsets = {
            kHeaderIdSize,                               // block IV
            kHeaderIdSize + kIvSize,                     // block ciphertext
            kHeaderIdSize + kIvSize + payload.size(),    // block MAC
            0,                                           // header ID
        };

        for (auto off : tamper_offsets)
        {
            CAPTURE(off);
            auto mem = make_populated();
            mem->flip_byte(off);

            securefs::lite::AESGCMCryptStream checked(
                mem, data_key, kBlockSize, kIvSize, true, securefs::StreamOpenMode::kOpenExisting);
            std::array<byte, 40> out{};
            CHECK_THROWS_AS(checked.read(out.data(), 0, out.size()),
                            securefs::LiteMessageVerificationException);

            securefs::lite::AESGCMCryptStream unchecked(
                mem, data_key, kBlockSize, kIvSize, false, securefs::StreamOpenMode::kOpenExisting);
            CHECK_NOTHROW(unchecked.read(out.data(), 0, out.size()));
        }

        // Wrong master key
        {
            auto mem = make_populated();
            auto wrong_key = data_key;
            wrong_key.data()[0] ^= 0x01;

            securefs::lite::AESGCMCryptStream checked(
                mem, wrong_key, kBlockSize, kIvSize, true, securefs::StreamOpenMode::kOpenExisting);
            std::array<byte, 40> out{};
            CHECK_THROWS_AS(checked.read(out.data(), 0, out.size()),
                            securefs::LiteMessageVerificationException);

            securefs::lite::AESGCMCryptStream unchecked(mem,
                                                        wrong_key,
                                                        kBlockSize,
                                                        kIvSize,
                                                        false,
                                                        securefs::StreamOpenMode::kOpenExisting);
            CHECK_NOTHROW(unchecked.read(out.data(), 0, out.size()));
        }

        // Truncated block by 1 byte
        {
            auto mem = make_populated();
            mem->resize(mem->size() - 1);

            securefs::lite::AESGCMCryptStream checked(
                mem, data_key, kBlockSize, kIvSize, true, securefs::StreamOpenMode::kOpenExisting);
            std::array<byte, 40> out{};
            CHECK_THROWS_AS(checked.read(out.data(), 0, out.size()),
                            securefs::LiteMessageVerificationException);

            securefs::lite::AESGCMCryptStream unchecked(
                mem, data_key, kBlockSize, kIvSize, false, securefs::StreamOpenMode::kOpenExisting);
            CHECK_NOTHROW(unchecked.read(out.data(), 0, out.size()));
        }

        // Truncated block below iv + mac fails closed when check=true, returns 0 when check=false
        {
            auto mem = make_populated();
            mem->resize(kHeaderIdSize + kIvSize + 8);

            securefs::lite::AESGCMCryptStream checked(
                mem, data_key, kBlockSize, kIvSize, true, securefs::StreamOpenMode::kOpenExisting);
            std::array<byte, 40> out{};
            CHECK_THROWS_AS(checked.read(out.data(), 0, out.size()),
                            securefs::LiteMessageVerificationException);
            CHECK_THROWS_AS(checked.size(), securefs::LiteMessageVerificationException);

            securefs::lite::AESGCMCryptStream unchecked(
                mem, data_key, kBlockSize, kIvSize, false, securefs::StreamOpenMode::kOpenExisting);
            CHECK(unchecked.read(out.data(), 0, out.size()) == 0);
            CHECK(unchecked.size() == 0);
        }
    }
}

TEST_CASE("lite::AESGCMCryptStream calculate_real_size boundaries, ctor validation, and "
          "StreamTooLongException")
{
    constexpr unsigned kBlockSize = 64;
    constexpr unsigned kIvSize = 12;
    constexpr unsigned kIdSize = 16;
    constexpr unsigned kMetaSize = kIvSize + 16;                     // 28
    constexpr unsigned kUnderlyingBlock = kBlockSize + kMetaSize;    // 92

    // Exact calculate_real_size boundaries
    CHECK(securefs::lite::AESGCMCryptStream::calculate_real_size(0, kBlockSize, kIvSize) == 0);
    CHECK(securefs::lite::AESGCMCryptStream::calculate_real_size(kIdSize - 1, kBlockSize, kIvSize)
          == 0);
    CHECK(securefs::lite::AESGCMCryptStream::calculate_real_size(kIdSize, kBlockSize, kIvSize)
          == 0);
    CHECK(securefs::lite::AESGCMCryptStream::calculate_real_size(kIdSize + 1, kBlockSize, kIvSize)
          == 0);
    CHECK(securefs::lite::AESGCMCryptStream::calculate_real_size(
              kIdSize + kMetaSize, kBlockSize, kIvSize)
          == 0);
    CHECK(securefs::lite::AESGCMCryptStream::calculate_real_size(
              kIdSize + kMetaSize + 1, kBlockSize, kIvSize)
          == 1);
    CHECK(securefs::lite::AESGCMCryptStream::calculate_real_size(
              kIdSize + kUnderlyingBlock, kBlockSize, kIvSize)
          == kBlockSize);
    CHECK(securefs::lite::AESGCMCryptStream::calculate_real_size(
              kIdSize + kUnderlyingBlock + kMetaSize, kBlockSize, kIvSize)
          == kBlockSize);
    CHECK(securefs::lite::AESGCMCryptStream::calculate_real_size(
              kIdSize + kUnderlyingBlock + kMetaSize + 1, kBlockSize, kIvSize)
          == kBlockSize + 1);
    CHECK(securefs::lite::AESGCMCryptStream::calculate_real_size(
              kIdSize + 2 * kUnderlyingBlock, kBlockSize, kIvSize)
          == 2 * kBlockSize);

    securefs::key_type key{};
    securefs::generate_random(key.data(), key.size());
    CryptoPP::ECB_Mode<CryptoPP::AES>::Encryption padding_aes(key.data(), key.size());

    // Stream size() boundaries with padding_size == 0 and padding_size > 0
    for (unsigned max_padding : {0u, 32u})
    {
        CAPTURE(max_padding);
        auto mem = std::make_shared<securefs::testing::MemoryStream>();
        auto* pad_ptr = max_padding > 0 ? &padding_aes : nullptr;
        securefs::lite::AESGCMCryptStream stream(mem,
                                                 key,
                                                 kBlockSize,
                                                 kIvSize,
                                                 true,
                                                 securefs::StreamOpenMode::kCreateNew,
                                                 max_padding,
                                                 pad_ptr);
        securefs::lite::AESGCMCryptStream unchecked_stream(mem,
                                                           key,
                                                           kBlockSize,
                                                           kIvSize,
                                                           false,
                                                           securefs::StreamOpenMode::kOpenExisting,
                                                           max_padding,
                                                           pad_ptr);
        const auto header_size = stream.get_header_size();
        CHECK(header_size == kIdSize + stream.get_padding_size());
        CHECK(stream.size() == 0);

        mem->resize(header_size - 1);
        CHECK_THROWS_AS(stream.size(), securefs::LiteMessageVerificationException);
        CHECK(unchecked_stream.size() == 0);
        mem->resize(header_size);
        CHECK(stream.size() == 0);
        CHECK(unchecked_stream.size() == 0);
        mem->resize(header_size + 1);
        CHECK_THROWS_AS(stream.size(), securefs::LiteMessageVerificationException);
        CHECK(unchecked_stream.size() == 0);
        mem->resize(header_size + kMetaSize);
        CHECK_THROWS_AS(stream.size(), securefs::LiteMessageVerificationException);
        CHECK(unchecked_stream.size() == 0);
        mem->resize(header_size + kMetaSize + 1);
        CHECK(stream.size() == 1);
        mem->resize(header_size + kUnderlyingBlock);
        CHECK(stream.size() == kBlockSize);
        mem->resize(header_size + kUnderlyingBlock + kMetaSize);
        CHECK_THROWS_AS(stream.size(), securefs::LiteMessageVerificationException);
        CHECK(unchecked_stream.size() == kBlockSize);
        mem->resize(header_size + kUnderlyingBlock + kMetaSize + 1);
        CHECK(stream.size() == kBlockSize + 1);
    }

    // Constructor validation
    {
        auto mem = std::make_shared<securefs::testing::MemoryStream>();
        CHECK_THROWS_AS(
            securefs::lite::AESGCMCryptStream(
                nullptr, key, kBlockSize, kIvSize, true, securefs::StreamOpenMode::kCreateNew),
            securefs::InvalidArgumentException);
        for (unsigned bad_iv : {0u, 1u, 11u, 33u})
        {
            CAPTURE(bad_iv);
            CHECK_THROWS_AS(
                securefs::lite::AESGCMCryptStream(
                    mem, key, kBlockSize, bad_iv, true, securefs::StreamOpenMode::kCreateNew),
                securefs::InvalidArgumentException);
        }
        for (unsigned bad_block : {0u, 31u, securefs::kMaxBlockSize + 1})
        {
            CAPTURE(bad_block);
            CHECK_THROWS_AS(
                securefs::lite::AESGCMCryptStream(
                    mem, key, bad_block, kIvSize, true, securefs::StreamOpenMode::kCreateNew),
                securefs::InvalidArgumentException);
        }
        for (unsigned bad_pad :
             {securefs::kMaxPaddingSize + 1, std::numeric_limits<uint32_t>::max()})
        {
            CAPTURE(bad_pad);
            CHECK_THROWS_AS(securefs::lite::AESGCMCryptStream(mem,
                                                              key,
                                                              kBlockSize,
                                                              kIvSize,
                                                              true,
                                                              securefs::StreamOpenMode::kCreateNew,
                                                              bad_pad,
                                                              &padding_aes),
                            securefs::InvalidArgumentException);
            const std::array<byte, 16> id_bytes{};
            CHECK_THROWS_AS(securefs::lite::default_compute_padding(
                                bad_pad, padding_aes, id_bytes.data(), id_bytes.size()),
                            securefs::InvalidArgumentException);
        }
        // Valid exact upper bounds: max_block_size and max_padding_size (compute_padding)
        {
            auto valid_max_block_mem = std::make_shared<securefs::testing::MemoryStream>();
            CHECK_NOTHROW(securefs::lite::AESGCMCryptStream(valid_max_block_mem,
                                                            key,
                                                            securefs::kMaxBlockSize,
                                                            securefs::kMaxIvSize,
                                                            true,
                                                            securefs::StreamOpenMode::kCreateNew));
            const std::array<byte, 16> id_bytes{};
            CHECK(securefs::lite::default_compute_padding(
                      securefs::kMaxPaddingSize, padding_aes, id_bytes.data(), id_bytes.size())
                  <= securefs::kMaxPaddingSize);
        }

        // Full AESGCMCryptStream parameter bounds
        {
            auto data_mem = std::make_shared<securefs::testing::MemoryStream>();
            auto meta_mem = std::make_shared<securefs::testing::MemoryStream>();
            securefs::id_type id{};
            for (unsigned bad_iv : {0u, 1u, 11u, 33u})
            {
                CAPTURE(bad_iv);
                CHECK_THROWS_AS(
                    securefs::make_cryptstream_aes_gcm(data_mem,
                                                       meta_mem,
                                                       key,
                                                       key,
                                                       id,
                                                       true,
                                                       kBlockSize,
                                                       bad_iv,
                                                       securefs::StreamOpenMode::kCreateNew),
                    securefs::InvalidArgumentException);
            }
            for (unsigned bad_block : {0u, 31u, securefs::kMaxBlockSize + 1})
            {
                CAPTURE(bad_block);
                CHECK_THROWS_AS(
                    securefs::make_cryptstream_aes_gcm(data_mem,
                                                       meta_mem,
                                                       key,
                                                       key,
                                                       id,
                                                       true,
                                                       bad_block,
                                                       kIvSize,
                                                       securefs::StreamOpenMode::kCreateNew),
                    securefs::InvalidArgumentException);
            }
            CHECK_NOTHROW(securefs::make_cryptstream_aes_gcm(data_mem,
                                                             meta_mem,
                                                             key,
                                                             key,
                                                             id,
                                                             true,
                                                             securefs::kMinBlockSize,
                                                             securefs::kMinIvSize,
                                                             securefs::StreamOpenMode::kCreateNew));
            CHECK_NOTHROW(securefs::make_cryptstream_aes_gcm(data_mem,
                                                             meta_mem,
                                                             key,
                                                             key,
                                                             id,
                                                             true,
                                                             securefs::kMaxBlockSize,
                                                             securefs::kMaxIvSize,
                                                             securefs::StreamOpenMode::kCreateNew));
        }

        // max_padding_size > 0 with padding_aes == nullptr disables padding (0 padding bytes)
        {
            auto no_pad_mem = std::make_shared<securefs::testing::MemoryStream>();
            securefs::lite::AESGCMCryptStream no_pad_stream(no_pad_mem,
                                                            key,
                                                            kBlockSize,
                                                            kIvSize,
                                                            true,
                                                            securefs::StreamOpenMode::kCreateNew,
                                                            32,
                                                            nullptr);
            CHECK(no_pad_stream.get_padding_size() == 0);
        }

        // Truncated ID (1..15 bytes) on existing stream fails closed
        mem->resize(15);
        CHECK_THROWS_AS(
            securefs::lite::AESGCMCryptStream(
                mem, key, kBlockSize, kIvSize, true, securefs::StreamOpenMode::kOpenExisting),
            securefs::LiteMessageVerificationException);
        CHECK_THROWS_AS(
            securefs::lite::AESGCMCryptStream(
                mem, key, kBlockSize, kIvSize, false, securefs::StreamOpenMode::kOpenExisting),
            securefs::InvalidArgumentException);

        // Truncated padding on non-empty stream throws
        struct FixedPadCalc final : public securefs::lite::AESGCMCryptStream::ParamCalculator
        {
            unsigned pad;
            explicit FixedPadCalc(unsigned p) : pad(p) {}
            void compute_session_key(const std::array<unsigned char, 16>&,
                                     std::array<unsigned char, 16>& outkey) override
            {
                outkey.fill(0x42);
            }
            unsigned compute_padding(const std::array<unsigned char, 16>&) override { return pad; }
        };
        FixedPadCalc calc(10);
        mem->resize(kIdSize + 9);
        CHECK_THROWS_AS(
            securefs::lite::AESGCMCryptStream(
                mem, calc, kBlockSize, kIvSize, true, securefs::StreamOpenMode::kOpenExisting),
            securefs::InvalidArgumentException);

        // Oversized custom ParamCalculator padding throws before mutating empty stream
        FixedPadCalc oversized_calc(securefs::kMaxPaddingSize + 1);
        auto untouched_mem = std::make_shared<securefs::testing::MemoryStream>();
        CHECK_THROWS_AS(securefs::lite::AESGCMCryptStream(untouched_mem,
                                                          oversized_calc,
                                                          kBlockSize,
                                                          kIvSize,
                                                          true,
                                                          securefs::StreamOpenMode::kCreateNew),
                        securefs::InvalidArgumentException);
        CHECK(untouched_mem->size() == 0);
    }

    // StreamTooLongException on oversized offset for both lite::AESGCMCryptStream and
    // AESGCMCryptStream
    {
        struct HugeFakeStream final : public securefs::StreamBase
        {
            securefs::length_type fake_size = 0;
            securefs::length_type
            read(void* output, securefs::offset_type, securefs::length_type length) override
            {
                auto n = std::min<securefs::length_type>(length, fake_size);
                memset(output, 0x11, n);
                return n;
            }
            void write(const void*, securefs::offset_type, securefs::length_type) override {}
            securefs::length_type size() const override { return fake_size; }
            void flush() override {}
            void resize(securefs::length_type) override {}
        };

        // lite::AESGCMCryptStream: MAX_BLOCKS = (1ULL << 31) - 1
        {
            auto mem = std::make_shared<HugeFakeStream>();
            mem->fake_size = 0;
            securefs::lite::AESGCMCryptStream lite_stream(
                mem, key, 32, 12, true, securefs::StreamOpenMode::kCreateNew);
            mem->fake_size = ((1ULL << 31) + 1) * (32 + 12 + 16) + 16;

            std::array<byte, 32> buf{};
            constexpr securefs::offset_type kTooBigOffset = ((1ULL << 31) - 1) * 32;
            CHECK_THROWS_AS(lite_stream.read(buf.data(), kTooBigOffset, 1),
                            securefs::StreamTooLongException);
            CHECK_THROWS_AS(lite_stream.write(buf.data(), kTooBigOffset, buf.size()),
                            securefs::StreamTooLongException);
        }

        // AESGCMCryptStream: max_block_number = 1 << 30
        {
            auto data_mem = std::make_shared<HugeFakeStream>();
            auto meta_mem = std::make_shared<securefs::testing::MemoryStream>();
            auto pair = securefs::make_cryptstream_aes_gcm(data_mem,
                                                           meta_mem,
                                                           key,
                                                           key,
                                                           securefs::id_type{},
                                                           true,
                                                           32,
                                                           12,
                                                           securefs::StreamOpenMode::kCreateNew);
            data_mem->fake_size = ((1ULL << 30) + 2) * 32;

            std::array<byte, 32> buf{};
            constexpr securefs::offset_type kTooBigOffset = (1ULL << 30) * 32;
            CHECK_THROWS_AS(pair.first->read(buf.data(), kTooBigOffset, 1),
                            securefs::StreamTooLongException);
            CHECK_THROWS_AS(pair.first->write(buf.data(), kTooBigOffset, buf.size()),
                            securefs::StreamTooLongException);
        }
    }
}

TEST_CASE("Full and Lite StreamOpenMode integrity checks and overflow guards")
{
    securefs::key_type data_key{};
    securefs::key_type meta_key{};
    securefs::id_type id{};
    securefs::generate_random(data_key.data(), data_key.size());
    securefs::generate_random(meta_key.data(), meta_key.size());
    securefs::generate_random(id.data(), id.size());

    constexpr unsigned kBlockSize = 64;
    constexpr unsigned kIvSize = 12;
    constexpr unsigned kHeaderSize = 32;

    SUBCASE("Full HMACStream and AESGCMCryptStream kOpenExisting vs kCreateNew enforcement")
    {
        // 0-byte .meta on kOpenExisting throws InvalidFormatException (InvalidHMACStreamException)
        auto empty_meta = std::make_shared<securefs::testing::MemoryStream>();
        CHECK_THROWS_AS(
            securefs::make_stream_hmac(
                meta_key, id, empty_meta, true, securefs::StreamOpenMode::kOpenExisting),
            securefs::InvalidFormatException);

        // Non-empty .meta on kCreateNew throws InvalidFormatException
        auto populated_meta = std::make_shared<securefs::testing::MemoryStream>();
        {
            auto hs = securefs::make_stream_hmac(
                meta_key, id, populated_meta, true, securefs::StreamOpenMode::kCreateNew);
            hs->write("x", 0, 1);
            hs->flush();
        }
        CHECK_THROWS_AS(
            securefs::make_stream_hmac(
                meta_key, id, populated_meta, true, securefs::StreamOpenMode::kCreateNew),
            securefs::InvalidFormatException);

        // 32-byte headerless .meta (valid HMAC over empty payload) fails read_header on existing
        auto data_mem = std::make_shared<securefs::testing::MemoryStream>();
        auto headerless_meta = std::make_shared<securefs::testing::MemoryStream>();
        {
            auto hs = securefs::make_stream_hmac(
                meta_key, id, headerless_meta, true, securefs::StreamOpenMode::kCreateNew);
            hs->resize(0);
            hs->flush();
            REQUIRE(headerless_meta->size() == 32);
        }
        {
            auto opened
                = securefs::make_cryptstream_aes_gcm(data_mem,
                                                     headerless_meta,
                                                     data_key,
                                                     meta_key,
                                                     id,
                                                     true,
                                                     kBlockSize,
                                                     kIvSize,
                                                     securefs::StreamOpenMode::kOpenExisting,
                                                     kHeaderSize);
            std::array<byte, kHeaderSize> hdr{};
            CHECK_THROWS_AS(opened.second->read_header(hdr.data(), hdr.size()),
                            securefs::CorruptedMetaDataException);
        }

        // Zero-extending data_stream past .meta throws MessageVerificationException
        {
            auto d = std::make_shared<securefs::testing::MemoryStream>();
            auto m = std::make_shared<securefs::testing::MemoryStream>();
            auto created = securefs::make_cryptstream_aes_gcm(d,
                                                              m,
                                                              data_key,
                                                              meta_key,
                                                              id,
                                                              true,
                                                              kBlockSize,
                                                              kIvSize,
                                                              securefs::StreamOpenMode::kCreateNew,
                                                              kHeaderSize);
            std::array<byte, kHeaderSize> hdr{};
            hdr.fill(0x55);
            created.second->write_header(hdr.data(), hdr.size());
            const std::array<byte, 16> body{};
            created.first->write(body.data(), 0, body.size());
            created.first->flush();

            // Legitimate sparse resize updates both data and meta; reading zero-extended hole works
            created.first->resize(kBlockSize * 3);
            created.first->flush();
            std::vector<byte> sparse_out(kBlockSize * 3, 0xFF);
            CHECK(created.first->read(sparse_out.data(), 0, sparse_out.size()) == kBlockSize * 3);
            CHECK(securefs::is_all_zeros(sparse_out.data(), sparse_out.size()));

            // Adversary zero-extends backing data_stream without updating meta_stream
            d->resize(kBlockSize * 4);
            std::vector<byte> read_buf(kBlockSize * 4);
            CHECK_THROWS_AS(created.first->read(read_buf.data(), 0, read_buf.size()),
                            securefs::MessageVerificationException);
        }
    }

    SUBCASE("PaddedStream rejects truncated existing delegate and guards offset/size overflow")
    {
        auto trunc_delegate = std::make_shared<securefs::testing::MemoryStream>();
        trunc_delegate->resize(8);
        CHECK_THROWS_AS(
            securefs::PaddedStream(trunc_delegate, 16, securefs::StreamOpenMode::kOpenExisting),
            securefs::CorruptedPaddedStreamException);
        // Must not mutate the delegate when failing closed
        CHECK(trunc_delegate->size() == 8);

        auto ok_delegate = std::make_shared<securefs::testing::MemoryStream>();
        securefs::PaddedStream ps(ok_delegate, 16, securefs::StreamOpenMode::kCreateNew);
        CHECK(ok_delegate->size() == 16);

        byte buf[8]{};
        constexpr auto kNearMax = std::numeric_limits<securefs::offset_type>::max() - 4;
        CHECK_THROWS_AS(ps.read(buf, kNearMax, sizeof(buf)), securefs::StreamTooLongException);
        CHECK_THROWS_AS(ps.write(buf, kNearMax, sizeof(buf)), securefs::StreamTooLongException);
        CHECK_THROWS_AS(ps.resize(kNearMax), securefs::StreamTooLongException);
    }

    SUBCASE("Lite AESGCMCryptStream kOpenExisting empty rejection and has_corrupted_trailing_block")
    {
        auto empty_mem = std::make_shared<securefs::testing::MemoryStream>();
        CHECK_THROWS_AS(securefs::lite::AESGCMCryptStream(empty_mem,
                                                          data_key,
                                                          kBlockSize,
                                                          kIvSize,
                                                          true,
                                                          securefs::StreamOpenMode::kOpenExisting),
                        securefs::LiteMessageVerificationException);
        CHECK(empty_mem->size() == 0);

        CHECK_THROWS_AS(securefs::lite::AESGCMCryptStream(empty_mem,
                                                          data_key,
                                                          kBlockSize,
                                                          kIvSize,
                                                          false,
                                                          securefs::StreamOpenMode::kOpenExisting),
                        securefs::InvalidArgumentException);
        CHECK(empty_mem->size() == 0);

        // Non-empty stream on kCreateNew throws InvalidArgumentException
        auto non_empty = std::make_shared<securefs::testing::MemoryStream>();
        non_empty->resize(16);
        CHECK_THROWS_AS(securefs::lite::AESGCMCryptStream(non_empty,
                                                          data_key,
                                                          kBlockSize,
                                                          kIvSize,
                                                          true,
                                                          securefs::StreamOpenMode::kCreateNew),
                        securefs::InvalidArgumentException);

        // has_corrupted_trailing_block exact boundaries (id=16, iv+mac=28, ublock=92)
        constexpr unsigned kMeta = kIvSize + 16;
        constexpr unsigned kUBlock = kBlockSize + kMeta;
        CHECK_FALSE(securefs::lite::AESGCMCryptStream::has_corrupted_trailing_block(
            0, kBlockSize, kIvSize));
        CHECK_FALSE(securefs::lite::AESGCMCryptStream::has_corrupted_trailing_block(
            16, kBlockSize, kIvSize));
        CHECK(securefs::lite::AESGCMCryptStream::has_corrupted_trailing_block(
            17, kBlockSize, kIvSize));
        CHECK(securefs::lite::AESGCMCryptStream::has_corrupted_trailing_block(
            16 + kMeta, kBlockSize, kIvSize));
        CHECK_FALSE(securefs::lite::AESGCMCryptStream::has_corrupted_trailing_block(
            16 + kMeta + 1, kBlockSize, kIvSize));
        CHECK_FALSE(securefs::lite::AESGCMCryptStream::has_corrupted_trailing_block(
            16 + kUBlock, kBlockSize, kIvSize));
        CHECK(securefs::lite::AESGCMCryptStream::has_corrupted_trailing_block(
            16 + kUBlock + 1, kBlockSize, kIvSize));
        CHECK(securefs::lite::AESGCMCryptStream::has_corrupted_trailing_block(
            16 + kUBlock + kMeta, kBlockSize, kIvSize));
        CHECK_FALSE(securefs::lite::AESGCMCryptStream::has_corrupted_trailing_block(
            16 + kUBlock + kMeta + 1, kBlockSize, kIvSize));
    }

    SUBCASE("BlockBasedStream and adjust_logical_size overflow guards do not mutate stream")
    {
        constexpr auto kOverflowOff = std::numeric_limits<securefs::offset_type>::max() - 10;
        std::array<byte, 100> buf{};

        // Full AESGCMCryptStream
        {
            auto d = std::make_shared<securefs::testing::MemoryStream>();
            auto m = std::make_shared<securefs::testing::MemoryStream>();
            auto pair = securefs::make_cryptstream_aes_gcm(d,
                                                           m,
                                                           data_key,
                                                           meta_key,
                                                           id,
                                                           true,
                                                           kBlockSize,
                                                           kIvSize,
                                                           securefs::StreamOpenMode::kCreateNew,
                                                           kHeaderSize);
            pair.first->write("abc", 0, 3);
            const auto orig_size = d->size();

            CHECK_THROWS_AS(pair.first->read(buf.data(), kOverflowOff, buf.size()),
                            securefs::StreamTooLongException);
            CHECK_THROWS_AS(pair.first->write(buf.data(), kOverflowOff, buf.size()),
                            securefs::StreamTooLongException);
            CHECK(d->size() == orig_size);

            CHECK_THROWS_AS(pair.first->resize(std::numeric_limits<securefs::length_type>::max()),
                            securefs::StreamTooLongException);
            CHECK(d->size() == orig_size);

            // Writing at or straddling max_block_number * block_size with end_residue > 0 must
            // throw StreamTooLongException without mutating underlying stream size
            constexpr securefs::offset_type kFullMaxBlocks = 1ULL << 30;
            const securefs::offset_type kFullMaxBytes = kFullMaxBlocks * kBlockSize;
            CHECK_THROWS_AS(pair.first->write(buf.data(), kFullMaxBytes, 1),
                            securefs::StreamTooLongException);
            CHECK(d->size() == orig_size);
            CHECK_THROWS_AS(pair.first->write(buf.data(), kFullMaxBytes - 1, 2),
                            securefs::StreamTooLongException);
            CHECK(d->size() == orig_size);
        }

        // Lite AESGCMCryptStream
        {
            auto mem = std::make_shared<securefs::testing::MemoryStream>();
            securefs::lite::AESGCMCryptStream stream(
                mem, data_key, kBlockSize, kIvSize, true, securefs::StreamOpenMode::kCreateNew);
            stream.write("abc", 0, 3);
            const auto orig_size = mem->size();

            CHECK_THROWS_AS(stream.read(buf.data(), kOverflowOff, buf.size()),
                            securefs::StreamTooLongException);
            CHECK_THROWS_AS(stream.write(buf.data(), kOverflowOff, buf.size()),
                            securefs::StreamTooLongException);
            CHECK(mem->size() == orig_size);

            CHECK_THROWS_AS(stream.resize(std::numeric_limits<securefs::length_type>::max()),
                            securefs::StreamTooLongException);
            CHECK(mem->size() == orig_size);

            // Writing at or straddling MAX_BLOCKS * block_size with end_residue > 0 must
            // throw StreamTooLongException without mutating underlying stream size
            constexpr securefs::offset_type kLiteMaxBlocks = (1ULL << 31) - 1;
            const securefs::offset_type kLiteMaxBytes = kLiteMaxBlocks * kBlockSize;
            CHECK_THROWS_AS(stream.write(buf.data(), kLiteMaxBytes, 1),
                            securefs::StreamTooLongException);
            CHECK(mem->size() == orig_size);
            CHECK_THROWS_AS(stream.write(buf.data(), kLiteMaxBytes - 1, 2),
                            securefs::StreamTooLongException);
            CHECK(mem->size() == orig_size);
        }
    }
}
