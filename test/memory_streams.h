#pragma once

// Shared in-memory StreamBase and FileStream test doubles for unit tests.
// Reuse securefs::testing::MemoryStream and securefs::testing::MemoryFileStream instead of
// defining per-file StreamBase / FileStream fakes. Specialized spies (e.g., xattr/utimens hooks)
// should inherit from MemoryFileStream and override only the methods they observe.

#include "myutils.h"
#include "platform.h"
#include "streams.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace securefs::testing
{

class MemoryStream : public StreamBase
{
private:
    std::vector<byte> data_;

public:
    MemoryStream() = default;

    explicit MemoryStream(std::string_view initial_data)
        : data_(reinterpret_cast<const byte*>(initial_data.data()),
                reinterpret_cast<const byte*>(initial_data.data()) + initial_data.size())
    {
    }

    length_type read(void* output, offset_type offset, length_type length) override
    {
        if (offset >= data_.size() || length == 0)
        {
            return 0;
        }
        auto avail = static_cast<length_type>(std::min<offset_type>(length, data_.size() - offset));
        std::memcpy(output, data_.data() + offset, avail);
        return avail;
    }

    void write(const void* input, offset_type offset, length_type length) override
    {
        if (length == 0)
        {
            return;
        }
        if (length > std::numeric_limits<size_t>::max()
            || offset > std::numeric_limits<size_t>::max() - length)
        {
            throw std::length_error("MemoryStream write offset+length overflow");
        }
        const auto* src = static_cast<const byte*>(input);
        const auto off = static_cast<size_t>(offset);
        const auto len = static_cast<size_t>(length);
        const size_t end = off + len;
        if (off == 0 && end >= data_.size())
        {
            data_.assign(src, src + len);
            return;
        }
        if (end > data_.size())
        {
            data_.resize(end, 0);
        }
        std::memcpy(data_.data() + off, src, len);
    }

    length_type size() const override { return data_.size(); }
    void flush() override {}
    void resize(length_type new_size) override { data_.resize(new_size, 0); }
    bool is_sparse() const noexcept override { return true; }

    void flip_byte(offset_type offset, byte mask = 0x01) { data_.at(offset) ^= mask; }
    const std::vector<byte>& data() const noexcept { return data_; }
    std::vector<byte>& mutable_data() noexcept { return data_; }
};

class MemoryFileStream : public FileStream
{
protected:
    std::vector<byte> data_;

private:
    std::atomic<int> flush_calls_{0};
    std::atomic<int> write_calls_{0};
    std::atomic<int> resize_calls_{0};
    std::atomic<int> chmod_calls_{0};
    std::atomic<int> chown_calls_{0};
    fuse_mode_t mode_{0};
    fuse_uid_t uid_{0};
    fuse_gid_t gid_{0};

public:
    MemoryFileStream() = default;

    explicit MemoryFileStream(std::string_view initial_data)
        : data_(reinterpret_cast<const byte*>(initial_data.data()),
                reinterpret_cast<const byte*>(initial_data.data()) + initial_data.size())
    {
    }

    length_type read(void* output, offset_type offset, length_type length) override
    {
        if (offset >= data_.size() || length == 0)
        {
            return 0;
        }
        auto avail = static_cast<length_type>(std::min<offset_type>(length, data_.size() - offset));
        std::memcpy(output, data_.data() + offset, avail);
        return avail;
    }

    void write(const void* input, offset_type offset, length_type length) override
    {
        write_calls_.fetch_add(1, std::memory_order_relaxed);
        if (length == 0)
        {
            return;
        }
        if (length > std::numeric_limits<size_t>::max()
            || offset > std::numeric_limits<size_t>::max() - length)
        {
            throw std::length_error("MemoryFileStream write offset+length overflow");
        }
        const auto* src = static_cast<const byte*>(input);
        const auto off = static_cast<size_t>(offset);
        const auto len = static_cast<size_t>(length);
        const size_t end = off + len;
        if (off == 0 && end >= data_.size())
        {
            data_.assign(src, src + len);
            return;
        }
        if (end > data_.size())
        {
            data_.resize(end, 0);
        }
        std::memcpy(data_.data() + off, src, len);
    }

    length_type size() const override { return data_.size(); }

    void flush() override { flush_calls_.fetch_add(1, std::memory_order_relaxed); }

    void resize(length_type new_size) override
    {
        resize_calls_.fetch_add(1, std::memory_order_relaxed);
        data_.resize(new_size, 0);
    }

    void fsync() override {}
    void utimens(const fuse_timespec[2]) override {}

    void fstat(fuse_stat* st) const override
    {
        std::memset(st, 0, sizeof(*st));
        st->st_size = static_cast<decltype(st->st_size)>(data_.size());
        st->st_mode = mode_;
        st->st_uid = uid_;
        st->st_gid = gid_;
    }

    void chmod(fuse_mode_t mode) override
    {
        chmod_calls_.fetch_add(1, std::memory_order_relaxed);
        mode_ = mode;
    }

    void chown(fuse_uid_t uid, fuse_gid_t gid) override
    {
        chown_calls_.fetch_add(1, std::memory_order_relaxed);
        if (uid != static_cast<fuse_uid_t>(-1))
        {
            uid_ = uid;
        }
        if (gid != static_cast<fuse_gid_t>(-1))
        {
            gid_ = gid;
        }
    }

    void close() noexcept override {}
    void lock(bool) override {}
    void unlock() noexcept override {}
    length_type sequential_read(void*, length_type) override { return 0; }
    void sequential_write(const void*, length_type) override {}

    const std::vector<byte>& data() const noexcept { return data_; }
    std::vector<byte>& mutable_data() noexcept { return data_; }

    int flush_calls() const noexcept { return flush_calls_.load(std::memory_order_relaxed); }
    int write_calls() const noexcept { return write_calls_.load(std::memory_order_relaxed); }
    int resize_calls() const noexcept { return resize_calls_.load(std::memory_order_relaxed); }
    int chmod_calls() const noexcept { return chmod_calls_.load(std::memory_order_relaxed); }
    int chown_calls() const noexcept { return chown_calls_.load(std::memory_order_relaxed); }
    fuse_mode_t mode() const noexcept { return mode_; }
    fuse_uid_t uid() const noexcept { return uid_; }
    fuse_gid_t gid() const noexcept { return gid_; }

    void reset_flush_calls() noexcept { flush_calls_.store(0, std::memory_order_relaxed); }
    void reset_write_calls() noexcept { write_calls_.store(0, std::memory_order_relaxed); }
    void reset_resize_calls() noexcept { resize_calls_.store(0, std::memory_order_relaxed); }
};

}    // namespace securefs::testing
