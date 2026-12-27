#pragma once
#include "mystring.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <functional>
#include <limits>
#include <memory>
#include <stddef.h>
#include <stdexcept>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <type_traits>
#include <unordered_set>
#include <vector>

#include <absl/container/flat_hash_map.h>
#include <optional>

#define DISABLE_COPY_MOVE(cls)                                                                     \
    cls(const cls&) = delete;                                                                      \
    cls(cls&&) = delete;                                                                           \
    cls& operator=(const cls&) = delete;                                                           \
    cls& operator=(cls&&) = delete;

typedef unsigned char byte;

/*-
 * Copyright (c) 2012, 2014 Zhihao Yuan.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#ifndef _STDEX_DEFER_H
#define _STDEX_DEFER_H

#include <cryptopp/secblock.h>
#include <utility>

#define DEFER(...)                                                                                 \
    auto STDEX_NAMELNO__(_stdex_defer_, __LINE__) = stdex::make_guard([&] { __VA_ARGS__; });
#define STDEX_NAMELNO__(name, lno) STDEX_CAT__(name, lno)
#define STDEX_CAT__(a, b) a##b

namespace stdex
{

template <typename Func>
struct scope_guard
{
    explicit scope_guard(Func&& on_exit) : on_exit_(std::move(on_exit)) {}

    scope_guard(scope_guard const&) = delete;
    scope_guard& operator=(scope_guard const&) = delete;

    scope_guard(scope_guard&& other) noexcept : on_exit_(std::move(other.on_exit_)) {}

    ~scope_guard()
    {
        try
        {
            on_exit_();
        }
        catch (...)
        {
        }
    }

private:
    Func on_exit_;
};

template <typename Func>
scope_guard<Func> make_guard(Func&& f)
{
    return scope_guard<Func>(std::forward<Func>(f));
}
}    // namespace stdex

#endif

namespace securefs
{
template <class T, size_t N>
constexpr inline size_t array_length(const T (&)[N])
{
    return N;
};

template <typename... Ts>
struct Overload : Ts...
{
    using Ts::operator()...;
};
template <class... Ts>
Overload(Ts...) -> Overload<Ts...>;

inline constexpr bool is_windows()
{
#ifdef _WIN32
    return true;
#else
    return false;
#endif
}
inline constexpr bool is_apple()
{
#ifdef __APPLE__
    return true;
#else
    return false;
#endif
}
inline constexpr bool is_linux()
{
#ifdef __linux__
    return true;
#else
    return false;
#endif
}
inline constexpr bool is_freebsd()
{
#ifdef __FreeBSD__
    return true;
#else
    return false;
#endif
}
using std::optional;

enum class MaybeBool
{
    Unknown = -1,
    False = 0,
    True = 1,
};

using length_type = uint64_t;
using offset_type = uint64_t;

constexpr uint32_t KEY_LENGTH = 32, ID_LENGTH = 32, BLOCK_SIZE = 4096;

template <class T>
inline std::unique_ptr<T[]> make_unique_array(size_t size)
{
    return std::unique_ptr<T[]>(new T[size]);
}

template <class T>
struct _Unique_if
{
    typedef std::unique_ptr<T> _Single_object;
};

template <class T>
struct _Unique_if<T[]>
{
    typedef std::unique_ptr<T[]> _Unknown_bound;
};

template <class T, size_t N>
struct _Unique_if<T[N]>
{
    typedef void _Known_bound;
};

template <class T, class... Args>
typename _Unique_if<T>::_Single_object make_unique(Args&&... args)
{
    return std::unique_ptr<T>(new T(std::forward<Args>(args)...));
}

template <class T>
typename _Unique_if<T>::_Unknown_bound make_unique(size_t n)
{
    typedef typename std::remove_extent<T>::type U;
    return std::unique_ptr<T>(new U[n]());
}

template <class T, class... Args>
typename _Unique_if<T>::_Known_bound make_unique(Args&&...) = delete;

namespace detail
{
    constexpr size_t pod_array_alignment(size_t elem_align, size_t total_bytes) noexcept
    {
        // Largest power of two dividing total_bytes, capped at alignof(std::max_align_t) so
        // PODArray is never over-aligned and never adds tail padding.
        size_t natural = total_bytes & (~total_bytes + 1);
        size_t max_align = alignof(std::max_align_t);
        size_t capped = natural < max_align ? natural : max_align;
        return capped > elem_align ? capped : elem_align;
    }
}    // namespace detail

template <class T, size_t Size>
class PODArray
{
private:
    static_assert(Size > 0, "PODArray size must be positive");
    static_assert(std::is_standard_layout_v<T> && std::is_trivial_v<T>,
                  "Only POD types are supported");

    alignas(detail::pod_array_alignment(alignof(T), sizeof(T) * Size)) T m_data[Size];

public:
    explicit PODArray() noexcept { memset(m_data, 0, sizeof(m_data)); }
    explicit PODArray(const T& value) noexcept
    {
        std::fill(std::begin(m_data), std::end(m_data), value);
    }
    explicit PODArray(const T* ptr, size_t size)
    {
        if (size != Size)
        {
            throw std::runtime_error("Invalid size");
        }
        memcpy(m_data, ptr, sizeof(m_data));
    }
    PODArray(const PODArray& other) noexcept { memcpy(m_data, other.m_data, sizeof(m_data)); }
    PODArray& operator=(const PODArray& other) noexcept
    {
        if (this == &other)
        {
            return *this;
        }
        memmove(m_data, other.m_data, sizeof(m_data));
        return *this;
    }
    const T* data() const noexcept { return m_data; }
    T* data() noexcept { return m_data; }
    static constexpr size_t size() noexcept { return Size; };
    bool operator==(const PODArray& other) const noexcept
    {
        return memcmp(m_data, other.m_data, sizeof(m_data)) == 0;
    }
    bool operator!=(const PODArray& other) const noexcept { return !(*this == other); }
    ~PODArray() { CryptoPP::SecureWipeArray(m_data, Size); }
};

using key_type = PODArray<byte, KEY_LENGTH>;
using id_type = PODArray<byte, ID_LENGTH>;

template <class Iterator, class T>
inline bool is_all_equal(Iterator begin, Iterator end, const T& value)
{
    while (begin != end)
    {
        if (*begin != value)
            return false;
        ++begin;
    }
    return true;
}

inline bool is_all_zeros(const void* data, size_t len)
{
    auto bytes = static_cast<const byte*>(data);
    return is_all_equal(bytes, bytes + len, 0);
}

template <class T>
inline void to_little_endian(T value, void* output) noexcept
{
    typedef typename std::remove_reference<T>::type underlying_type;
    static_assert(std::is_unsigned<underlying_type>::value, "Must be an unsigned integer type");
    auto bytes = static_cast<byte*>(output);
    for (size_t i = 0; i < sizeof(underlying_type); ++i)
    {
        bytes[i] = value >> (8 * i);
    }
}

template <class T>
inline typename std::remove_reference<T>::type from_little_endian(const void* input) noexcept
{
    typedef typename std::remove_reference<T>::type underlying_type;
    static_assert(std::is_unsigned<underlying_type>::value, "Must be an unsigned integer type");
    auto bytes = static_cast<const byte*>(input);
    underlying_type value = 0;
    for (size_t i = 0; i < sizeof(T); ++i)
    {
        value |= static_cast<underlying_type>(bytes[i]) << (8 * i);
    }
    return value;
}

template <typename To>
inline To checked_cast(int value);

template <>
inline size_t checked_cast(int value)
{
    if (value < 0)
    {
        throw std::range_error("Converting a negative int to size_t");
    }
    return static_cast<size_t>(value);
}

template <typename To>
inline To checked_cast(size_t value);

template <>
inline int checked_cast(size_t value)
{
    if (value > std::numeric_limits<int>::max())
    {
        throw std::range_error("Overflow converting size_t to int");
    }
    return static_cast<int>(value);
}

inline uint64_t to_inode_number(const id_type& id)
{
    static_assert(sizeof(uint64_t) < id_type::size(), "ID size too small");
    // Bitwise flip because we use zero id for root, but FUSE expect non-zero inode numbers.
    return ~from_little_endian<uint64_t>(id.data());
}

// Compute the big-endian unsigned integer represented by `bytes` modulo `modulus`.
// Takes PODArray<byte, N> so N is deduced at compile time (preventing pointer/size mismatches).
// Preferred over CryptoPP::Integer::Modulo, which heap-allocates and has an MSVC-vs-clang-cl ABI
// mismatch on Windows x64 because CryptoPP::word differs (word64 vs word32) across compilers.
template <size_t N>
inline uint32_t big_endian_modulo(const PODArray<byte, N>& bytes, uint32_t modulus)
{
    static_assert(N > 0 && N % 4 == 0,
                  "big_endian_modulo requires byte length to be a positive multiple of 4");
    if (modulus == 0)
    {
        throw std::invalid_argument("big_endian_modulo requires modulus > 0");
    }
    const byte* data = bytes.data();
    uint32_t rem = 0;
    for (size_t i = 0; i < N; i += 4)
    {
        uint32_t chunk = (static_cast<uint32_t>(data[i]) << 24)
            | (static_cast<uint32_t>(data[i + 1]) << 16) | (static_cast<uint32_t>(data[i + 2]) << 8)
            | static_cast<uint32_t>(data[i + 3]);
        rem = static_cast<uint32_t>(((static_cast<uint64_t>(rem) << 32) | chunk) % modulus);
    }
    return rem;
}

struct id_hash
{
    size_t operator()(const id_type& id) const noexcept
    {
        size_t value;
        memcpy(&value, id.data() + (id.size() - sizeof(size_t)), sizeof(size_t));
        return value;
    }
};

std::unordered_set<id_type, id_hash> find_all_ids(const std::string& basedir);

void read_password_line_from_reader(const std::function<int()>& get_char,
                                    CryptoPP::AlignedSecByteBlock* output,
                                    size_t max_len = 4000);

void get_user_input_until_enter_from_reader(const std::function<int()>& get_char, std::string* str);

void respond_to_user_action_from_reader(
    const std::function<int()>& get_char,
    const absl::flat_hash_map<std::string, std::function<void(void)>>& actionMap);

std::string get_user_input_until_enter();

void respond_to_user_action(
    const absl::flat_hash_map<std::string, std::function<void(void)>>& actionMap);

size_t popcount(const byte* data, size_t size) noexcept;

void warn_if_key_not_random(const byte* key, size_t size, const char* file, int line) noexcept;

template <class Container>
void warn_if_key_not_random(const Container& c, const char* file, int line) noexcept
{
    warn_if_key_not_random(c.data(), c.size(), file, line);
}

inline bool has_uncaught_exceptions()
{
#ifdef __cpp_lib_uncaught_exceptions
    return std::uncaught_exceptions() > 0;
#else
    return std::uncaught_exception();
#endif
}

}    // namespace securefs
