#include "exceptions.h"
#include "files.h"
#include "memory_streams.h"
#include "myutils.h"
#include "platform.h"
#include "stat_workaround.h"
#include "test_common.h"

#include <absl/container/flat_hash_map.h>
#include <doctest/doctest.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace securefs
{
namespace
{
    constexpr unsigned kBlockSize = 4096;
    constexpr unsigned kIvSize = 12;
    constexpr unsigned kMacSize = 16;

    struct FakeClock
    {
        fuse_timespec now{1000, 123456789};
        int calls = 0;
        bool should_throw = false;

        TimeNowFn fn()
        {
            return [this](fuse_timespec& out)
            {
                ++calls;
                if (should_throw)
                {
                    throw std::runtime_error("injected clock failure");
                }
                out = now;
            };
        }
    };

    class FakeFileStream final : public testing::MemoryFileStream
    {
    private:
        absl::flat_hash_map<std::string, std::string> xattrs_;
        int utimens_calls_ = 0;
        bool last_utimens_was_null_ = false;
        fuse_timespec last_utimens_[2]{};
        std::optional<ssize_t> getxattr_override_;

    public:
        void utimens(const fuse_timespec ts[2]) override
        {
            ++utimens_calls_;
            if (!ts)
            {
                last_utimens_was_null_ = true;
            }
            else
            {
                last_utimens_was_null_ = false;
                last_utimens_[0] = ts[0];
                last_utimens_[1] = ts[1];
            }
        }

        void fstat(fuse_stat* st) const override
        {
            testing::MemoryFileStream::fstat(st);
            set_atim(*st, last_utimens_[0]);
            set_mtim(*st, last_utimens_[1]);
        }

        ssize_t listxattr(char* buffer, size_t size) override
        {
            size_t total = 0;
            for (const auto& kv : xattrs_)
            {
                total += kv.first.size() + 1;
            }
            if (!buffer || size == 0)
                return static_cast<ssize_t>(total);
            if (size < total)
                throwVFSException(ERANGE);
            char* out = buffer;
            for (const auto& kv : xattrs_)
            {
                memcpy(out, kv.first.data(), kv.first.size());
                out[kv.first.size()] = '\0';
                out += kv.first.size() + 1;
            }
            return static_cast<ssize_t>(total);
        }

        ssize_t getxattr(const char* name, void* value, size_t size) override
        {
            if (getxattr_override_.has_value())
                return *getxattr_override_;
            auto it = xattrs_.find(name);
            if (it == xattrs_.end())
                throwVFSException(ENOENT);
            if (!value || size == 0)
                return static_cast<ssize_t>(it->second.size());
            if (size < it->second.size())
                throwVFSException(ERANGE);
            if (!it->second.empty())
                memcpy(value, it->second.data(), it->second.size());
            return static_cast<ssize_t>(it->second.size());
        }

        void setxattr(const char* name, void* value, size_t size, int flags) override
        {
            (void)flags;
            xattrs_[name] = std::string(static_cast<const char*>(value), size);
        }

        void removexattr(const char* name) override
        {
            if (xattrs_.erase(name) == 0)
                throwVFSException(ENOENT);
        }

        absl::flat_hash_map<std::string, std::string>& raw_xattrs() { return xattrs_; }
        int utimens_calls() const { return utimens_calls_; }
        void reset_io_counts()
        {
            reset_write_calls();
            reset_resize_calls();
        }
        void set_getxattr_override(std::optional<ssize_t> value) { getxattr_override_ = value; }
        bool last_utimens_was_null() const { return last_utimens_was_null_; }
        fuse_timespec last_utimens_atime() const { return last_utimens_[0]; }
        fuse_timespec last_utimens_mtime() const { return last_utimens_[1]; }
    };

    key_type make_test_key()
    {
        key_type key{};
        for (size_t i = 0; i < key.size(); ++i)
        {
            key.data()[i] = static_cast<byte>((i * 37 + 19) & 0xFF);
        }
        return key;
    }

    id_type make_test_id(byte seed = 1)
    {
        id_type id{};
        for (size_t i = 0; i < id.size(); ++i)
        {
            id.data()[i] = static_cast<byte>((seed + i * 13) & 0xFF);
        }
        return id;
    }

    bool timespec_eq(const fuse_timespec& a, const fuse_timespec& b)
    {
        return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
    }

#define CHECK_VFS_ERROR(expr, expected_errno)                                                      \
    do                                                                                             \
    {                                                                                              \
        try                                                                                        \
        {                                                                                          \
            (void)(expr);                                                                          \
            FAIL("Expected VFSException with errno " << (expected_errno));                         \
        }                                                                                          \
        catch (const VFSException& ex)                                                             \
        {                                                                                          \
            CHECK(ex.error_number() == (expected_errno));                                          \
        }                                                                                          \
    } while (false)

    std::unique_ptr<RegularFile> make_regular_file(const std::shared_ptr<FakeFileStream>& data,
                                                   const std::shared_ptr<FakeFileStream>& meta,
                                                   bool store_time,
                                                   TimeNowFn time_now = {},
                                                   bool verify = true,
                                                   const id_type& id = make_test_id())
    {
        const auto mode
            = meta->size() == 0 ? StreamOpenMode::kCreateNew : StreamOpenMode::kOpenExisting;
        return std::make_unique<RegularFile>(data,
                                             meta,
                                             StrongType<key_type, tMasterKey>(make_test_key()),
                                             id,
                                             StrongType<bool, tVerify>(verify),
                                             StrongType<unsigned, tBlockSize>(kBlockSize),
                                             StrongType<unsigned, tIvSize>(kIvSize),
                                             StrongType<unsigned, tMaxPaddingSize>(0),
                                             StrongType<bool, tStoreTimeWithinFs>(store_time),
                                             mode,
                                             std::move(time_now));
    }

    std::unique_ptr<Symlink> make_symlink(const std::shared_ptr<FakeFileStream>& data,
                                          const std::shared_ptr<FakeFileStream>& meta,
                                          bool store_time,
                                          TimeNowFn time_now = {})
    {
        const auto mode
            = meta->size() == 0 ? StreamOpenMode::kCreateNew : StreamOpenMode::kOpenExisting;
        return std::make_unique<Symlink>(data,
                                         meta,
                                         StrongType<key_type, tMasterKey>(make_test_key()),
                                         make_test_id(2),
                                         StrongType<bool, tVerify>(true),
                                         StrongType<unsigned, tBlockSize>(kBlockSize),
                                         StrongType<unsigned, tIvSize>(kIvSize),
                                         StrongType<unsigned, tMaxPaddingSize>(0),
                                         StrongType<bool, tStoreTimeWithinFs>(store_time),
                                         mode,
                                         std::move(time_now));
    }

    std::unique_ptr<SimpleDirectory> make_simple_dir(const std::shared_ptr<FakeFileStream>& data,
                                                     const std::shared_ptr<FakeFileStream>& meta,
                                                     bool store_time,
                                                     TimeNowFn time_now = {})
    {
        const auto mode
            = meta->size() == 0 ? StreamOpenMode::kCreateNew : StreamOpenMode::kOpenExisting;
        return std::make_unique<SimpleDirectory>(Directory::DirNameComparison{binary_compare},
                                                 data,
                                                 meta,
                                                 StrongType<key_type, tMasterKey>(make_test_key()),
                                                 make_test_id(3),
                                                 StrongType<bool, tVerify>(true),
                                                 StrongType<unsigned, tBlockSize>(kBlockSize),
                                                 StrongType<unsigned, tIvSize>(kIvSize),
                                                 StrongType<unsigned, tMaxPaddingSize>(0),
                                                 StrongType<bool, tStoreTimeWithinFs>(store_time),
                                                 mode,
                                                 std::move(time_now));
    }

    TEST_CASE("FileBase rejects out-of-range block_size, iv_size, and max_padding_size")
    {
        auto data = std::make_shared<FakeFileStream>();
        auto meta = std::make_shared<FakeFileStream>();

        for (unsigned bad_iv : {0u, 1u, 11u, 33u})
        {
            CAPTURE(bad_iv);
            CHECK_THROWS_AS(RegularFile(data,
                                        meta,
                                        StrongType<key_type, tMasterKey>(make_test_key()),
                                        make_test_id(),
                                        StrongType<bool, tVerify>(true),
                                        StrongType<unsigned, tBlockSize>(kBlockSize),
                                        StrongType<unsigned, tIvSize>(bad_iv),
                                        StrongType<unsigned, tMaxPaddingSize>(0),
                                        StrongType<bool, tStoreTimeWithinFs>(false),
                                        StreamOpenMode::kCreateNew),
                            InvalidArgumentException);
        }

        for (unsigned bad_block : {0u, 31u, kMaxBlockSize + 1})
        {
            CAPTURE(bad_block);
            CHECK_THROWS_AS(RegularFile(data,
                                        meta,
                                        StrongType<key_type, tMasterKey>(make_test_key()),
                                        make_test_id(),
                                        StrongType<bool, tVerify>(true),
                                        StrongType<unsigned, tBlockSize>(bad_block),
                                        StrongType<unsigned, tIvSize>(kIvSize),
                                        StrongType<unsigned, tMaxPaddingSize>(0),
                                        StrongType<bool, tStoreTimeWithinFs>(false),
                                        StreamOpenMode::kCreateNew),
                            InvalidArgumentException);
        }

        for (unsigned bad_pad : {kMaxPaddingSize + 1, std::numeric_limits<uint32_t>::max()})
        {
            CAPTURE(bad_pad);
            CHECK_THROWS_AS(RegularFile(data,
                                        meta,
                                        StrongType<key_type, tMasterKey>(make_test_key()),
                                        make_test_id(),
                                        StrongType<bool, tVerify>(true),
                                        StrongType<unsigned, tBlockSize>(kBlockSize),
                                        StrongType<unsigned, tIvSize>(kIvSize),
                                        StrongType<unsigned, tMaxPaddingSize>(bad_pad),
                                        StrongType<bool, tStoreTimeWithinFs>(false),
                                        StreamOpenMode::kCreateNew),
                            InvalidArgumentException);
        }
    }

    TEST_CASE("FileBase store_time header sizes, stat, and flush persistence")
    {
        SUBCASE("store_time=true uses 80-byte extended header and persists timestamps")
        {
            auto data = std::make_shared<FakeFileStream>();
            auto meta = std::make_shared<FakeFileStream>();
            FakeClock clock{{1700000000, 420000000}};
            const id_type id = make_test_id(7);

            {
                auto file = make_regular_file(data, meta, true, clock.fn(), true, id);
                FileLockGuard lg(*file);
                file->initialize_empty(S_IFREG | 0640, 1001, 2002);

                CHECK(file->get_mode() == (S_IFREG | 0640));
                CHECK(file->get_uid() == 1001);
                CHECK(file->get_gid() == 2002);
                CHECK(file->get_nlink() == 1);
                CHECK(timespec_eq(file->get_atime(), clock.now));
                CHECK(timespec_eq(file->get_mtime(), clock.now));
                CHECK(timespec_eq(file->get_ctime(), clock.now));
                CHECK(timespec_eq(file->get_birthtime(), clock.now));

                fuse_stat st{};
                file->stat(&st);
                CHECK(st.st_ino == to_inode_number(id));
                CHECK(st.st_mode == (S_IFREG | 0640));
                CHECK(st.st_uid == 1001);
                CHECK(st.st_gid == 2002);
                CHECK(st.st_nlink == 1);
                CHECK(timespec_eq(get_atim(st), clock.now));
                CHECK(timespec_eq(get_mtim(st), clock.now));
                CHECK(timespec_eq(get_ctim(st), clock.now));
                if (auto bt = get_birthtim(st))
                {
                    CHECK(timespec_eq(*bt, clock.now));
                }

                file->flush();
                CHECK_FALSE(file->is_dirty());
            }

            // 32B HMAC + 12B IV + 16B MAC + 80B extended header
            CHECK(meta->size() == 32 + kIvSize + kMacSize + 80);

            auto reopened = make_regular_file(data, meta, true, clock.fn(), true, id);
            FileLockGuard lg(*reopened);
            CHECK(reopened->get_mode() == (S_IFREG | 0640));
            CHECK(reopened->get_uid() == 1001);
            CHECK(reopened->get_gid() == 2002);
            CHECK(reopened->get_nlink() == 1);
            CHECK(timespec_eq(reopened->get_atime(), clock.now));
            CHECK(timespec_eq(reopened->get_mtime(), clock.now));
            CHECK(timespec_eq(reopened->get_ctime(), clock.now));
            CHECK(timespec_eq(reopened->get_birthtime(), clock.now));
        }

        SUBCASE("store_time=false uses 32-byte header and delegates utimens")
        {
            auto data = std::make_shared<FakeFileStream>();
            auto meta = std::make_shared<FakeFileStream>();
            FakeClock clock{{1700000000, 111}};

            {
                auto file = make_regular_file(data, meta, false, clock.fn());
                FileLockGuard lg(*file);
                file->initialize_empty(S_IFREG | 0600, 500, 600);
                CHECK(clock.calls == 0);
                CHECK(timespec_eq(file->get_atime(), fuse_timespec{0, 0}));
                CHECK(timespec_eq(file->get_mtime(), fuse_timespec{0, 0}));
                CHECK(timespec_eq(file->get_ctime(), fuse_timespec{0, 0}));
                CHECK(timespec_eq(file->get_birthtime(), fuse_timespec{0, 0}));

                file->utimens(nullptr);
                CHECK(data->utimens_calls() == 1);
                CHECK(data->last_utimens_was_null());

                fuse_timespec ts[2] = {{123, 456}, {789, 1011}};
                file->utimens(ts);
                CHECK(data->utimens_calls() == 2);
                CHECK_FALSE(data->last_utimens_was_null());
                CHECK(timespec_eq(data->last_utimens_atime(), ts[0]));
                CHECK(timespec_eq(data->last_utimens_mtime(), ts[1]));

                file->flush();
            }

            // 32B HMAC + 12B IV + 16B MAC + 32B standard header
            CHECK(meta->size() == 32 + kIvSize + kMacSize + 32);

            auto reopened = make_regular_file(data, meta, false, clock.fn());
            FileLockGuard lg(*reopened);
            CHECK(reopened->get_mode() == (S_IFREG | 0600));
            CHECK(reopened->get_uid() == 500);
            CHECK(reopened->get_gid() == 600);
            CHECK(reopened->get_nlink() == 1);
        }
    }

    TEST_CASE("FileBase::utimens deterministic clock and UTIME_NOW/UTIME_OMIT handling")
    {
        auto data = std::make_shared<FakeFileStream>();
        auto meta = std::make_shared<FakeFileStream>();
        const fuse_timespec t_init{1000, 10};
        FakeClock clock{t_init};

        auto file = make_regular_file(data, meta, true, clock.fn());
        {
            FileLockGuard lg(*file);
            file->initialize_empty(S_IFREG | 0644, 0, 0);
            file->flush();
        }

        SUBCASE("ts == nullptr sets atime, mtime, ctime to current_time and preserves birthtime")
        {
            FileLockGuard lg(*file);
            clock.now = {2000, 555};
            file->utimens(nullptr);

            CHECK(timespec_eq(file->get_atime(), {2000, 555}));
            CHECK(timespec_eq(file->get_mtime(), {2000, 555}));
            CHECK(timespec_eq(file->get_ctime(), {2000, 555}));
            CHECK(timespec_eq(file->get_birthtime(), t_init));
            CHECK(file->is_dirty());
        }

        SUBCASE("explicit ts[2] sets atime and mtime to ts and ctime to current_time")
        {
            FileLockGuard lg(*file);
            clock.now = {3000, 777};
            const fuse_timespec ts[2] = {{1500, 11}, {2500, 22}};
            file->utimens(ts);

            CHECK(timespec_eq(file->get_atime(), {1500, 11}));
            CHECK(timespec_eq(file->get_mtime(), {2500, 22}));
            CHECK(timespec_eq(file->get_ctime(), {3000, 777}));
            CHECK(timespec_eq(file->get_birthtime(), t_init));
        }

#if defined(UTIME_NOW) && defined(UTIME_OMIT)
        SUBCASE("UTIME_NOW and UTIME_OMIT are handled selectively per field")
        {
            {
                FileLockGuard lg(*file);
                clock.now = {4000, 100};
                const fuse_timespec base_ts[2] = {{1100, 1}, {1200, 2}};
                file->utimens(base_ts);

                // atime = UTIME_NOW, mtime = explicit
                clock.now = {4100, 200};
                const fuse_timespec ts1[2] = {{0, UTIME_NOW}, {1300, 3}};
                file->utimens(ts1);
                CHECK(timespec_eq(file->get_atime(), {4100, 200}));
                CHECK(timespec_eq(file->get_mtime(), {1300, 3}));
                CHECK(timespec_eq(file->get_ctime(), {4100, 200}));

                // atime = explicit, mtime = UTIME_OMIT
                clock.now = {4200, 300};
                const fuse_timespec ts2[2] = {{1400, 4}, {0, UTIME_OMIT}};
                file->utimens(ts2);
                CHECK(timespec_eq(file->get_atime(), {1400, 4}));
                CHECK(timespec_eq(file->get_mtime(), {1300, 3}));
                CHECK(timespec_eq(file->get_ctime(), {4200, 300}));

                // atime = UTIME_OMIT, mtime = UTIME_NOW
                clock.now = {4300, 400};
                const fuse_timespec ts3[2] = {{0, UTIME_OMIT}, {0, UTIME_NOW}};
                file->utimens(ts3);
                CHECK(timespec_eq(file->get_atime(), {1400, 4}));
                CHECK(timespec_eq(file->get_mtime(), {4300, 400}));
                CHECK(timespec_eq(file->get_ctime(), {4300, 400}));

                // Both UTIME_OMIT are a POSIX no-op: preserve atime, mtime, ctime, and clean state
                file->flush();
                CHECK_FALSE(file->is_dirty());
                const int calls_before_omit = clock.calls;
                clock.now = {4400, 500};
                const fuse_timespec ts4[2] = {{0, UTIME_OMIT}, {0, UTIME_OMIT}};
                file->utimens(ts4);
                CHECK(timespec_eq(file->get_atime(), {1400, 4}));
                CHECK(timespec_eq(file->get_mtime(), {4300, 400}));
                CHECK(timespec_eq(file->get_ctime(), {4300, 400}));
                CHECK_FALSE(file->is_dirty());
                CHECK(clock.calls == calls_before_omit);
            }

            auto reopened = make_regular_file(data, meta, true, clock.fn());
            FileLockGuard lg(*reopened);
            CHECK(timespec_eq(reopened->get_atime(), {1400, 4}));
            CHECK(timespec_eq(reopened->get_mtime(), {4300, 400}));
            CHECK(timespec_eq(reopened->get_ctime(), {4300, 400}));
        }
#endif
    }

    TEST_CASE("FileBase temporal transitions, backward clock jump, and setter exception safety")
    {
        SUBCASE("update_atime_helper relatime semantics and RegularFile/Symlink accessors")
        {
            auto data = std::make_shared<FakeFileStream>();
            auto meta = std::make_shared<FakeFileStream>();
            FakeClock clock{{1000, 0}};

            auto file = make_regular_file(data, meta, true, clock.fn());
            FileLockGuard lg(*file);
            file->initialize_empty(S_IFREG | 0644, 0, 0);
            file->flush();
            CHECK_FALSE(file->is_dirty());

            // atime == mtime == ctime (1000): update_atime_helper is a no-op
            clock.now = {2000, 1};
            const int calls_before_noop = clock.calls;
            file->update_atime_helper();
            CHECK(clock.calls == calls_before_noop);
            CHECK_FALSE(file->is_dirty());
            CHECK(timespec_eq(file->get_atime(), {1000, 0}));

            // Make mtime newer than atime via write()
            clock.now = {2000, 50};
            const char payload[] = "hello";
            file->write(payload, 0, 5);
            CHECK(timespec_eq(file->get_mtime(), {2000, 50}));
            CHECK(timespec_eq(file->get_ctime(), {2000, 50}));
            CHECK(timespec_eq(file->get_atime(), {1000, 0}));
            file->flush();

            // Now atime < mtime -> read() triggers update_atime_helper()
            clock.now = {2500, 60};
            char out[5]{};
            CHECK(file->read(out, 0, 5) == 5);
            CHECK(std::string_view(out, 5) == "hello");
            CHECK(timespec_eq(file->get_atime(), {2500, 60}));
            CHECK(file->is_dirty());
            file->flush();

            // Now atime (2500) > mtime (2000) and ctime (2000) -> read() is a no-op on atime
            clock.now = {3000, 70};
            CHECK(file->read(out, 0, 5) == 5);
            CHECK(timespec_eq(file->get_atime(), {2500, 60}));
            CHECK_FALSE(file->is_dirty());

            // atime < ctime (with atime >= mtime) -> update_atime_helper updates atime
            clock.now = {2800, 80};
            file->set_mode(S_IFREG | 0600);
            CHECK(timespec_eq(file->get_ctime(), {2800, 80}));
            file->flush();

            clock.now = {2900, 90};
            file->update_atime_helper();
            CHECK(timespec_eq(file->get_atime(), {2900, 90}));
            CHECK(file->is_dirty());
        }

        SUBCASE("Backward clock jump persists cleanly")
        {
            auto data = std::make_shared<FakeFileStream>();
            auto meta = std::make_shared<FakeFileStream>();
            FakeClock clock{{5000, 900}};

            {
                auto file = make_regular_file(data, meta, true, clock.fn());
                FileLockGuard lg(*file);
                file->initialize_empty(S_IFREG | 0644, 0, 0);

                clock.now = {1200, 333};
                file->truncate(10);
                CHECK(timespec_eq(file->get_mtime(), {1200, 333}));
                CHECK(timespec_eq(file->get_ctime(), {1200, 333}));
                CHECK(timespec_eq(file->get_birthtime(), {5000, 900}));
                file->flush();
            }

            auto reopened = make_regular_file(data, meta, true, clock.fn());
            FileLockGuard lg(*reopened);
            CHECK(timespec_eq(reopened->get_mtime(), {1200, 333}));
            CHECK(timespec_eq(reopened->get_ctime(), {1200, 333}));
            CHECK(timespec_eq(reopened->get_birthtime(), {5000, 900}));
        }

        SUBCASE("Symlink updates mtime on set and atime on get")
        {
            auto data = std::make_shared<FakeFileStream>();
            auto meta = std::make_shared<FakeFileStream>();
            FakeClock clock{{1000, 0}};

            auto sym = make_symlink(data, meta, true, clock.fn());
            FileLockGuard lg(*sym);
            sym->initialize_empty(S_IFLNK | 0777, 0, 0);

            clock.now = {1500, 5};
            sym->set("target/path");
            CHECK(timespec_eq(sym->get_mtime(), {1500, 5}));
            CHECK(timespec_eq(sym->get_ctime(), {1500, 5}));

            clock.now = {1600, 6};
            CHECK(sym->get() == "target/path");
            CHECK(timespec_eq(sym->get_atime(), {1600, 6}));
        }

        SUBCASE("set_mode/set_uid/set_gid/set_nlink no-op when unchanged and strong exception "
                "guarantee on throw")
        {
            auto data = std::make_shared<FakeFileStream>();
            auto meta = std::make_shared<FakeFileStream>();
            FakeClock clock{{1000, 0}};

            auto file = make_regular_file(data, meta, true, clock.fn());
            FileLockGuard lg(*file);
            file->initialize_empty(S_IFREG | 0644, 10, 20);
            file->flush();
            CHECK_FALSE(file->is_dirty());

            // Unchanged values are no-ops
            const int calls_before = clock.calls;
            file->set_mode(S_IFREG | 0644);
            file->set_uid(10);
            file->set_gid(20);
            file->set_nlink(1);
            CHECK(clock.calls == calls_before);
            CHECK_FALSE(file->is_dirty());

            // Changed values update ctime and m_dirty
            clock.now = {2000, 1};
            file->set_mode(S_IFREG | 0600);
            CHECK(file->get_mode() == (S_IFREG | 0600));
            CHECK(timespec_eq(file->get_ctime(), {2000, 1}));
            CHECK(file->is_dirty());
            file->flush();

            clock.now = {2100, 2};
            file->set_uid(11);
            CHECK(file->get_uid() == 11);
            CHECK(timespec_eq(file->get_ctime(), {2100, 2}));
            file->flush();

            clock.now = {2200, 3};
            file->set_gid(21);
            CHECK(file->get_gid() == 21);
            CHECK(timespec_eq(file->get_ctime(), {2200, 3}));
            file->flush();

            clock.now = {2300, 4};
            file->set_nlink(2);
            CHECK(file->get_nlink() == 2);
            CHECK(timespec_eq(file->get_ctime(), {2300, 4}));
            file->flush();
            CHECK_FALSE(file->is_dirty());

            // Throwing clock leaves fields, ctime, and m_dirty untouched
            clock.should_throw = true;
            CHECK_THROWS_AS(file->set_mode(S_IFREG | 0755), std::runtime_error);
            CHECK(file->get_mode() == (S_IFREG | 0600));
            CHECK_FALSE(file->is_dirty());

            CHECK_THROWS_AS(file->set_uid(99), std::runtime_error);
            CHECK(file->get_uid() == 11);
            CHECK_FALSE(file->is_dirty());

            CHECK_THROWS_AS(file->set_gid(88), std::runtime_error);
            CHECK(file->get_gid() == 21);
            CHECK_FALSE(file->is_dirty());

            CHECK_THROWS_AS(file->set_nlink(7), std::runtime_error);
            CHECK(file->get_nlink() == 2);
            CHECK_FALSE(file->is_dirty());
            CHECK(timespec_eq(file->get_ctime(), {2300, 4}));
        }
    }

    TEST_CASE("FileBase::cast_as validates types and mode consistency")
    {
        auto reg = make_regular_file(
            std::make_shared<FakeFileStream>(), std::make_shared<FakeFileStream>(), false);
        auto dir = make_simple_dir(
            std::make_shared<FakeFileStream>(), std::make_shared<FakeFileStream>(), false);
        auto sym = make_symlink(
            std::make_shared<FakeFileStream>(), std::make_shared<FakeFileStream>(), false);

        {
            FileLockGuard lg(*reg);
            reg->initialize_empty(S_IFREG | 0644, 0, 0);
            CHECK(reg->cast_as<RegularFile>() == reg.get());
            CHECK_THROWS_AS(reg->cast_as<Directory>(), InvalidCastException);
            CHECK_THROWS_AS(reg->cast_as<Symlink>(), InvalidCastException);

            // Corrupt mode to mismatch RegularFile::class_type()
            reg->set_mode(S_IFDIR | 0755);
            CHECK_THROWS_AS(reg->cast_as<RegularFile>(), FileTypeInconsistencyException);
            reg->set_mode(S_IFREG | 0644);
            reg->flush();
        }
        {
            FileLockGuard lg(*dir);
            dir->initialize_empty(S_IFDIR | 0755, 0, 0);
            CHECK(dir->cast_as<Directory>() == dir.get());
            CHECK_THROWS_AS(dir->cast_as<RegularFile>(), InvalidCastException);
            CHECK_THROWS_AS(dir->cast_as<Symlink>(), InvalidCastException);
            dir->flush();
        }
        {
            FileLockGuard lg(*sym);
            sym->initialize_empty(S_IFLNK | 0777, 0, 0);
            CHECK(sym->cast_as<Symlink>() == sym.get());
            CHECK_THROWS_AS(sym->cast_as<RegularFile>(), InvalidCastException);
            CHECK_THROWS_AS(sym->cast_as<Directory>(), InvalidCastException);
            sym->flush();
        }
        {
            FileBase base(std::make_shared<FakeFileStream>(),
                          std::make_shared<FakeFileStream>(),
                          StrongType<key_type, tMasterKey>(make_test_key()),
                          make_test_id(4),
                          StrongType<bool, tVerify>(true),
                          StrongType<unsigned, tBlockSize>(kBlockSize),
                          StrongType<unsigned, tIvSize>(kIvSize),
                          StrongType<unsigned, tMaxPaddingSize>(0),
                          StrongType<bool, tStoreTimeWithinFs>(false),
                          StreamOpenMode::kCreateNew);
            FileLockGuard lg(base);
            base.initialize_empty(S_IFREG | 0644, 0, 0);
            CHECK_THROWS_AS(base.cast_as<RegularFile>(), InvalidCastException);
            base.flush();
        }
    }

    TEST_CASE("FileBase encrypted xattr round-trip, listing, removal, and tamper detection")
    {
        auto data = std::make_shared<FakeFileStream>();
        auto meta = std::make_shared<FakeFileStream>();

        {
            auto file = make_regular_file(data, meta, false);
            FileLockGuard lg(*file);
            file->initialize_empty(S_IFREG | 0644, 0, 0);

            // Null pointer validation
            CHECK_VFS_ERROR(file->getxattr(nullptr, nullptr, 0), EFAULT);
            CHECK_VFS_ERROR(file->setxattr(nullptr, "v", 1, 0), EFAULT);
            CHECK_VFS_ERROR(file->setxattr("user.a", nullptr, 1, 0), EFAULT);

            // Binary payload with embedded NUL bytes + empty payload
            const std::string val1("abc\0def\xFF", 8);
            const std::string val2;
            file->setxattr("user.bin", val1.data(), val1.size(), 0);
            file->setxattr("user.empty", "", val2.size(), 0);

            // Size query (value == nullptr AND value != nullptr with size == 0)
            CHECK(file->getxattr("user.bin", nullptr, 0) == static_cast<ssize_t>(val1.size()));
            CHECK(file->getxattr("user.empty", nullptr, 0) == 0);
            char sentinel[4] = {'A', 'B', 'C', 'D'};
            CHECK(file->getxattr("user.bin", sentinel, 0) == static_cast<ssize_t>(val1.size()));
            CHECK(std::string_view(sentinel, sizeof(sentinel)) == "ABCD");

            // Undersized non-zero buffer throws ERANGE
            char small_buf[2]{};
            CHECK_VFS_ERROR(file->getxattr("user.bin", small_buf, sizeof(small_buf)), ERANGE);

            // Negative return from underlying stream is returned unchanged without ERANGE
            char probe_buf[8]{};
            data->set_getxattr_override(-ENOENT);
            CHECK(file->getxattr("user.bin", probe_buf, sizeof(probe_buf)) == -ENOENT);
            // Underlying stream returning true_size > size is rejected with ERANGE before
            // decryption
            data->set_getxattr_override(static_cast<ssize_t>(sizeof(probe_buf) + 1));
            CHECK_VFS_ERROR(file->getxattr("user.bin", probe_buf, sizeof(probe_buf)), ERANGE);
            data->set_getxattr_override(std::nullopt);

            std::string out1(val1.size(), '\0');
            CHECK(file->getxattr("user.bin", out1.data(), out1.size())
                  == static_cast<ssize_t>(val1.size()));
            CHECK(out1 == val1);

            char out2[1]{};
            CHECK(file->getxattr("user.empty", out2, sizeof(out2)) == 0);

            // Inject a foreign/invalid xattr directly on data_stream; listxattr should ignore it
            const char foreign[] = "raw";
            data->setxattr("security.foreign", const_cast<char*>(foreign), sizeof(foreign) - 1, 0);

            ssize_t list_sz = file->listxattr(nullptr, 0);
            REQUIRE(list_sz > 0);
            std::string list_buf(static_cast<size_t>(list_sz), '\0');
            CHECK(file->listxattr(list_buf.data(), list_buf.size()) == list_sz);

            std::vector<std::string> names;
            for (size_t pos = 0; pos < list_buf.size();)
            {
                std::string name(list_buf.data() + pos);
                pos += name.size() + 1;
                names.push_back(std::move(name));
            }
            std::sort(names.begin(), names.end());
            CHECK(names == std::vector<std::string>{"user.bin", "user.empty"});

            // Remove user.empty (and reject null xattr name)
            CHECK_VFS_ERROR(file->removexattr(nullptr), EFAULT);
            file->removexattr("user.empty");
            CHECK_VFS_ERROR(file->getxattr("user.empty", nullptr, 0), ENOENT);
            file->flush();
        }

        // Tamper detection on "user.bin"
        REQUIRE(meta->raw_xattrs().size() == 1);
        const std::string encrypted_key = meta->raw_xattrs().begin()->first;
        REQUIRE(data->raw_xattrs().count(encrypted_key) == 1);
        const std::string orig_cipher = data->raw_xattrs().at(encrypted_key);
        const std::string orig_meta = meta->raw_xattrs().at(encrypted_key);

        SUBCASE("flipped ciphertext byte throws XattrVerificationException when verify=true")
        {
            data->raw_xattrs().at(encrypted_key)[0] ^= 0x01;
            auto file = make_regular_file(data, meta, false, {}, true);
            FileLockGuard lg(*file);
            std::string out(orig_cipher.size(), '\0');
            CHECK_THROWS_AS(file->getxattr("user.bin", out.data(), out.size()),
                            XattrVerificationException);

            // With verify=false, verification failure does not throw
            auto unverified = make_regular_file(data, meta, false, {}, false);
            FileLockGuard ulg(*unverified);
            CHECK(unverified->getxattr("user.bin", out.data(), out.size())
                  == static_cast<ssize_t>(orig_cipher.size()));
            data->raw_xattrs().at(encrypted_key) = orig_cipher;
        }

        SUBCASE("flipped MAC byte in meta_stream throws XattrVerificationException")
        {
            meta->raw_xattrs().at(encrypted_key).back() ^= 0x80;
            auto file = make_regular_file(data, meta, false, {}, true);
            FileLockGuard lg(*file);
            std::string out(orig_cipher.size(), '\0');
            CHECK_THROWS_AS(file->getxattr("user.bin", out.data(), out.size()),
                            XattrVerificationException);
            meta->raw_xattrs().at(encrypted_key) = orig_meta;
        }

        SUBCASE("truncated ciphertext throws XattrVerificationException")
        {
            data->raw_xattrs().at(encrypted_key).pop_back();
            auto file = make_regular_file(data, meta, false, {}, true);
            FileLockGuard lg(*file);
            std::string out(orig_cipher.size(), '\0');
            CHECK_THROWS_AS(file->getxattr("user.bin", out.data(), out.size()),
                            XattrVerificationException);
            data->raw_xattrs().at(encrypted_key) = orig_cipher;
        }

        SUBCASE("truncated meta_stream xattr throws VFSException(EIO)")
        {
            meta->raw_xattrs().at(encrypted_key).resize(16);
            auto file = make_regular_file(data, meta, false, {}, true);
            FileLockGuard lg(*file);
            std::string out(orig_cipher.size(), '\0');
            CHECK_VFS_ERROR(file->getxattr("user.bin", out.data(), out.size()), EIO);
            meta->raw_xattrs().at(encrypted_key) = orig_meta;
        }
    }

    TEST_CASE("SimpleDirectory operations, persistence, and corrupted stream handling")
    {
        auto data = std::make_shared<FakeFileStream>();
        auto meta = std::make_shared<FakeFileStream>();
        const id_type id1 = make_test_id(10);
        const id_type id2 = make_test_id(20);
        const std::string max_name(Directory::MAX_FILENAME_LENGTH, 'a');
        const std::string too_long_name(Directory::MAX_FILENAME_LENGTH + 1, 'b');

        {
            auto dir = make_simple_dir(data, meta, false);
            FileLockGuard lg(*dir);
            dir->initialize_empty(S_IFDIR | 0755, 0, 0);
            CHECK(dir->empty());

            CHECK(dir->add_entry("alpha", id1, RegularFile::class_type()));
            CHECK_FALSE(dir->empty());
            // Duplicate entry rejected and does not overwrite
            CHECK_FALSE(dir->add_entry("alpha", id2, Directory::class_type()));

            id_type got_id{};
            int got_type = 0;
            REQUIRE(dir->get_entry("alpha", got_id, got_type) == "alpha");
            CHECK(got_id == id1);
            CHECK(got_type == RegularFile::class_type());
            CHECK_FALSE(dir->get_entry("missing", got_id, got_type).has_value());

            CHECK(dir->add_entry(max_name, id2, Directory::class_type()));
            CHECK_VFS_ERROR(dir->add_entry(too_long_name, id2, RegularFile::class_type()),
                            ENAMETOOLONG);

            std::vector<std::string> seen;
            dir->iterate_over_entries([&](const std::string& name, const id_type&, int)
                                      { seen.push_back(name); });
            CHECK(seen.size() == 2);

            CHECK(dir->remove_entry("alpha", got_id, got_type));
            CHECK(got_id == id1);
            CHECK(got_type == RegularFile::class_type());
            CHECK_FALSE(dir->remove_entry("alpha", got_id, got_type));

            dir->flush();
        }

        // Verify persistence across reopen and that read-only access does not dirty or rewrite
        {
            data->reset_io_counts();
            meta->reset_io_counts();
            {
                auto reopened = make_simple_dir(data, meta, false);
                FileLockGuard lg(*reopened);
                id_type got_id{};
                int got_type = 0;
                CHECK_FALSE(reopened->get_entry("alpha", got_id, got_type).has_value());
                REQUIRE(reopened->get_entry(max_name, got_id, got_type) == max_name);
                CHECK(got_id == id2);
                CHECK(got_type == Directory::class_type());
                CHECK_FALSE(reopened->is_dirty());
                reopened->flush();
            }
            CHECK(data->write_calls() == 0);
            CHECK(data->resize_calls() == 0);
            CHECK(meta->write_calls() == 0);
            CHECK(meta->resize_calls() == 0);
        }

        // Corrupt the underlying stream: write a non-null-terminated 256-byte filename record +
        // trailing truncated record (< 292 bytes).
        {
            auto corrupt_data = std::make_shared<FakeFileStream>();
            auto corrupt_meta = std::make_shared<FakeFileStream>();
            {
                auto d = make_simple_dir(corrupt_data, corrupt_meta, false);
                FileLockGuard lg(*d);
                d->initialize_empty(S_IFDIR | 0755, 0, 0);
                CHECK(d->add_entry("ok", id1, RegularFile::class_type()));
                d->flush();
            }

            constexpr size_t kRecordSize = Directory::MAX_FILENAME_LENGTH + 1 + ID_LENGTH + 4;
            std::vector<byte> raw(kRecordSize + 17, 'Z');
            memcpy(raw.data() + Directory::MAX_FILENAME_LENGTH + 1, id2.data(), ID_LENGTH);
            to_little_endian(static_cast<uint32_t>(Symlink::class_type()),
                             raw.data() + kRecordSize - sizeof(uint32_t));

            // Write raw un-NUL-terminated record + 17-byte partial record directly through
            // RegularFile::write on the same data/meta streams (since SimpleDirectory uses the
            // same underlying AESGCMCryptStream).
            {
                auto writer = make_regular_file(
                    corrupt_data, corrupt_meta, false, {}, true, make_test_id(3));
                FileLockGuard lg(*writer);
                writer->write(raw.data(), 0, raw.size());
                writer->flush();
            }

            auto recovered = make_simple_dir(corrupt_data, corrupt_meta, false);
            FileLockGuard lg(*recovered);
            id_type got_id{};
            int got_type = 0;
            const std::string expected_clamped(Directory::MAX_FILENAME_LENGTH, 'Z');
            REQUIRE(recovered->get_entry(expected_clamped, got_id, got_type) == expected_clamped);
            CHECK(got_id == id2);
            CHECK(got_type == Symlink::class_type());
            // Trigger m_dirty=false before ~SimpleDirectory
            CHECK(recovered->remove_entry(expected_clamped, got_id, got_type));
            CHECK(recovered->empty());
            recovered->flush();
        }
    }

    TEST_CASE("SpinFileLockGuard and DoubleFileLockGuard concurrency")
    {
        auto f1 = make_regular_file(
            std::make_shared<FakeFileStream>(), std::make_shared<FakeFileStream>(), false);
        auto f2 = make_regular_file(
            std::make_shared<FakeFileStream>(), std::make_shared<FakeFileStream>(), false);
        {
            DoubleFileLockGuard lg(*f1, *f2);
            f1->initialize_empty(S_IFREG | 0644, 0, 0);
            f2->initialize_empty(S_IFREG | 0644, 0, 0);
        }

        SUBCASE("DoubleFileLockGuard on same file does not self-deadlock")
        {
            DoubleFileLockGuard lg(*f1, *f1);
            CHECK(f1->get_mode() == (S_IFREG | 0644));
        }

        SUBCASE("SpinFileLockGuard provides mutual exclusion across threads")
        {
            int shared_counter = 0;
            std::atomic<int> active{0};
            std::atomic<int> overlap_detected{0};
            std::vector<std::thread> threads;
            for (int t = 0; t < 4; ++t)
            {
                threads.emplace_back(
                    [&]
                    {
                        for (int i = 0; i < 100; ++i)
                        {
                            SpinFileLockGuard lg(*f1);
                            if (active.fetch_add(1) != 0)
                            {
                                overlap_detected.fetch_add(1);
                            }
                            ++shared_counter;
                            active.fetch_sub(1);
                        }
                    });
            }
            for (auto& th : threads)
                th.join();
            CHECK(overlap_detected.load() == 0);
            CHECK(shared_counter == 400);
        }

        SUBCASE("DoubleFileLockGuard in opposing orders is deadlock-free")
        {
            int a = 0;
            int b = 0;
            std::thread t1(
                [&]
                {
                    for (int i = 0; i < 250; ++i)
                    {
                        DoubleFileLockGuard lg(*f1, *f2);
                        ++a;
                        ++b;
                    }
                });
            std::thread t2(
                [&]
                {
                    for (int i = 0; i < 250; ++i)
                    {
                        DoubleFileLockGuard lg(*f2, *f1);
                        ++a;
                        ++b;
                    }
                });
            t1.join();
            t2.join();
            CHECK(a == 500);
            CHECK(b == 500);
        }
    }

    TEST_CASE("TripleFileLockGuard aliasing and multi-threaded concurrency")
    {
        auto f1 = make_regular_file(
            std::make_shared<FakeFileStream>(), std::make_shared<FakeFileStream>(), false);
        auto f2 = make_regular_file(
            std::make_shared<FakeFileStream>(), std::make_shared<FakeFileStream>(), false);
        auto f3 = make_regular_file(
            std::make_shared<FakeFileStream>(), std::make_shared<FakeFileStream>(), false);
        {
            TripleFileLockGuard lg(*f1, *f2, *f3);
            f1->initialize_empty(S_IFREG | 0644, 0, 0);
            f2->initialize_empty(S_IFREG | 0644, 0, 0);
            f3->initialize_empty(S_IFREG | 0644, 0, 0);
        }

        SUBCASE("Aliasing permutations do not self-deadlock")
        {
            {
                TripleFileLockGuard lg(*f1, *f1, *f1);
                CHECK(f1->get_mode() == (S_IFREG | 0644));
            }
            {
                TripleFileLockGuard lg(*f1, *f1, *f2);
                CHECK(f1->get_mode() == (S_IFREG | 0644));
                CHECK(f2->get_mode() == (S_IFREG | 0644));
            }
            {
                TripleFileLockGuard lg(*f1, *f2, *f1);
                CHECK(f1->get_mode() == (S_IFREG | 0644));
                CHECK(f2->get_mode() == (S_IFREG | 0644));
            }
            {
                TripleFileLockGuard lg(*f2, *f1, *f1);
                CHECK(f1->get_mode() == (S_IFREG | 0644));
                CHECK(f2->get_mode() == (S_IFREG | 0644));
            }
            {
                TripleFileLockGuard lg(*f2, *f2, *f1);
                CHECK(f1->get_mode() == (S_IFREG | 0644));
                CHECK(f2->get_mode() == (S_IFREG | 0644));
            }
        }

        SUBCASE("TripleFileLockGuard in all 6 opposing orders is deadlock-free and exclusive")
        {
            constexpr int kIters = 200;
            int a = 0;
            int b = 0;
            int c = 0;
            std::atomic<int> active{0};
            std::atomic<int> overlap{0};

            auto run_triple = [&](FileBase& x, FileBase& y, FileBase& z)
            {
                for (int i = 0; i < kIters; ++i)
                {
                    TripleFileLockGuard lg(x, y, z);
                    if (active.fetch_add(1) != 0)
                    {
                        overlap.fetch_add(1);
                    }
                    ++a;
                    ++b;
                    ++c;
                    active.fetch_sub(1);
                }
            };

            std::vector<std::thread> threads;
            threads.emplace_back(run_triple, std::ref(*f1), std::ref(*f2), std::ref(*f3));
            threads.emplace_back(run_triple, std::ref(*f1), std::ref(*f3), std::ref(*f2));
            threads.emplace_back(run_triple, std::ref(*f2), std::ref(*f1), std::ref(*f3));
            threads.emplace_back(run_triple, std::ref(*f2), std::ref(*f3), std::ref(*f1));
            threads.emplace_back(run_triple, std::ref(*f3), std::ref(*f1), std::ref(*f2));
            threads.emplace_back(run_triple, std::ref(*f3), std::ref(*f2), std::ref(*f1));
            for (auto& th : threads)
                th.join();

            CHECK(overlap.load() == 0);
            CHECK(a == 6 * kIters);
            CHECK(b == 6 * kIters);
            CHECK(c == 6 * kIters);
        }

        SUBCASE("TripleFileLockGuard and DoubleFileLockGuard interleave without deadlock")
        {
            constexpr int kIters = 200;
            int c1 = 0;
            int c2 = 0;
            int c3 = 0;
            std::atomic<int> active1{0};
            std::atomic<int> active2{0};
            std::atomic<int> active3{0};
            std::atomic<int> overlap{0};

            std::thread t_triple1(
                [&]
                {
                    for (int i = 0; i < kIters; ++i)
                    {
                        TripleFileLockGuard lg(*f1, *f2, *f3);
                        if (active1.fetch_add(1) != 0 || active2.fetch_add(1) != 0
                            || active3.fetch_add(1) != 0)
                        {
                            overlap.fetch_add(1);
                        }
                        ++c1;
                        ++c2;
                        ++c3;
                        active3.fetch_sub(1);
                        active2.fetch_sub(1);
                        active1.fetch_sub(1);
                    }
                });
            std::thread t_triple2(
                [&]
                {
                    for (int i = 0; i < kIters; ++i)
                    {
                        TripleFileLockGuard lg(*f3, *f2, *f1);
                        if (active1.fetch_add(1) != 0 || active2.fetch_add(1) != 0
                            || active3.fetch_add(1) != 0)
                        {
                            overlap.fetch_add(1);
                        }
                        ++c1;
                        ++c2;
                        ++c3;
                        active3.fetch_sub(1);
                        active2.fetch_sub(1);
                        active1.fetch_sub(1);
                    }
                });
            std::thread t_double12(
                [&]
                {
                    for (int i = 0; i < kIters; ++i)
                    {
                        DoubleFileLockGuard lg(*f2, *f1);
                        if (active1.fetch_add(1) != 0 || active2.fetch_add(1) != 0)
                        {
                            overlap.fetch_add(1);
                        }
                        ++c1;
                        ++c2;
                        active2.fetch_sub(1);
                        active1.fetch_sub(1);
                    }
                });
            std::thread t_double23(
                [&]
                {
                    for (int i = 0; i < kIters; ++i)
                    {
                        DoubleFileLockGuard lg(*f3, *f2);
                        if (active2.fetch_add(1) != 0 || active3.fetch_add(1) != 0)
                        {
                            overlap.fetch_add(1);
                        }
                        ++c2;
                        ++c3;
                        active3.fetch_sub(1);
                        active2.fetch_sub(1);
                    }
                });
            std::thread t_double31(
                [&]
                {
                    for (int i = 0; i < kIters; ++i)
                    {
                        DoubleFileLockGuard lg(*f1, *f3);
                        if (active1.fetch_add(1) != 0 || active3.fetch_add(1) != 0)
                        {
                            overlap.fetch_add(1);
                        }
                        ++c1;
                        ++c3;
                        active3.fetch_sub(1);
                        active1.fetch_sub(1);
                    }
                });

            t_triple1.join();
            t_triple2.join();
            t_double12.join();
            t_double23.join();
            t_double31.join();

            CHECK(overlap.load() == 0);
            CHECK(c1 == 4 * kIters);
            CHECK(c2 == 4 * kIters);
            CHECK(c3 == 4 * kIters);
        }
    }
}    // namespace
}    // namespace securefs
