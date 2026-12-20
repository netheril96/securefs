#include "btree_dir.h"
#include "exceptions.h"
#include "file_table_v2.h"
#include "files.h"
#include "mystring.h"
#include "myutils.h"
#include "platform.h"
#include "test_common.h"

#include <absl/container/flat_hash_map.h>
#include <absl/strings/str_cat.h>
#include <absl/synchronization/mutex.h>
#include <doctest/doctest.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace securefs::full_format
{
namespace
{
    class MemoryFileStream final : public FileStream
    {
    private:
        std::vector<byte> data_;
        std::atomic<int> flush_calls_{0};

    public:
        length_type read(void* output, offset_type offset, length_type length) override
        {
            if (offset >= data_.size())
                return 0;
            auto avail
                = static_cast<length_type>(std::min<offset_type>(length, data_.size() - offset));
            if (avail > 0)
                memcpy(output, data_.data() + offset, avail);
            return avail;
        }

        void write(const void* input, offset_type offset, length_type length) override
        {
            if (length == 0)
                return;
            if (offset + length > data_.size())
                data_.resize(offset + length, 0);
            memcpy(data_.data() + offset, input, length);
        }

        length_type size() const override { return data_.size(); }

        void flush() override { flush_calls_.fetch_add(1, std::memory_order_relaxed); }

        void resize(length_type new_size) override { data_.resize(new_size, 0); }
        void fsync() override {}
        void utimens(const fuse_timespec[2]) override {}
        void fstat(fuse_stat* st) const override { memset(st, 0, sizeof(*st)); }
        void close() noexcept override {}
        void lock(bool) override {}
        void unlock() noexcept override {}
        length_type sequential_read(void*, length_type) override { return 0; }
        void sequential_write(const void*, length_type) override {}

        int flush_calls() const noexcept { return flush_calls_.load(std::memory_order_relaxed); }
        void reset_flush_calls() noexcept { flush_calls_.store(0, std::memory_order_relaxed); }
    };

    class FakeFileTableIO final : public FileTableIO
    {
    private:
        struct StoredPair
        {
            std::shared_ptr<MemoryFileStream> data;
            std::shared_ptr<MemoryFileStream> meta;
        };

        mutable absl::Mutex mu_;
        absl::flat_hash_map<id_type, StoredPair, id_hash> entries_ ABSL_GUARDED_BY(mu_);
        absl::flat_hash_map<id_type, int, id_hash> open_counts_ ABSL_GUARDED_BY(mu_);
        absl::flat_hash_map<id_type, int, id_hash> create_counts_ ABSL_GUARDED_BY(mu_);
        absl::flat_hash_map<id_type, int, id_hash> unlink_counts_ ABSL_GUARDED_BY(mu_);

    public:
        FileStreamPtrPair open(const id_type& id) override
        {
            absl::MutexLock lock(mu_);
            ++open_counts_[id];
            auto it = entries_.find(id);
            if (it == entries_.end())
            {
                throwVFSException(ENOENT);
            }
            return {it->second.data, it->second.meta};
        }

        FileStreamPtrPair create(const id_type& id) override
        {
            absl::MutexLock lock(mu_);
            ++create_counts_[id];
            if (entries_.contains(id))
            {
                throwVFSException(EEXIST);
            }
            StoredPair pair{std::make_shared<MemoryFileStream>(),
                            std::make_shared<MemoryFileStream>()};
            entries_.emplace(id, pair);
            return {pair.data, pair.meta};
        }

        void unlink(const id_type& id) noexcept override
        {
            absl::MutexLock lock(mu_);
            ++unlink_counts_[id];
            entries_.erase(id);
        }

        int open_count(const id_type& id) const
        {
            absl::MutexLock lock(mu_);
            auto it = open_counts_.find(id);
            return it == open_counts_.end() ? 0 : it->second;
        }

        int create_count(const id_type& id) const
        {
            absl::MutexLock lock(mu_);
            auto it = create_counts_.find(id);
            return it == create_counts_.end() ? 0 : it->second;
        }

        int unlink_count(const id_type& id) const
        {
            absl::MutexLock lock(mu_);
            auto it = unlink_counts_.find(id);
            return it == unlink_counts_.end() ? 0 : it->second;
        }

        std::shared_ptr<MemoryFileStream> data_stream(const id_type& id) const
        {
            absl::MutexLock lock(mu_);
            auto it = entries_.find(id);
            return it == entries_.end() ? nullptr : it->second.data;
        }
    };

    key_type make_test_key()
    {
        key_type key{};
        for (size_t i = 0; i < key.size(); ++i)
        {
            key.data()[i] = static_cast<byte>((i * 41 + 17) & 0xFF);
        }
        return key;
    }

    struct FileTableFixture
    {
        std::shared_ptr<FakeFileTableIO> io = std::make_shared<FakeFileTableIO>();
        key_type key = make_test_key();

        std::unique_ptr<FileTable> make_table()
        {
            auto master_key = StrongType<key_type, tMasterKey>(key);
            auto verify = StrongType<bool, tVerify>(true);
            auto block_size = StrongType<unsigned, tBlockSize>(4096);
            auto iv_size = StrongType<unsigned, tIvSize>(12);
            auto max_padding = StrongType<unsigned, tMaxPaddingSize>(0);
            auto store_time = StrongType<bool, tStoreTimeWithinFs>(false);
            Directory::DirNameComparison cmp{binary_compare};

            auto reg_factory =
                [=](std::shared_ptr<FileStream> d, std::shared_ptr<FileStream> m, const id_type& id)
            {
                return std::make_unique<RegularFile>(std::move(d),
                                                     std::move(m),
                                                     master_key,
                                                     id,
                                                     verify,
                                                     block_size,
                                                     iv_size,
                                                     max_padding,
                                                     store_time);
            };
            auto dir_factory =
                [=](std::shared_ptr<FileStream> d, std::shared_ptr<FileStream> m, const id_type& id)
            {
                return std::make_unique<BtreeDirectory>(cmp,
                                                        std::move(d),
                                                        std::move(m),
                                                        master_key,
                                                        id,
                                                        verify,
                                                        block_size,
                                                        iv_size,
                                                        max_padding,
                                                        store_time);
            };
            auto sym_factory =
                [=](std::shared_ptr<FileStream> d, std::shared_ptr<FileStream> m, const id_type& id)
            {
                return std::make_unique<Symlink>(std::move(d),
                                                 std::move(m),
                                                 master_key,
                                                 id,
                                                 verify,
                                                 block_size,
                                                 iv_size,
                                                 max_padding,
                                                 store_time);
            };
            return std::make_unique<FileTable>(
                io, std::move(reg_factory), std::move(dir_factory), std::move(sym_factory));
        }
    };

    id_type make_same_shard_id(uint32_t seq)
    {
        id_type id{};
        // Low 64 bits constant -> to_inode_number(id) % 32 is identical for every seq
        id.data()[0] = 0x20;
        to_little_endian(seq + 1, id.data() + 8);
        return id;
    }

    TEST_CASE("FileTable root initialization, reopen, and type mismatch")
    {
        FileTableFixture fx;
        {
            auto ft = fx.make_table();
            CHECK(fx.io->open_count(kRootId) == 1);
            CHECK(fx.io->create_count(kRootId) == 1);

            auto root_h = ft->open_as(kRootId, Directory::class_type());
            REQUIRE(root_h != nullptr);
            CHECK(root_h->type() == Directory::class_type());
            CHECK(root_h->getref() == 1);
            CHECK_THROWS_AS(ft->open_as(kRootId, RegularFile::class_type()), std::runtime_error);
            CHECK_THROWS_AS(ft->open_as(kRootId, Symlink::class_type()), std::runtime_error);
            CHECK(root_h->getref() == 1);
        }

        // Reopening existing root uses io->open without io->create
        auto ft2 = fx.make_table();
        CHECK(fx.io->open_count(kRootId) == 2);
        CHECK(fx.io->create_count(kRootId) == 1);
        auto root_h2 = ft2->open_as(kRootId, Directory::class_type());
        CHECK(root_h2->type() == Directory::class_type());
    }

    TEST_CASE("FileTable create_as, live_map reuse, and type verification regressions")
    {
        FileTableFixture fx;
        auto ft = fx.make_table();

        SUBCASE("create_as creates all three file types and reuses live_map handles")
        {
            auto reg = ft->create_as(RegularFile::class_type());
            {
                FileLockGuard lg(*reg);
                reg->initialize_empty(S_IFREG | 0644, 0, 0);
            }
            CHECK(reg->type() == RegularFile::class_type());
            CHECK(reg->getref() == 1);

            const id_type reg_id = reg->get_id();
            CHECK(fx.io->create_count(reg_id) == 1);
            CHECK(fx.io->open_count(reg_id) == 0);

            auto reg2 = ft->open_as(reg_id, RegularFile::class_type());
            CHECK(reg2.get() == reg.get());
            CHECK(reg->getref() == 2);
            CHECK(fx.io->open_count(reg_id) == 0);

            auto dir = ft->create_as(Directory::class_type());
            {
                FileLockGuard lg(*dir);
                dir->initialize_empty(S_IFDIR | 0755, 0, 0);
            }
            CHECK(dir->type() == Directory::class_type());

            auto sym = ft->create_as(Symlink::class_type());
            {
                FileLockGuard lg(*sym);
                sym->initialize_empty(S_IFLNK | 0777, 0, 0);
            }
            CHECK(sym->type() == Symlink::class_type());
        }

        SUBCASE("open_as on live_map hit with mismatched type throws InvalidCastException without "
                "mutating refcount")
        {
            auto reg = ft->create_as(RegularFile::class_type());
            {
                FileLockGuard lg(*reg);
                reg->initialize_empty(S_IFREG | 0644, 0, 0);
            }
            const id_type id = reg->get_id();
            CHECK(reg->getref() == 1);

            CHECK_THROWS_AS(ft->open_as(id, Directory::class_type()), InvalidCastException);
            CHECK(reg->getref() == 1);
            CHECK_THROWS_AS(ft->open_as(id, Symlink::class_type()), InvalidCastException);
            CHECK(reg->getref() == 1);

            // Clean close moves it to cache and normal reopen works
            reg.reset();
            auto reopened = ft->open_as(id, RegularFile::class_type());
            CHECK(reopened->getref() == 1);
            CHECK(fx.io->open_count(id) == 0);
            CHECK(fx.io->unlink_count(id) == 0);
        }

        SUBCASE("open_as on cache hit with mismatched type throws InvalidCastException and keeps "
                "entry in cache")
        {
            id_type id{};
            {
                auto reg = ft->create_as(RegularFile::class_type());
                FileLockGuard lg(*reg);
                reg->initialize_empty(S_IFREG | 0644, 0, 0);
                id = reg->get_id();
            }
            // Entry is now in s.cache; io->open_count(id) is 0
            REQUIRE(fx.io->open_count(id) == 0);

            CHECK_THROWS_AS(ft->open_as(id, Directory::class_type()), InvalidCastException);
            CHECK_THROWS_AS(ft->open_as(id, Symlink::class_type()), InvalidCastException);

            // Reopening with the matching type still hits the cache without calling io->open
            auto reopened = ft->open_as(id, RegularFile::class_type());
            CHECK(reopened->type() == RegularFile::class_type());
            CHECK(reopened->getref() == 1);
            CHECK(fx.io->open_count(id) == 0);
        }
    }

    TEST_CASE("FileTable cache hit, eviction past kMaxCached, and unlinked cleanup")
    {
        FileTableFixture fx;
        auto ft = fx.make_table();

        SUBCASE("Cache hit avoids io->open and eviction beyond 50 ejects oldest 10 entries")
        {
            std::vector<id_type> ids;
            ids.reserve(51);
            for (uint32_t i = 0; i < 51; ++i)
            {
                id_type id = make_same_shard_id(i);
                fx.io->create(id);
                ids.push_back(id);
            }

            // Fill shard 31 cache with 50 entries (ids[0..49])
            for (size_t i = 0; i < 50; ++i)
            {
                auto h = ft->open_as(ids[i], RegularFile::class_type());
                FileLockGuard lg(*h);
                h->initialize_empty(S_IFREG | 0644, 0, 0);
            }
            CHECK(fx.io->open_count(ids[0]) == 1);
            CHECK(fx.io->open_count(ids[49]) == 1);
            // Closing flushed into MemoryFileStream
            CHECK(fx.io->data_stream(ids[0])->flush_calls() >= 1);

            // Reopen ids[49] -> cache hit (no io->open); moves ids[49] to back of cache while
            // keeping ids[0..9] at the front.
            {
                auto hit = ft->open_as(ids[49], RegularFile::class_type());
                CHECK(fx.io->open_count(ids[49]) == 1);
            }

            // Open & close ids[50] -> cache size reaches 51 (> kMaxCached=50), ejecting ids[0..9]
            {
                auto h50 = ft->open_as(ids[50], RegularFile::class_type());
                FileLockGuard lg(*h50);
                h50->initialize_empty(S_IFREG | 0644, 0, 0);
            }

            // ids[0] was evicted so reopening it must call io->open again
            {
                auto reopened0 = ft->open_as(ids[0], RegularFile::class_type());
                CHECK(fx.io->open_count(ids[0]) == 2);
            }
            // ids[49] stayed in cache so reopening it does NOT call io->open
            {
                auto reopened49 = ft->open_as(ids[49], RegularFile::class_type());
                CHECK(fx.io->open_count(ids[49]) == 1);
            }
        }

        SUBCASE("Unlinked file is deleted only when last handle closes and is not cached")
        {
            auto h1 = ft->create_as(RegularFile::class_type());
            {
                FileLockGuard lg(*h1);
                h1->initialize_empty(S_IFREG | 0644, 0, 0);
            }
            const id_type id = h1->get_id();
            auto h2 = ft->open_as(id, RegularFile::class_type());
            CHECK(h1->getref() == 2);

            {
                FileLockGuard lg(*h1);
                h1->unlink();
                CHECK(h1->is_unlinked());
            }

            auto ds = fx.io->data_stream(id);
            ds->reset_flush_calls();

            h1.reset();
            CHECK(h2->getref() == 1);
            CHECK(fx.io->unlink_count(id) == 0);

            h2.reset();
            CHECK(fx.io->unlink_count(id) == 1);
            // Unlinked file was not flushed or cached
            CHECK(ds->flush_calls() == 0);

            // Opening again misses cache and hits io->open -> ENOENT
            try
            {
                (void)ft->open_as(id, RegularFile::class_type());
                FAIL("Expected VFSException(ENOENT)");
            }
            catch (const VFSException& ex)
            {
                CHECK(ex.error_number() == ENOENT);
            }
            CHECK(fx.io->open_count(id) == 1);
        }
    }

    TEST_CASE("FileTable concurrent open_as and close across threads")
    {
        FileTableFixture fx;
        auto ft = fx.make_table();

        std::vector<id_type> ids;
        for (int i = 0; i < 8; ++i)
        {
            auto h = ft->create_as(RegularFile::class_type());
            {
                FileLockGuard lg(*h);
                h->initialize_empty(S_IFREG | 0644, 0, 0);
            }
            ids.push_back(h->get_id());
        }

        std::vector<std::thread> threads;
        for (int t = 0; t < 4; ++t)
        {
            threads.emplace_back(
                [&, t]
                {
                    for (int iter = 0; iter < 100; ++iter)
                    {
                        const id_type& id = ids[(t + iter) % ids.size()];
                        auto h = ft->open_as(id, RegularFile::class_type());
                        FileLockGuard lg(*h);
                        bool id_ok = (h->get_id() == id);
                        CHECK(id_ok);
                    }
                });
        }
        for (auto& th : threads)
        {
            th.join();
        }
    }

    TEST_CASE("FileTableIOVersion1 and FileTableIOVersion2 directory sharding, unlink, and "
              "readonly")
    {
        SUBCASE("FileTableIOVersion1 (legacy=true): 2-level sharding, unlink removes both dirs, "
                "readonly")
        {
            testing::TempDir tmp("securefs_ft_v1_");
            auto os = tmp.os_service();
            auto io = make_table_io(
                os, StrongType<bool, tLegacy>(true), StrongType<bool, tReadOnly>(false));

            id_type id1{};
            id1.data()[0] = 0xab;
            id1.data()[1] = 0x12;
            id1.data()[2] = 0x34;
            id1.data()[3] = 0x56;
            id1.data()[4] = 0x78;
            id1.data()[5] = 0x9a;
            id1.data()[6] = 0xbc;

            id_type id2 = id1;
            id2.data()[5] = 0x9b;    // Same first_level_dir ("ab"), different second_level_dir

            const std::string first_dir = "ab";
            const std::string second_dir1 = "ab/123456789a";
            const std::string second_dir2 = "ab/123456789b";
            const std::string leaf1
                = absl::StrCat(second_dir1, "/", securefs::hexify(id1.data() + 6, id1.size() - 6));
            const std::string meta1 = leaf1 + ".meta";

            {
                auto [d1, m1] = io->create(id1);
                d1->write("payload", 0, 7);
                m1->write("hdr", 0, 3);
                d1->flush();
                m1->flush();
                auto [d2, m2] = io->create(id2);
                d2->flush();
                m2->flush();
            }

            fuse_stat st{};
            CHECK(os->stat(first_dir, &st));
            CHECK(os->stat(second_dir1, &st));
            CHECK(os->stat(second_dir2, &st));
            CHECK(os->stat(leaf1, &st));
            CHECK(os->stat(meta1, &st));

            {
                auto [d1, m1] = io->open(id1);
                char buf[7]{};
                CHECK(d1->read(buf, 0, sizeof(buf)) == 7);
                CHECK(std::string_view(buf, 7) == "payload");
            }

            // Readonly handle opens existing id1 and fails on missing id
            {
                auto ro_io = make_table_io(
                    os, StrongType<bool, tLegacy>(true), StrongType<bool, tReadOnly>(true));
                auto [d1, m1] = ro_io->open(id1);
                char buf[7]{};
                CHECK(d1->read(buf, 0, sizeof(buf)) == 7);
                CHECK(std::string_view(buf, 7) == "payload");

                id_type missing{};
                missing.data()[0] = 0xff;
                CHECK_THROWS_AS(ro_io->open(missing), SystemException);
            }

            // Unlink id1: removes second_dir1, keeps first_dir because second_dir2 still exists
            io->unlink(id1);
            CHECK_FALSE(os->stat(leaf1, &st));
            CHECK_FALSE(os->stat(meta1, &st));
            CHECK_FALSE(os->stat(second_dir1, &st));
            CHECK(os->stat(first_dir, &st));

            // Unlink id2: removes second_dir2 AND first_dir (regression for double-unlink bug!)
            io->unlink(id2);
            CHECK_FALSE(os->stat(second_dir2, &st));
            CHECK_FALSE(os->stat(first_dir, &st));
        }

        SUBCASE("FileTableIOVersion2 (legacy=false): 1-level sharding, unlink removes dir, "
                "readonly")
        {
            testing::TempDir tmp("securefs_ft_v2_");
            auto os = tmp.os_service();
            auto io = make_table_io(
                os, StrongType<bool, tLegacy>(false), StrongType<bool, tReadOnly>(false));

            id_type id{};
            id.data()[0] = 0xcd;
            id.data()[1] = 0xef;

            const std::string dir = "cd";
            const std::string leaf
                = absl::StrCat(dir, "/", securefs::hexify(id.data() + 1, id.size() - 1));
            const std::string meta = leaf + ".meta";

            {
                auto [d, m] = io->create(id);
                d->write("v2data", 0, 6);
                d->flush();
                m->flush();
            }

            fuse_stat st{};
            CHECK(os->stat(dir, &st));
            CHECK(os->stat(leaf, &st));
            CHECK(os->stat(meta, &st));

            {
                auto ro_io = make_table_io(
                    os, StrongType<bool, tLegacy>(false), StrongType<bool, tReadOnly>(true));
                auto [d, m] = ro_io->open(id);
                char buf[6]{};
                CHECK(d->read(buf, 0, sizeof(buf)) == 6);
                CHECK(std::string_view(buf, 6) == "v2data");

                id_type missing{};
                missing.data()[0] = 0xee;
                CHECK_THROWS_AS(ro_io->open(missing), SystemException);
            }

            io->unlink(id);
            CHECK_FALSE(os->stat(leaf, &st));
            CHECK_FALSE(os->stat(meta, &st));
            CHECK_FALSE(os->stat(dir, &st));
        }
    }
}    // namespace
}    // namespace securefs::full_format
