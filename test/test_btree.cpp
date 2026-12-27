#include "btree_dir.h"
#include "crypto.h"
#include "exceptions.h"
#include "memory_streams.h"
#include "myutils.h"
#include "test_common.h"
#include "unicode_facade.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <random>
#include <string>
#include <unordered_set>
#include <vector>

#include <absl/strings/str_format.h>
#include <cryptopp/rng.h>
#include <doctest/doctest.h>

namespace securefs
{
namespace
{
    std::string random_unicode_string(size_t length)
    {
        std::vector<char32_t> buffer;
        buffer.reserve(length);
        auto&& mt = get_random_number_engine();
        std::uniform_int_distribution<uint32_t> dist(1, 0x10FFFF);
        while (buffer.size() < length)
        {
            char32_t value = dist(mt);
            if (unicode::is_graphic_codepoint(value))
            {
                buffer.push_back(value);
            }
        }
        return unicode::utf32_to_utf8({buffer.data(), buffer.size()});
    }

    struct EventCounts
    {
        size_t add = 0;
        size_t get_hit = 0;
        size_t get_miss = 0;
        size_t remove = 0;
        size_t validate = 0;
    };

    EventCounts test(BtreeDirectory& dir,
                     Directory& reference,
                     unsigned rounds,
                     double prob_get,
                     double prob_add,
                     double prob_del,
                     unsigned sequence) ABSL_EXCLUSIVE_LOCKS_REQUIRED(dir)
        ABSL_EXCLUSIVE_LOCKS_REQUIRED(reference)
    {
        (void)sequence;    // May be used later
        bool is_prob_valid = (prob_get >= 0 && prob_add >= 0 && prob_del >= 0
                              && prob_get + prob_add + prob_del <= 1.0);
        REQUIRE(is_prob_valid);

        EventCounts counts;
        std::uniform_real_distribution<> prob_dist(0, 1);
        std::uniform_int_distribution<int> name_size_dist(0, 60);
        std::vector<std::string> filenames, filenames_prime;

        auto inserter
            = [&](const std::string& name, const id_type&, int) { filenames.push_back(name); };

        auto inserter_prime = [&](const std::string& name, const id_type&, int)
        { filenames_prime.push_back(name); };

        dir.iterate_over_entries(inserter);
        reference.iterate_over_entries(inserter_prime);

        std::sort(filenames.begin(), filenames.end());
        std::sort(filenames_prime.begin(), filenames_prime.end());
        bool equal_filenames = (filenames == filenames_prime);
        REQUIRE(equal_filenames);

        id_type id, id_prime;
        int type, type_prime;
        for (unsigned i = 0; i < rounds; ++i)
        {
            auto p = prob_dist(get_random_number_engine());
            if (p < prob_get)
            {
                filenames.clear();
                dir.iterate_over_entries(inserter);
                for (const std::string& n : filenames)
                {
                    auto got = dir.get_entry(n, id, type);
                    auto got_prime = reference.get_entry(n, id_prime, type_prime);
                    REQUIRE(got == got_prime);
                    bool id_equal = (id == id_prime);
                    REQUIRE(id_equal);
                    REQUIRE(type == type_prime);
                    ++counts.get_hit;
                }
                const std::string missing_name = "__definitely_missing_btree_probe__";
                REQUIRE_FALSE(dir.get_entry(missing_name, id, type).has_value());
                REQUIRE_FALSE(reference.get_entry(missing_name, id_prime, type_prime).has_value());
                ++counts.get_miss;
            }
            else if (p < prob_get + prob_add)
            {
                auto name = random_unicode_string(name_size_dist(get_random_number_engine()));
                generate_random(id.data(), id.size());
                type = S_IFREG;
                bool added = dir.add_entry(name, id, type);
                bool added_prime = reference.add_entry(name, id, type);
                REQUIRE(added == added_prime);
                filenames.push_back(std::move(name));
                ++counts.add;
            }
            else if (p < prob_get + prob_add + prob_del)
            {
                if (filenames.empty())
                    continue;
                std::uniform_int_distribution<size_t> index_dist(0, filenames.size() - 1);
                size_t idx = index_dist(get_random_number_engine());
                bool removed = dir.remove_entry(filenames[idx], id, type);
                bool removed_prime = reference.remove_entry(filenames[idx], id_prime, type_prime);
                REQUIRE(removed == removed_prime);
                filenames.erase(filenames.begin() + idx);
                ++counts.remove;
            }
            else
            {
                REQUIRE(dir.validate_free_list());
                REQUIRE(dir.validate_btree_structure());
                ++counts.validate;
            }
        }
        return counts;
    }

    void test_btree_dir(unsigned max_padding_size, Directory::DirNameComparison cmp)
    {
        key_type key(0x3e);
        id_type null_id{};

        testing::TempDir temp_dir("securefs_btree_");
        auto service_ptr = temp_dir.os_service();
        OSService& service = *service_ptr;
        auto tmp1 = service.temp_name("btree", "1");
        auto tmp2 = service.temp_name("btree", "2");
        auto tmp3 = service.temp_name("btree", "3");
        auto tmp4 = service.temp_name("btree", "4");

        int flags = O_RDWR | O_EXCL | O_CREAT;

#ifdef NDEBUG
        unsigned rounds = 333;
#else
        unsigned rounds = 120;
#endif

        EventCounts total_counts;
        auto accumulate = [&](const EventCounts& c)
        {
            total_counts.add += c.add;
            total_counts.get_hit += c.get_hit;
            total_counts.get_miss += c.get_miss;
            total_counts.remove += c.remove;
            total_counts.validate += c.validate;
        };

        {
            BtreeDirectory dir(cmp,
                               service.open_file_stream(tmp1, flags, 0644),
                               service.open_file_stream(tmp2, flags, 0644),
                               StrongType<key_type, tMasterKey>(key),
                               null_id,
                               StrongType<bool, tVerify>(true),
                               StrongType<unsigned, tBlockSize>(8000),
                               StrongType<unsigned, tIvSize>(12),
                               StrongType<unsigned, tMaxPaddingSize>(max_padding_size),
                               StrongType<bool, tStoreTimeWithinFs>(false),
                               StreamOpenMode::kCreateNew);
            SimpleDirectory ref_dir(cmp,
                                    service.open_file_stream(tmp3, flags, 0644),
                                    service.open_file_stream(tmp4, flags, 0644),
                                    StrongType<key_type, tMasterKey>(key),
                                    null_id,
                                    StrongType<bool, tVerify>(true),
                                    StrongType<unsigned, tBlockSize>(8000),
                                    StrongType<unsigned, tIvSize>(12),
                                    StrongType<unsigned, tMaxPaddingSize>(max_padding_size),
                                    StrongType<bool, tStoreTimeWithinFs>(false),
                                    StreamOpenMode::kCreateNew);
            DoubleFileLockGuard dflg(dir, ref_dir);
            accumulate(test(dir, ref_dir, rounds, 0.3, 0.5, 0.1, 1));
            accumulate(test(dir, ref_dir, rounds, 0.3, 0.1, 0.5, 2));
            accumulate(test(dir, ref_dir, rounds, 0.3, 0.3, 0.3, 3));
            dir.flush();
            ref_dir.flush();
        }
        {
            // Test if the data persists on the disk
            BtreeDirectory dir(cmp,
                               service.open_file_stream(tmp1, O_RDWR, 0),
                               service.open_file_stream(tmp2, O_RDWR, 0),
                               StrongType<key_type, tMasterKey>(key),
                               null_id,
                               StrongType<bool, tVerify>(true),
                               StrongType<unsigned, tBlockSize>(8000),
                               StrongType<unsigned, tIvSize>(12),
                               StrongType<unsigned, tMaxPaddingSize>(max_padding_size),
                               StrongType<bool, tStoreTimeWithinFs>(false),
                               StreamOpenMode::kOpenExisting);
            SimpleDirectory ref_dir(cmp,
                                    service.open_file_stream(tmp3, O_RDWR, 0),
                                    service.open_file_stream(tmp4, O_RDWR, 0),
                                    StrongType<key_type, tMasterKey>(key),
                                    null_id,
                                    StrongType<bool, tVerify>(true),
                                    StrongType<unsigned, tBlockSize>(8000),
                                    StrongType<unsigned, tIvSize>(12),
                                    StrongType<unsigned, tMaxPaddingSize>(max_padding_size),
                                    StrongType<bool, tStoreTimeWithinFs>(false),
                                    StreamOpenMode::kOpenExisting);
            DoubleFileLockGuard dflg(dir, ref_dir);
            accumulate(test(dir, ref_dir, rounds, 0.3, 0.3, 0.3, 4));
            dir.flush();
            ref_dir.flush();
        }
        CHECK(total_counts.add > 0);
        CHECK(total_counts.get_hit > 0);
        CHECK(total_counts.get_miss > 0);
        CHECK(total_counts.remove > 0);
        CHECK(total_counts.validate > 0);
    }

    key_type make_test_key()
    {
        key_type key{};
        for (size_t i = 0; i < key.size(); ++i)
            key.data()[i] = static_cast<byte>((i * 29 + 11) & 0xFF);
        return key;
    }

    id_type make_test_id(uint32_t seed)
    {
        id_type id{};
        for (size_t i = 0; i < id.size(); ++i)
            id.data()[i] = static_cast<byte>((seed * 17 + i * 7) & 0xFF);
        return id;
    }

    std::unique_ptr<BtreeDirectory>
    make_mem_btree(const std::shared_ptr<testing::MemoryFileStream>& data,
                   const std::shared_ptr<testing::MemoryFileStream>& meta)
    {
        const auto mode
            = meta->size() == 0 ? StreamOpenMode::kCreateNew : StreamOpenMode::kOpenExisting;
        return std::make_unique<BtreeDirectory>(Directory::DirNameComparison{binary_compare},
                                                data,
                                                meta,
                                                StrongType<key_type, tMasterKey>(make_test_key()),
                                                make_test_id(1),
                                                StrongType<bool, tVerify>(true),
                                                StrongType<unsigned, tBlockSize>(8000),
                                                StrongType<unsigned, tIvSize>(12),
                                                StrongType<unsigned, tMaxPaddingSize>(0),
                                                StrongType<bool, tStoreTimeWithinFs>(false),
                                                mode);
    }

    std::unique_ptr<RegularFile>
    make_mem_raw(const std::shared_ptr<testing::MemoryFileStream>& data,
                 const std::shared_ptr<testing::MemoryFileStream>& meta)
    {
        const auto mode
            = meta->size() == 0 ? StreamOpenMode::kCreateNew : StreamOpenMode::kOpenExisting;
        return std::make_unique<RegularFile>(data,
                                             meta,
                                             StrongType<key_type, tMasterKey>(make_test_key()),
                                             make_test_id(1),
                                             StrongType<bool, tVerify>(true),
                                             StrongType<unsigned, tBlockSize>(8000),
                                             StrongType<unsigned, tIvSize>(12),
                                             StrongType<unsigned, tMaxPaddingSize>(0),
                                             StrongType<bool, tStoreTimeWithinFs>(false),
                                             mode);
    }

    length_type get_raw_stream_size(const std::shared_ptr<testing::MemoryFileStream>& data,
                                    const std::shared_ptr<testing::MemoryFileStream>& meta)
    {
        auto raw = make_mem_raw(data, meta);
        FileLockGuard lg(*raw);
        return raw->size();
    }

    void read_page_node(RegularFile& raw, uint32_t page_num, BtreeNode& out)
        ABSL_EXCLUSIVE_LOCKS_REQUIRED(raw)
    {
        byte buf[BLOCK_SIZE]{};
        REQUIRE(raw.read(buf, static_cast<offset_type>(page_num) * BLOCK_SIZE, BLOCK_SIZE)
                == BLOCK_SIZE);
        REQUIRE(out.from_buffer(buf, sizeof(buf)));
    }

    void write_page_node(RegularFile& raw, uint32_t page_num, const BtreeNode& node)
        ABSL_EXCLUSIVE_LOCKS_REQUIRED(raw)
    {
        byte buf[BLOCK_SIZE]{};
        node.to_buffer(buf, sizeof(buf));
        raw.write(buf, static_cast<offset_type>(page_num) * BLOCK_SIZE, BLOCK_SIZE);
    }

    void verify_btree_matches_map(BtreeDirectory& dir,
                                  const std::map<std::string, std::pair<id_type, int>>& expected)
        ABSL_EXCLUSIVE_LOCKS_REQUIRED(dir)
    {
        std::map<std::string, std::pair<id_type, int>> actual;
        dir.iterate_over_entries([&](const std::string& name, const id_type& id, int type)
                                 { actual.emplace(name, std::make_pair(id, type)); });
        REQUIRE(actual.size() == expected.size());
        for (const auto& kv : expected)
        {
            auto it = actual.find(kv.first);
            REQUIRE(it != actual.end());
            bool id_ok = (it->second.first == kv.second.first);
            REQUIRE(id_ok);
            REQUIRE(it->second.second == kv.second.second);
        }
    }

    TEST_CASE("Test BtreeDirectory")
    {
        for (unsigned padding : {0, 129})
        {
            test_btree_dir(padding, {binary_compare});
            test_btree_dir(padding, {case_insensitive_compare});
            test_btree_dir(padding, {uni_norm_insensitive_compare});
            test_btree_dir(padding, {case_uni_norm_insensitve_compare});
        }
    }

    TEST_CASE("BtreeDirectory multi-level splits, rotations, merges, root shrinkage, and rebuild")
    {
        auto data = std::make_shared<testing::MemoryFileStream>();
        auto meta = std::make_shared<testing::MemoryFileStream>();
        std::map<std::string, std::pair<id_type, int>> expected;

        // 300 entries guarantees height >= 3 (2-level max is 14 * 13 + 13 = 195)
        constexpr int kEntryCount = 300;
        {
            auto dir = make_mem_btree(data, meta);
            FileLockGuard lg(*dir);
            for (int i = 0; i < kEntryCount; ++i)
            {
                std::string name = absl::StrFormat("entry_%04d", i);
                id_type id = make_test_id(static_cast<uint32_t>(i + 10));
                int type = RegularFile::class_type();
                REQUIRE(dir->add_entry(name, id, type));
                expected.emplace(name, std::make_pair(id, type));
            }
            REQUIRE(dir->validate_btree_structure());
            REQUIRE(dir->validate_free_list());
            verify_btree_matches_map(*dir, expected);
            dir->flush();
        }

        const length_type multi_level_size = get_raw_stream_size(data, meta);
        CHECK(multi_level_size >= 25 * BLOCK_SIZE);

        // Delete 290 entries in ascending order to exercise rotations, merges, root shrinkage,
        // and accumulate > 5 free pages triggering rebuild() in subflush().
        {
            auto dir = make_mem_btree(data, meta);
            FileLockGuard lg(*dir);
            for (int i = 0; i < kEntryCount - 10; ++i)
            {
                std::string name = absl::StrFormat("entry_%04d", i);
                id_type got_id{};
                int got_type = 0;
                REQUIRE(dir->remove_entry(name, got_id, got_type));
                auto exp = expected.at(name);
                bool id_ok = (got_id == exp.first);
                CHECK(id_ok);
                CHECK(got_type == exp.second);
                expected.erase(name);
            }
            REQUIRE(dir->validate_btree_structure());
            REQUIRE(dir->validate_free_list());
            verify_btree_matches_map(*dir, expected);

            // flush() invokes subflush() which triggers rebuild() when free pages > 5 and > 2/3
            dir->flush();
            REQUIRE(dir->validate_btree_structure());
            REQUIRE(dir->validate_free_list());
            verify_btree_matches_map(*dir, expected);
        }

        const length_type after_subflush_size = get_raw_stream_size(data, meta);
        CHECK(after_subflush_size == BLOCK_SIZE);

        // Also verify explicit rebuild() preserves entries and compacts a sparse tree
        {
            auto dir = make_mem_btree(data, meta);
            FileLockGuard lg(*dir);
            for (int i = 1000; i < 1100; ++i)
            {
                std::string name = absl::StrFormat("extra_%04d", i);
                id_type id = make_test_id(static_cast<uint32_t>(i));
                REQUIRE(dir->add_entry(name, id, RegularFile::class_type()));
                expected.emplace(name, std::make_pair(id, RegularFile::class_type()));
            }
            for (int i = 1000; i < 1098; ++i)
            {
                std::string name = absl::StrFormat("extra_%04d", i);
                id_type got_id{};
                int got_type = 0;
                REQUIRE(dir->remove_entry(name, got_id, got_type));
                expected.erase(name);
            }
            dir->rebuild();
            dir->flush();
            REQUIRE(dir->validate_btree_structure());
            REQUIRE(dir->validate_free_list());
            verify_btree_matches_map(*dir, expected);
        }
        CHECK(get_raw_stream_size(data, meta) == BLOCK_SIZE);
    }

    TEST_CASE("BtreeDirectory validate_btree_structure catches deep-node and empty-child "
              "corruption")
    {
        auto make_populated = [](int count)
        {
            auto data = std::make_shared<testing::MemoryFileStream>();
            auto meta = std::make_shared<testing::MemoryFileStream>();
            auto dir = make_mem_btree(data, meta);
            {
                FileLockGuard lg(*dir);
                for (int i = 0; i < count; ++i)
                {
                    REQUIRE(dir->add_entry(absl::StrFormat("k_%04d", i),
                                           make_test_id(static_cast<uint32_t>(i + 1)),
                                           RegularFile::class_type()));
                }
                dir->flush();
            }
            return std::make_pair(data, meta);
        };

        SUBCASE("unsorted grandchild at depth 2 returns false")
        {
            auto [data, meta] = make_populated(220);
            {
                auto raw = make_mem_raw(data, meta);
                FileLockGuard lg(*raw);
                const uint32_t num_pages = static_cast<uint32_t>(raw->size() / BLOCK_SIZE);
                uint32_t root_page = INVALID_PAGE;
                // Find root (depth 0) and a leaf grandchild (depth 2) via BFS/parent walk
                for (uint32_t p = 0; p < num_pages; ++p)
                {
                    BtreeNode n(INVALID_PAGE, p);
                    read_page_node(*raw, p, n);
                    if (n.entries().size() < BTREE_MAX_NUM_ENTRIES / 2 && !n.is_leaf())
                    {
                        root_page = p;
                        break;
                    }
                }
                REQUIRE(root_page != INVALID_PAGE);
                BtreeNode root(INVALID_PAGE, root_page);
                read_page_node(*raw, root_page, root);
                REQUIRE_FALSE(root.is_leaf());
                BtreeNode internal_child(root_page, root.children().front());
                read_page_node(*raw, root.children().front(), internal_child);
                REQUIRE_FALSE(internal_child.is_leaf());
                const uint32_t leaf_page = internal_child.children().front();
                BtreeNode leaf(internal_child.page_number(), leaf_page);
                read_page_node(*raw, leaf_page, leaf);
                REQUIRE(leaf.entries().size() >= 2);
                std::swap(leaf.mutable_entries()[0], leaf.mutable_entries()[1]);
                write_page_node(*raw, leaf_page, leaf);
                raw->flush();
            }

            auto dir = make_mem_btree(data, meta);
            FileLockGuard lg(*dir);
            CHECK_FALSE(dir->validate_btree_structure());
        }

        SUBCASE("empty child node returns false cleanly without UB")
        {
            auto [data, meta] = make_populated(30);
            {
                auto raw = make_mem_raw(data, meta);
                FileLockGuard lg(*raw);
                const uint32_t num_pages = static_cast<uint32_t>(raw->size() / BLOCK_SIZE);
                uint32_t leaf_page = INVALID_PAGE;
                for (uint32_t p = 0; p < num_pages; ++p)
                {
                    BtreeNode n(INVALID_PAGE, p);
                    read_page_node(*raw, p, n);
                    if (n.is_leaf())
                    {
                        leaf_page = p;
                        break;
                    }
                }
                REQUIRE(leaf_page != INVALID_PAGE);
                BtreeNode leaf(INVALID_PAGE, leaf_page);
                read_page_node(*raw, leaf_page, leaf);
                leaf.mutable_entries().clear();
                write_page_node(*raw, leaf_page, leaf);
                raw->flush();
            }

            auto dir = make_mem_btree(data, meta);
            FileLockGuard lg(*dir);
            CHECK_FALSE(dir->validate_btree_structure());
        }

        SUBCASE("child entry violating parent separator returns false")
        {
            auto [data, meta] = make_populated(30);
            {
                auto raw = make_mem_raw(data, meta);
                FileLockGuard lg(*raw);
                const uint32_t num_pages = static_cast<uint32_t>(raw->size() / BLOCK_SIZE);
                uint32_t root_page = INVALID_PAGE;
                for (uint32_t p = 0; p < num_pages; ++p)
                {
                    BtreeNode n(INVALID_PAGE, p);
                    read_page_node(*raw, p, n);
                    if (!n.is_leaf())
                    {
                        root_page = p;
                        break;
                    }
                }
                REQUIRE(root_page != INVALID_PAGE);
                BtreeNode root(INVALID_PAGE, root_page);
                read_page_node(*raw, root_page, root);
                const uint32_t lpage = root.children().front();
                BtreeNode lchild(root_page, lpage);
                read_page_node(*raw, lpage, lchild);
                lchild.mutable_entries().back().filename = "zzzzzz_out_of_range";
                write_page_node(*raw, lpage, lchild);
                raw->flush();
            }

            auto dir = make_mem_btree(data, meta);
            FileLockGuard lg(*dir);
            CHECK_FALSE(dir->validate_btree_structure());
        }
    }

    TEST_CASE("BtreeDirectory deallocate_page shrinks tail page cleanly")
    {
        auto data = std::make_shared<testing::MemoryFileStream>();
        auto meta = std::make_shared<testing::MemoryFileStream>();

        // 20 sorted entries cause a single split: page 0 (left leaf), page 1 (right leaf), page 2
        // (root) -> stream size == 3 * BLOCK_SIZE.
        {
            auto dir = make_mem_btree(data, meta);
            FileLockGuard lg(*dir);
            for (int i = 0; i < 20; ++i)
            {
                REQUIRE(dir->add_entry(absl::StrFormat("n_%02d", i),
                                       make_test_id(static_cast<uint32_t>(i + 1)),
                                       RegularFile::class_type()));
            }
            dir->flush();
            REQUIRE(dir->validate_btree_structure());
        }
        CHECK(get_raw_stream_size(data, meta) == 3 * BLOCK_SIZE);

        // Removing entries until 2 leaves merge back into 1 deallocates the root (page 2, the tail
        // page), shrinking stream size from 3 * BLOCK_SIZE to 2 * BLOCK_SIZE.
        {
            auto dir = make_mem_btree(data, meta);
            FileLockGuard lg(*dir);
            id_type got_id{};
            int got_type = 0;
            for (int i = 0; i < 10; ++i)
            {
                REQUIRE(dir->remove_entry(absl::StrFormat("n_%02d", i), got_id, got_type));
            }
            dir->flush();
            REQUIRE(dir->validate_btree_structure());
            REQUIRE(dir->validate_free_list());
        }
        CHECK(get_raw_stream_size(data, meta) == 2 * BLOCK_SIZE);

        // Removing all remaining entries + rebuild shrinks to 0 without underflow.
        {
            auto dir = make_mem_btree(data, meta);
            FileLockGuard lg(*dir);
            id_type got_id{};
            int got_type = 0;
            for (int i = 10; i < 20; ++i)
            {
                REQUIRE(dir->remove_entry(absl::StrFormat("n_%02d", i), got_id, got_type));
            }
            CHECK(dir->empty());
            dir->rebuild();
            dir->flush();
            CHECK(dir->empty());
        }
        CHECK(get_raw_stream_size(data, meta) == 0);
    }

    TEST_CASE("BtreeNode serialization, malformed buffers, filename boundary, and cycle/depth "
              "limits")
    {
        SUBCASE("BtreeNode::from_buffer and to_buffer malformed and boundary cases")
        {
            byte buf[BLOCK_SIZE]{};
            // flag == 0 indicates free/empty page -> returns false
            BtreeNode n_free(INVALID_PAGE, 0);
            CHECK_FALSE(n_free.from_buffer(buf, sizeof(buf)));

            // Truncated buffers throw CorruptedDirectoryException
            BtreeNode n_trunc(INVALID_PAGE, 0);
            CHECK_THROWS_AS(n_trunc.from_buffer(buf, 3), CorruptedDirectoryException);
            to_little_endian(static_cast<uint32_t>(1), buf);
            CHECK_THROWS_AS(n_trunc.from_buffer(buf, 6), CorruptedDirectoryException);

            // child_num = 1, entry_num = 0, but buffer too short for 4-byte child index
            to_little_endian(static_cast<uint16_t>(1), buf + 4);
            to_little_endian(static_cast<uint16_t>(0), buf + 6);
            CHECK_THROWS_AS(n_trunc.from_buffer(buf, 10), CorruptedDirectoryException);

            // child_num = 3, entry_num = 1 -> invalid child count throws in is_leaf()
            memset(buf, 0, sizeof(buf));
            to_little_endian(static_cast<uint32_t>(1), buf);
            to_little_endian(static_cast<uint16_t>(3), buf + 4);
            to_little_endian(static_cast<uint16_t>(1), buf + 6);
            BtreeNode n_bad_children(INVALID_PAGE, 0);
            REQUIRE(n_bad_children.from_buffer(buf, sizeof(buf)));
            CHECK_THROWS_AS(n_bad_children.is_leaf(), CorruptedDirectoryException);

            // Non-NUL-terminated 256-byte filename clamps to MAX_FILENAME_LENGTH (255)
            memset(buf, 0, sizeof(buf));
            to_little_endian(static_cast<uint32_t>(1), buf);
            to_little_endian(static_cast<uint16_t>(0), buf + 4);
            to_little_endian(static_cast<uint16_t>(1), buf + 6);
            memset(buf + 8, 'X', Directory::MAX_FILENAME_LENGTH + 1);
            BtreeNode n_clamp(INVALID_PAGE, 0);
            REQUIRE(n_clamp.from_buffer(buf, sizeof(buf)));
            REQUIRE(n_clamp.entries().size() == 1);
            CHECK(n_clamp.entries()[0].filename
                  == std::string(Directory::MAX_FILENAME_LENGTH, 'X'));

            // to_buffer fails on undersized buffer and on filename > MAX_FILENAME_LENGTH
            byte small_buf[4]{};
            CHECK_THROWS_AS(n_clamp.to_buffer(small_buf, sizeof(small_buf)),
                            CorruptedDirectoryException);

            BtreeNode n_long(INVALID_PAGE, 0);
            n_long.mutable_entries().push_back(
                DirEntry{std::string(Directory::MAX_FILENAME_LENGTH + 1, 'Y'), make_test_id(5), 1});
            try
            {
                n_long.to_buffer(buf, sizeof(buf));
                FAIL("Expected VFSException");
            }
            catch (const VFSException& ex)
            {
                CHECK(ex.error_number() == ENAMETOOLONG);
            }
        }

        SUBCASE("Filename length exact boundary: 255 accepted, 256 throws ENAMETOOLONG")
        {
            auto data = std::make_shared<testing::MemoryFileStream>();
            auto meta = std::make_shared<testing::MemoryFileStream>();
            auto dir = make_mem_btree(data, meta);
            FileLockGuard lg(*dir);

            const std::string max_name(Directory::MAX_FILENAME_LENGTH, 'a');
            const std::string too_long(Directory::MAX_FILENAME_LENGTH + 1, 'b');
            const id_type id = make_test_id(9);
            CHECK(dir->add_entry(max_name, id, RegularFile::class_type()));

            id_type got_id{};
            int got_type = 0;
            REQUIRE(dir->get_entry(max_name, got_id, got_type) == max_name);
            CHECK(dir->remove_entry(max_name, got_id, got_type));

#define CHECK_NAME_TOO_LONG(expr)                                                                  \
    do                                                                                             \
    {                                                                                              \
        try                                                                                        \
        {                                                                                          \
            (void)(expr);                                                                          \
            FAIL("Expected VFSException(ENAMETOOLONG)");                                           \
        }                                                                                          \
        catch (const VFSException& ex)                                                             \
        {                                                                                          \
            CHECK(ex.error_number() == ENAMETOOLONG);                                              \
        }                                                                                          \
    } while (false)
            CHECK_NAME_TOO_LONG(dir->add_entry(too_long, id, RegularFile::class_type()));
            CHECK_NAME_TOO_LONG(dir->get_entry(too_long, got_id, got_type));
            CHECK_NAME_TOO_LONG(dir->remove_entry(too_long, got_id, got_type));
#undef CHECK_NAME_TOO_LONG
        }

        SUBCASE("Cycle and depth > BTREE_MAX_DEPTH fail cleanly without infinite recursion")
        {
            // Self-referencing child page pointer
            {
                auto data = std::make_shared<testing::MemoryFileStream>();
                auto meta = std::make_shared<testing::MemoryFileStream>();
                {
                    auto dir = make_mem_btree(data, meta);
                    FileLockGuard lg(*dir);
                    REQUIRE(dir->add_entry("a", make_test_id(1), RegularFile::class_type()));
                    dir->flush();
                }
                {
                    auto raw = make_mem_raw(data, meta);
                    FileLockGuard lg(*raw);
                    BtreeNode root(INVALID_PAGE, 0);
                    read_page_node(*raw, 0, root);
                    root.mutable_children() = {0, 0};
                    write_page_node(*raw, 0, root);
                    raw->flush();
                }
                auto dir = make_mem_btree(data, meta);
                FileLockGuard lg(*dir);
                id_type got_id{};
                int got_type = 0;
                CHECK_THROWS_AS(dir->get_entry("missing", got_id, got_type),
                                CorruptedDirectoryException);
                CHECK_THROWS_AS(dir->validate_btree_structure(), CorruptedDirectoryException);
            }

            // Chain of depth > BTREE_MAX_DEPTH (34 levels) returns false in
            // validate_btree_structure and throws CorruptedDirectoryException in find_node
            {
                auto data = std::make_shared<testing::MemoryFileStream>();
                auto meta = std::make_shared<testing::MemoryFileStream>();
                {
                    auto dir = make_mem_btree(data, meta);
                    FileLockGuard lg(*dir);
                    for (int i = 0; i < BTREE_MAX_DEPTH + 3; ++i)
                    {
                        REQUIRE(dir->add_entry(absl::StrFormat("m_%02d", i),
                                               make_test_id(static_cast<uint32_t>(i)),
                                               RegularFile::class_type()));
                    }
                    dir->flush();
                }
                {
                    auto raw = make_mem_raw(data, meta);
                    FileLockGuard lg(*raw);
                    const uint32_t num_pages = static_cast<uint32_t>(raw->size() / BLOCK_SIZE);
                    uint32_t root_page = 0;
                    for (uint32_t p = 0; p < num_pages; ++p)
                    {
                        BtreeNode n(INVALID_PAGE, p);
                        read_page_node(*raw, p, n);
                        if (!n.is_leaf() && n.entries().size() < BTREE_MAX_NUM_ENTRIES / 2)
                        {
                            root_page = p;
                            break;
                        }
                    }
                    // Ensure at least BTREE_MAX_DEPTH + 3 pages exist
                    const uint32_t chain_len = static_cast<uint32_t>(BTREE_MAX_DEPTH + 3);
                    if (num_pages < chain_len)
                        raw->truncate(static_cast<length_type>(chain_len) * BLOCK_SIZE);
                    std::vector<uint32_t> order;
                    order.push_back(root_page);
                    for (uint32_t p = 0; p < chain_len; ++p)
                    {
                        if (p != root_page)
                            order.push_back(p);
                    }
                    // Give each non-root node BTREE_MAX_NUM_ENTRIES / 2 sorted entries so
                    // validate_node advances past the minimum-occupancy check all the way to
                    // depth > BTREE_MAX_DEPTH.
                    for (size_t idx = 0; idx + 1 < order.size(); ++idx)
                    {
                        BtreeNode n(idx == 0 ? INVALID_PAGE : order[idx - 1], order[idx]);
                        const int num_entries = (idx == 0) ? 1 : (BTREE_MAX_NUM_ENTRIES / 2);
                        for (int e = 0; e < num_entries; ++e)
                        {
                            n.mutable_entries().push_back(DirEntry{absl::StrFormat("z_%02d", e),
                                                                   make_test_id(1),
                                                                   RegularFile::class_type()});
                        }
                        n.mutable_children().assign(static_cast<size_t>(num_entries + 1),
                                                    order[idx + 1]);
                        write_page_node(*raw, order[idx], n);
                    }
                    BtreeNode tail(order[order.size() - 2], order.back());
                    tail.mutable_entries().push_back(
                        DirEntry{"a_leaf", make_test_id(2), RegularFile::class_type()});
                    write_page_node(*raw, order.back(), tail);
                    raw->flush();
                }

                auto dir = make_mem_btree(data, meta);
                FileLockGuard lg(*dir);
                CHECK_FALSE(dir->validate_btree_structure());
                id_type got_id{};
                int got_type = 0;
                CHECK_THROWS_AS(dir->get_entry("a_leaf", got_id, got_type),
                                CorruptedDirectoryException);
            }
        }

        SUBCASE("write_node zero-initializes unused trailing bytes in serialized B-tree page")
        {
            auto data = std::make_shared<testing::MemoryFileStream>();
            auto meta = std::make_shared<testing::MemoryFileStream>();

            // Dirty stack memory immediately before writing a B-tree node to verify zero-fill
            auto dirty_stack = []()
            {
                volatile byte scratch[BLOCK_SIZE * 2];
                for (size_t i = 0; i < sizeof(scratch); ++i)
                {
                    scratch[i] = 0xA5;
                }
            };

            {
                auto dir = make_mem_btree(data, meta);
                FileLockGuard lg(*dir);
                REQUIRE(dir->add_entry("alpha", make_test_id(42), RegularFile::class_type()));
                dirty_stack();
                dir->flush();
            }

            auto raw = make_mem_raw(data, meta);
            FileLockGuard lg(*raw);
            REQUIRE(raw->size() >= BLOCK_SIZE);
            std::array<byte, BLOCK_SIZE> page{};
            REQUIRE(raw->read(page.data(), 0, page.size()) == page.size());

            // Serialized layout for 0 children, 1 entry:
            // flag (4) + num_children (2) + num_entries (2) + (MAX_FILENAME_LENGTH+1 + ID_LENGTH +
            // 4)
            constexpr size_t kUsedBytes
                = 4 + 2 + 2 + (Directory::MAX_FILENAME_LENGTH + 1) + ID_LENGTH + sizeof(uint32_t);
            static_assert(kUsedBytes < BLOCK_SIZE);
            for (size_t i = kUsedBytes; i < BLOCK_SIZE; ++i)
            {
                CHECK(page[i] == 0);
            }
        }

        SUBCASE("Corrupted nodes fail with CorruptedDirectoryException during remove/rebalance")
        {
            // Helper: build a valid 2-level tree (root on page 2, left leaf on page 0, right leaf
            // on page 1) and then corrupt specific pages before calling remove_entry.
            auto make_two_level_tree = [&]()
            {
                auto data = std::make_shared<testing::MemoryFileStream>();
                auto meta = std::make_shared<testing::MemoryFileStream>();
                {
                    auto dir = make_mem_btree(data, meta);
                    FileLockGuard lg(*dir);
                    for (int i = 0; i < 20; ++i)
                    {
                        REQUIRE(dir->add_entry(absl::StrFormat("k_%02d", i),
                                               make_test_id(static_cast<uint32_t>(i + 1)),
                                               RegularFile::class_type()));
                    }
                    dir->flush();
                }
                return std::make_pair(data, meta);
            };

            // 1. Empty left leaf when deleting separator from internal root
            // (replace_with_sub_entry)
            {
                auto [data, meta] = make_two_level_tree();
                std::string root_entry;
                {
                    auto raw = make_mem_raw(data, meta);
                    FileLockGuard lg(*raw);
                    BtreeNode root(INVALID_PAGE, 2);
                    read_page_node(*raw, 2, root);
                    REQUIRE_FALSE(root.is_leaf());
                    root_entry = root.entries().front().filename;

                    BtreeNode empty_leaf(2, root.children().front());
                    write_page_node(*raw, root.children().front(), empty_leaf);
                    raw->flush();
                }
                auto dir = make_mem_btree(data, meta);
                FileLockGuard lg(*dir);
                id_type got_id{};
                int got_type = 0;
                CHECK_THROWS_AS(dir->remove_entry(root_entry, got_id, got_type),
                                CorruptedDirectoryException);
            }

            // 2. Non-root leaf becomes empty during balance_up
            {
                auto [data, meta] = make_two_level_tree();
                {
                    auto raw = make_mem_raw(data, meta);
                    FileLockGuard lg(*raw);
                    BtreeNode root(INVALID_PAGE, 2);
                    read_page_node(*raw, 2, root);
                    const uint32_t lpage = root.children().front();
                    BtreeNode one_entry_leaf(2, lpage);
                    one_entry_leaf.mutable_entries().push_back(
                        DirEntry{"k_00", make_test_id(1), RegularFile::class_type()});
                    write_page_node(*raw, lpage, one_entry_leaf);
                    raw->flush();
                }
                auto dir = make_mem_btree(data, meta);
                FileLockGuard lg(*dir);
                id_type got_id{};
                int got_type = 0;
                CHECK_THROWS_AS(dir->remove_entry("k_00", got_id, got_type),
                                CorruptedDirectoryException);
            }

            // 3. Duplicate child page IDs in parent (find_sibling self-aliasing guard)
            {
                auto [data, meta] = make_two_level_tree();
                {
                    auto raw = make_mem_raw(data, meta);
                    FileLockGuard lg(*raw);
                    BtreeNode root(INVALID_PAGE, 2);
                    read_page_node(*raw, 2, root);
                    const uint32_t lpage = root.children().front();
                    root.mutable_children().assign(root.children().size(), lpage);
                    write_page_node(*raw, 2, root);

                    BtreeNode small_leaf(2, lpage);
                    small_leaf.mutable_entries().push_back(
                        DirEntry{"k_00", make_test_id(1), RegularFile::class_type()});
                    small_leaf.mutable_entries().push_back(
                        DirEntry{"k_01", make_test_id(2), RegularFile::class_type()});
                    write_page_node(*raw, lpage, small_leaf);
                    raw->flush();
                }
                auto dir = make_mem_btree(data, meta);
                FileLockGuard lg(*dir);
                id_type got_id{};
                int got_type = 0;
                CHECK_THROWS_AS(dir->remove_entry("k_00", got_id, got_type),
                                CorruptedDirectoryException);
            }

            // 4. Sibling leaf/internal mismatch during rotate
            {
                auto [data, meta] = make_two_level_tree();
                {
                    auto raw = make_mem_raw(data, meta);
                    FileLockGuard lg(*raw);
                    BtreeNode root(INVALID_PAGE, 2);
                    read_page_node(*raw, 2, root);
                    const uint32_t lpage = root.children().at(0);
                    const uint32_t rpage = root.children().at(1);

                    // Left leaf has 6 entries -> deleting one triggers balance_up -> rotate
                    // because right sibling has 10 entries (5 + 10 >= BTREE_MAX_NUM_ENTRIES).
                    BtreeNode lnode(2, lpage);
                    for (int i = 0; i < 6; ++i)
                    {
                        lnode.mutable_entries().push_back(DirEntry{absl::StrFormat("k_%02d", i),
                                                                   make_test_id(i + 1),
                                                                   RegularFile::class_type()});
                    }
                    write_page_node(*raw, lpage, lnode);

                    // Corrupt right sibling to have 10 entries and 1 child (non-leaf mismatch)
                    BtreeNode rnode(2, rpage);
                    for (int i = 10; i < 20; ++i)
                    {
                        rnode.mutable_entries().push_back(DirEntry{absl::StrFormat("k_%02d", i),
                                                                   make_test_id(i + 1),
                                                                   RegularFile::class_type()});
                    }
                    rnode.mutable_children().push_back(0);
                    write_page_node(*raw, rpage, rnode);
                    raw->flush();
                }
                auto dir = make_mem_btree(data, meta);
                FileLockGuard lg(*dir);
                id_type got_id{};
                int got_type = 0;
                CHECK_THROWS_AS(dir->remove_entry("k_00", got_id, got_type),
                                CorruptedDirectoryException);
            }
        }
    }

}    // namespace
}    // namespace securefs
