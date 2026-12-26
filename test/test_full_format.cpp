#include "btree_dir.h"
#include "commands.h"
#include "exceptions.h"
#include "full_format.h"
#include "fuse_high_level_ops_base.h"
#include "internal_mount.h"
#include "mystring.h"
#include "params.pb.h"
#include "platform.h"
#include "stat_workaround.h"
#include "tags.h"
#include "test_common.h"

#include <absl/strings/match.h>
#include <absl/strings/str_cat.h>
#include <absl/strings/strip.h>
#include <doctest/doctest.h>

#include <atomic>
#include <cerrno>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace securefs::full_format
{
namespace
{
    std::string make_master_key_bytes()
    {
        std::string key(32, '\0');
        for (size_t i = 0; i < key.size(); ++i)
        {
            key[i] = static_cast<char>((i * 53 + 17) & 0xFF);
        }
        return key;
    }

    DecryptedSecurefsParams make_params(bool case_insensitive = false,
                                        bool store_time = false,
                                        unsigned max_padding = 0,
                                        bool legacy_io = false)
    {
        DecryptedSecurefsParams params;
        params.mutable_size_params()->set_block_size(4096);
        params.mutable_size_params()->set_iv_size(16);
        params.mutable_size_params()->set_max_padding_size(max_padding);
        params.mutable_full_format_params()->set_master_key(make_master_key_bytes());
        params.mutable_full_format_params()->set_case_insensitive(case_insensitive);
        params.mutable_full_format_params()->set_store_time(store_time);
        params.mutable_full_format_params()->set_legacy_file_table_io(legacy_io);
        return params;
    }

    fuse_context make_ctx(fuse_uid_t uid = 0, fuse_gid_t gid = 0)
    {
        fuse_context ctx{};
        ctx.uid = uid;
        ctx.gid = gid;
        return ctx;
    }

    std::string read_lockfile(OSService& os)
    {
        auto stream = os.open_file_stream(RepoLocker::kLockFileName, O_RDONLY, 0);
        return stream->as_string();
    }

    void write_lockfile(OSService& os, std::string_view content)
    {
        auto stream
            = os.open_file_stream(RepoLocker::kLockFileName, O_RDWR | O_CREAT | O_TRUNC, 0644);
        stream->write(content.data(), 0, content.size());
        stream->flush();
    }

    void create_and_write_file(FuseHighLevelOps& ops,
                               const char* path,
                               std::string_view content,
                               const fuse_context& ctx)
    {
        fuse_file_info info{};
        REQUIRE(ops.vcreate(path, 0644, &info, &ctx) == 0);
        REQUIRE(ops.vwrite(path, content.data(), content.size(), 0, &info, &ctx)
                == static_cast<int>(content.size()));
        REQUIRE(ops.vrelease(path, &info, &ctx) == 0);
    }

    std::string read_entire_file(FuseHighLevelOps& ops,
                                 const char* path,
                                 size_t expected_size,
                                 const fuse_context& ctx)
    {
        fuse_file_info info{};
        info.flags = O_RDONLY;
        REQUIRE(ops.vopen(path, &info, &ctx) == 0);
        std::string out(expected_size, '\0');
        if (expected_size > 0)
        {
            auto rc = ops.vread(path, out.data(), out.size(), 0, &info, &ctx);
            REQUIRE(rc == static_cast<int>(expected_size));
        }
        REQUIRE(ops.vrelease(path, &info, &ctx) == 0);
        return out;
    }

    TEST_CASE("Full format test (case sensitive)")
    {
        testing::TempDir temp_dir("securefs_full_");
        auto root = temp_dir.os_service();
        auto params = make_params(false);

        MountOptions mount_options;
        mount_options.set_enable_xattr(true);

        testing::test_fuse_ops(*make_full_format_fuse_high_level_ops(root, params, mount_options),
                               *root,
                               testing::CaseSensitivity::CaseSensitive,
                               testing::ResolveSymlinks::YES);
    }

    TEST_CASE("Full format test (case insensitive)")
    {
        testing::TempDir temp_dir("securefs_full_");
        auto root = temp_dir.os_service();
        auto params = make_params(true);

        MountOptions mount_options;
        mount_options.set_enable_xattr(true);

        testing::test_fuse_ops(*make_full_format_fuse_high_level_ops(root, params, mount_options),
                               *root,
                               testing::CaseSensitivity::CaseInsensitive,
                               testing::ResolveSymlinks::YES);
    }

    TEST_CASE("RepoLocker lockfile lifecycle, active/stale/corrupt PID recovery, and readonly")
    {
        testing::TempDir temp_dir("securefs_locker_");
        auto root = temp_dir.os_service();
        fuse_stat st{};

        SUBCASE("Lock creation writes PID and RAII destructor removes lockfile")
        {
            ProcessProbe probe{[]() -> pid_t { return 4242; }, [](pid_t) { return false; }};
            {
                RepoLocker locker(root, StrongType<bool, tReadOnly>(false), probe);
                REQUIRE(root->stat(RepoLocker::kLockFileName, &st));
                CHECK(read_lockfile(*root) == "4242");
            }
            CHECK_FALSE(root->stat(RepoLocker::kLockFileName, &st));
        }

        SUBCASE("Active PID refuses lock acquisition and preserves existing lockfile")
        {
            write_lockfile(*root, "7777");
            pid_t probed_pid = 0;
            ProcessProbe probe{[]() -> pid_t { return 8888; },
                               [&](pid_t pid)
                               {
                                   probed_pid = pid;
                                   return true;
                               }};
            try
            {
                RepoLocker locker(root, StrongType<bool, tReadOnly>(false), probe);
                FAIL("Expected exception when lock is held by active PID");
            }
            catch (const ExceptionBase& ex)
            {
                CHECK(ex.error_number() == EEXIST);
            }
            CHECK(probed_pid == 7777);
            REQUIRE(root->stat(RepoLocker::kLockFileName, &st));
            CHECK(read_lockfile(*root) == "7777");
        }

        SUBCASE("Stale PID lockfile is recovered and overwritten with current PID")
        {
            write_lockfile(*root, "5555");
            pid_t probed_pid = 0;
            ProcessProbe probe{[]() -> pid_t { return 9999; },
                               [&](pid_t pid)
                               {
                                   probed_pid = pid;
                                   return false;
                               }};
            {
                RepoLocker locker(root, StrongType<bool, tReadOnly>(false), probe);
                CHECK(probed_pid == 5555);
                REQUIRE(root->stat(RepoLocker::kLockFileName, &st));
                CHECK(read_lockfile(*root) == "9999");
            }
            CHECK_FALSE(root->stat(RepoLocker::kLockFileName, &st));
        }

        SUBCASE("Corrupt lockfile content is recovered even when is_running returns true")
        {
            write_lockfile(*root, "not-a-valid-pid");
            bool is_running_called = false;
            ProcessProbe probe{[]() -> pid_t { return 3131; },
                               [&](pid_t)
                               {
                                   is_running_called = true;
                                   return true;
                               }};
            {
                RepoLocker locker(root, StrongType<bool, tReadOnly>(false), probe);
                CHECK_FALSE(is_running_called);
                CHECK(read_lockfile(*root) == "3131");
            }
            CHECK_FALSE(root->stat(RepoLocker::kLockFileName, &st));
        }

        SUBCASE("readonly=true bypasses lockfile creation, checks, and removal")
        {
            ProcessProbe probe{[]() -> pid_t { return 1111; }, [](pid_t) { return true; }};
            {
                RepoLocker locker(root, StrongType<bool, tReadOnly>(true), probe);
                CHECK_FALSE(root->stat(RepoLocker::kLockFileName, &st));
            }

            write_lockfile(*root, "2222");
            {
                RepoLocker locker(root, StrongType<bool, tReadOnly>(true), probe);
                CHECK(root->stat(RepoLocker::kLockFileName, &st));
                CHECK(read_lockfile(*root) == "2222");
            }
            CHECK(root->stat(RepoLocker::kLockFileName, &st));
            CHECK(read_lockfile(*root) == "2222");
        }
    }

    TEST_CASE("Full format vrmdir preserves non-empty directory and non-directory files")
    {
        testing::TempDir temp_dir("securefs_vrmdir_");
        auto root = temp_dir.os_service();
        auto ops = make_full_format_fuse_high_level_ops(root, make_params(), MountOptions{});
        auto ctx = make_ctx();

        REQUIRE(ops->vmkdir("/nonempty", 0755, &ctx) == 0);
        create_and_write_file(*ops, "/nonempty/child.txt", "keep-me", ctx);
        create_and_write_file(*ops, "/plain.txt", "file-data", ctx);

        // Non-empty directory returns -ENOTEMPTY and keeps both directory and child intact
        CHECK(ops->vrmdir("/nonempty", &ctx) == -ENOTEMPTY);
        fuse_stat st{};
        CHECK(ops->vgetattr("/nonempty", &st, nullptr, &ctx) == 0);
        CHECK((st.st_mode & S_IFMT) == S_IFDIR);
        CHECK(ops->vgetattr("/nonempty/child.txt", &st, nullptr, &ctx) == 0);
        CHECK(read_entire_file(*ops, "/nonempty/child.txt", 7, ctx) == "keep-me");

        // Regular file returns -ENOTDIR and keeps file intact
        CHECK(ops->vrmdir("/plain.txt", &ctx) == -ENOTDIR);
        CHECK(ops->vgetattr("/plain.txt", &st, nullptr, &ctx) == 0);
        CHECK(read_entire_file(*ops, "/plain.txt", 9, ctx) == "file-data");

        // Missing path returns -ENOENT
        CHECK(ops->vrmdir("/does_not_exist", &ctx) == -ENOENT);

        // Emptying directory then calling vrmdir succeeds
        REQUIRE(ops->vunlink("/nonempty/child.txt", &ctx) == 0);
        CHECK(ops->vrmdir("/nonempty", &ctx) == 0);
        CHECK(ops->vgetattr("/nonempty", &st, nullptr, &ctx) == -ENOENT);
    }

    TEST_CASE("Full format vrename enforces directory emptiness, type matching, and locking")
    {
        SUBCASE("Directory onto non-empty vs empty directory (same parent)")
        {
            testing::TempDir temp_dir("securefs_vrename_dir_");
            auto root = temp_dir.os_service();
            auto ops = make_full_format_fuse_high_level_ops(root, make_params(), MountOptions{});
            auto ctx = make_ctx();

            REQUIRE(ops->vmkdir("/src", 0755, &ctx) == 0);
            create_and_write_file(*ops, "/src/a.txt", "from-src", ctx);
            REQUIRE(ops->vmkdir("/dst_nonempty", 0755, &ctx) == 0);
            create_and_write_file(*ops, "/dst_nonempty/b.txt", "keep-dst", ctx);
            REQUIRE(ops->vmkdir("/dst_empty", 0755, &ctx) == 0);

            // Overwriting a non-empty directory returns -ENOTEMPTY and preserves both trees
            CHECK(ops->vrename("/src", "/dst_nonempty", RenameFlags::kNone, &ctx) == -ENOTEMPTY);
            fuse_stat st{};
            CHECK(ops->vgetattr("/src", &st, nullptr, &ctx) == 0);
            CHECK(read_entire_file(*ops, "/src/a.txt", 8, ctx) == "from-src");
            CHECK(ops->vgetattr("/dst_nonempty", &st, nullptr, &ctx) == 0);
            CHECK(read_entire_file(*ops, "/dst_nonempty/b.txt", 8, ctx) == "keep-dst");

            // Overwriting an empty directory succeeds and replaces it with source
            fuse_stat src_st{};
            REQUIRE(ops->vgetattr("/src", &src_st, nullptr, &ctx) == 0);
            CHECK(ops->vrename("/src", "/dst_empty", RenameFlags::kNone, &ctx) == 0);
            CHECK(ops->vgetattr("/src", &st, nullptr, &ctx) == -ENOENT);
            REQUIRE(ops->vgetattr("/dst_empty", &st, nullptr, &ctx) == 0);
            CHECK((st.st_mode & S_IFMT) == S_IFDIR);
            CHECK(st.st_ino == src_st.st_ino);
            CHECK(read_entire_file(*ops, "/dst_empty/a.txt", 8, ctx) == "from-src");
        }

        SUBCASE("Directory onto non-empty vs empty directory (cross-directory)")
        {
            testing::TempDir temp_dir("securefs_vrename_xdir_");
            auto root = temp_dir.os_service();
            auto ops = make_full_format_fuse_high_level_ops(root, make_params(), MountOptions{});
            auto ctx = make_ctx();

            REQUIRE(ops->vmkdir("/p1", 0755, &ctx) == 0);
            REQUIRE(ops->vmkdir("/p2", 0755, &ctx) == 0);
            REQUIRE(ops->vmkdir("/p1/src", 0755, &ctx) == 0);
            create_and_write_file(*ops, "/p1/src/x.txt", "moved", ctx);
            REQUIRE(ops->vmkdir("/p2/nonempty", 0755, &ctx) == 0);
            create_and_write_file(*ops, "/p2/nonempty/y.txt", "stay", ctx);
            REQUIRE(ops->vmkdir("/p2/empty", 0755, &ctx) == 0);

            CHECK(ops->vrename("/p1/src", "/p2/nonempty", RenameFlags::kNone, &ctx) == -ENOTEMPTY);
            fuse_stat st{};
            CHECK(ops->vgetattr("/p1/src/x.txt", &st, nullptr, &ctx) == 0);
            CHECK(read_entire_file(*ops, "/p1/src/x.txt", 5, ctx) == "moved");
            CHECK(ops->vgetattr("/p2/nonempty/y.txt", &st, nullptr, &ctx) == 0);
            CHECK(read_entire_file(*ops, "/p2/nonempty/y.txt", 4, ctx) == "stay");

            CHECK(ops->vrename("/p1/src", "/p2/empty", RenameFlags::kNone, &ctx) == 0);
            CHECK(ops->vgetattr("/p1/src", &st, nullptr, &ctx) == -ENOENT);
            CHECK(read_entire_file(*ops, "/p2/empty/x.txt", 5, ctx) == "moved");
        }

        SUBCASE("File/symlink vs directory type mismatch returns -EISDIR / -ENOTDIR")
        {
            testing::TempDir temp_dir("securefs_vrename_type_");
            auto root = temp_dir.os_service();
            auto ops = make_full_format_fuse_high_level_ops(root, make_params(), MountOptions{});
            auto ctx = make_ctx();

            REQUIRE(ops->vmkdir("/dir", 0755, &ctx) == 0);
            REQUIRE(ops->vmkdir("/nonempty_dir", 0755, &ctx) == 0);
            create_and_write_file(*ops, "/nonempty_dir/item", "inside", ctx);
            create_and_write_file(*ops, "/file", "payload", ctx);
            REQUIRE(ops->vsymlink("rel_target", "/link", &ctx) == 0);

            // Non-directory onto empty or non-empty directory -> -EISDIR
            CHECK(ops->vrename("/file", "/dir", RenameFlags::kNone, &ctx) == -EISDIR);
            CHECK(ops->vrename("/file", "/nonempty_dir", RenameFlags::kNone, &ctx) == -EISDIR);
            CHECK(ops->vrename("/link", "/dir", RenameFlags::kNone, &ctx) == -EISDIR);
            CHECK(ops->vrename("/link", "/nonempty_dir", RenameFlags::kNone, &ctx) == -EISDIR);

            // Empty or non-empty directory onto regular file or symlink -> -ENOTDIR
            CHECK(ops->vrename("/dir", "/file", RenameFlags::kNone, &ctx) == -ENOTDIR);
            CHECK(ops->vrename("/nonempty_dir", "/file", RenameFlags::kNone, &ctx) == -ENOTDIR);
            CHECK(ops->vrename("/dir", "/link", RenameFlags::kNone, &ctx) == -ENOTDIR);
            CHECK(ops->vrename("/nonempty_dir", "/link", RenameFlags::kNone, &ctx) == -ENOTDIR);

            // Everything remains completely intact
            fuse_stat st{};
            REQUIRE(ops->vgetattr("/dir", &st, nullptr, &ctx) == 0);
            CHECK((st.st_mode & S_IFMT) == S_IFDIR);
            REQUIRE(ops->vgetattr("/nonempty_dir/item", &st, nullptr, &ctx) == 0);
            CHECK(read_entire_file(*ops, "/nonempty_dir/item", 6, ctx) == "inside");
            CHECK(read_entire_file(*ops, "/file", 7, ctx) == "payload");
            REQUIRE(ops->vgetattr("/link", &st, nullptr, &ctx) == 0);
            CHECK((st.st_mode & S_IFMT) == S_IFLNK);

            // Symlink overwriting regular file (both non-directories) succeeds
            CHECK(ops->vrename("/link", "/file", RenameFlags::kNone, &ctx) == 0);
            CHECK(ops->vgetattr("/link", &st, nullptr, &ctx) == -ENOENT);
            REQUIRE(ops->vgetattr("/file", &st, nullptr, &ctx) == 0);
            CHECK((st.st_mode & S_IFMT) == S_IFLNK);

            // Regular file overwriting symlink (both non-directories) succeeds
            create_and_write_file(*ops, "/replacement", "reg-wins", ctx);
            CHECK(ops->vrename("/replacement", "/file", RenameFlags::kNone, &ctx) == 0);
            CHECK(ops->vgetattr("/replacement", &st, nullptr, &ctx) == -ENOENT);
            REQUIRE(ops->vgetattr("/file", &st, nullptr, &ctx) == 0);
            CHECK((st.st_mode & S_IFMT) == S_IFREG);
            CHECK(read_entire_file(*ops, "/file", 8, ctx) == "reg-wins");

            // Renaming to or from root directory "/" returns -EBUSY without corrupting root
            CHECK(ops->vrename("/dir", "/", RenameFlags::kNone, &ctx) == -EBUSY);
            CHECK(ops->vrename("/", "/dir", RenameFlags::kNone, &ctx) == -EBUSY);
            CHECK(ops->vrename("/", "/", RenameFlags::kNone, &ctx) == -EBUSY);
            REQUIRE(ops->vgetattr("/dir", &st, nullptr, &ctx) == 0);
            CHECK((st.st_mode & S_IFMT) == S_IFDIR);
        }

        SUBCASE("Child onto its own parent returns -ENOTEMPTY/-EISDIR without deadlock")
        {
            testing::TempDir temp_dir("securefs_vrename_parent_");
            auto root = temp_dir.os_service();
            auto ops = make_full_format_fuse_high_level_ops(root, make_params(), MountOptions{});
            auto ctx = make_ctx();

            REQUIRE(ops->vmkdir("/dir", 0755, &ctx) == 0);
            REQUIRE(ops->vmkdir("/dir/sub", 0755, &ctx) == 0);
            create_and_write_file(*ops, "/dir/sub/f.txt", "nested", ctx);
            create_and_write_file(*ops, "/dir/leaf.txt", "leaf", ctx);

            // base_from == to_holder (/dir): must deduplicate locks and return -ENOTEMPTY
            CHECK(ops->vrename("/dir/sub", "/dir", RenameFlags::kNone, &ctx) == -ENOTEMPTY);
            fuse_stat st{};
            CHECK(ops->vgetattr("/dir", &st, nullptr, &ctx) == 0);
            CHECK(ops->vgetattr("/dir/sub", &st, nullptr, &ctx) == 0);
            CHECK(read_entire_file(*ops, "/dir/sub/f.txt", 6, ctx) == "nested");

            // Regular file onto its own parent directory returns -EISDIR
            CHECK(ops->vrename("/dir/leaf.txt", "/dir", RenameFlags::kNone, &ctx) == -EISDIR);
            CHECK(read_entire_file(*ops, "/dir/leaf.txt", 4, ctx) == "leaf");
        }

        SUBCASE("Hardlink onto itself and exact same path are no-ops; missing path returns -ENOENT")
        {
            testing::TempDir temp_dir("securefs_vrename_self_");
            auto root = temp_dir.os_service();
            auto ops = make_full_format_fuse_high_level_ops(root, make_params(), MountOptions{});
            auto ctx = make_ctx();

            REQUIRE(ops->vmkdir("/d1", 0755, &ctx) == 0);
            REQUIRE(ops->vmkdir("/d2", 0755, &ctx) == 0);
            create_and_write_file(*ops, "/d1/a", "shared", ctx);
            REQUIRE(ops->vlink("/d1/a", "/d1/b", &ctx) == 0);
            REQUIRE(ops->vlink("/d1/a", "/d2/a", &ctx) == 0);

            // Same-directory hardlink onto itself: no-op keeping both entries
            CHECK(ops->vrename("/d1/a", "/d1/b", RenameFlags::kNone, &ctx) == 0);
            // Cross-directory hardlink onto itself: no-op keeping both entries
            CHECK(ops->vrename("/d1/a", "/d2/a", RenameFlags::kNone, &ctx) == 0);
            // Exact same path: no-op
            CHECK(ops->vrename("/d1/a", "/d1/a", RenameFlags::kNone, &ctx) == 0);
            CHECK(ops->vrename("/d1", "/d1", RenameFlags::kNone, &ctx) == 0);
            // Missing source onto itself: -ENOENT
            CHECK(ops->vrename("/missing", "/missing", RenameFlags::kNone, &ctx) == -ENOENT);

            fuse_stat st{};
            REQUIRE(ops->vgetattr("/d1/a", &st, nullptr, &ctx) == 0);
            CHECK(st.st_nlink == 3);
            CHECK(ops->vgetattr("/d1/b", &st, nullptr, &ctx) == 0);
            CHECK(ops->vgetattr("/d2/a", &st, nullptr, &ctx) == 0);
            CHECK(read_entire_file(*ops, "/d1/a", 6, ctx) == "shared");
            CHECK(read_entire_file(*ops, "/d1/b", 6, ctx) == "shared");
            CHECK(read_entire_file(*ops, "/d2/a", 6, ctx) == "shared");
        }

        SUBCASE("Case-insensitive rename updates stored casing and enforces directory rules")
        {
            testing::TempDir temp_dir("securefs_vrename_ci_");
            auto root = temp_dir.os_service();
            auto ops
                = make_full_format_fuse_high_level_ops(root, make_params(true), MountOptions{});
            auto ctx = make_ctx();

            auto canonical_path = [&](const char* path)
            {
                char buf[256]{};
                REQUIRE(ops->vgetpath(path, buf, sizeof(buf), nullptr, &ctx) == 0);
                return std::string(buf);
            };

            // File case-only rename: "foo" -> "Foo" (stored is "Foo", no-op branch),
            // "FOO" -> "foo" (from differs from both stored and target), and "foo" -> "Foo"
            create_and_write_file(*ops, "/Foo", "file-val", ctx);
            REQUIRE(canonical_path("/foo") == "/Foo");
            CHECK(ops->vrename("/foo", "/Foo", RenameFlags::kNone, &ctx) == 0);
            CHECK(canonical_path("/foo") == "/Foo");
            CHECK(ops->vrename("/FOO", "/foo", RenameFlags::kNone, &ctx) == 0);
            CHECK(canonical_path("/FOO") == "/foo");
            CHECK(read_entire_file(*ops, "/foo", 8, ctx) == "file-val");
            CHECK(ops->vrename("/foo", "/Foo", RenameFlags::kNone, &ctx) == 0);
            CHECK(canonical_path("/foo") == "/Foo");
            CHECK(ops->vrename("/Foo", "/foo", RenameFlags::kNone, &ctx) == 0);
            CHECK(canonical_path("/FOO") == "/foo");
            CHECK(read_entire_file(*ops, "/foo", 8, ctx) == "file-val");

            // Non-empty directory case-only rename: "DirCase" -> "dircase"
            REQUIRE(ops->vmkdir("/DirCase", 0755, &ctx) == 0);
            create_and_write_file(*ops, "/DirCase/child", "inside", ctx);
            REQUIRE(canonical_path("/dircase") == "/DirCase");
            CHECK(ops->vrename("/DirCase", "/dircase", RenameFlags::kNone, &ctx) == 0);
            CHECK(canonical_path("/DIRCASE") == "/dircase");
            CHECK(read_entire_file(*ops, "/dircase/child", 6, ctx) == "inside");

            // File overwriting different case-matched file: "SrcFile" -> "BAR" overwriting "bar"
            create_and_write_file(*ops, "/SrcFile", "new-bar", ctx);
            create_and_write_file(*ops, "/bar", "old-bar-longer", ctx);
            CHECK(ops->vrename("/SrcFile", "/BAR", RenameFlags::kNone, &ctx) == 0);
            fuse_stat st{};
            CHECK(ops->vgetattr("/SrcFile", &st, nullptr, &ctx) == -ENOENT);
            CHECK(canonical_path("/bar") == "/BAR");
            CHECK(read_entire_file(*ops, "/BAR", 7, ctx) == "new-bar");

            // Case-insensitive hardlink onto itself preserves both entries
            create_and_write_file(*ops, "/LinkA", "hl-data", ctx);
            REQUIRE(ops->vlink("/LinkA", "/LinkB", &ctx) == 0);
            CHECK(ops->vrename("/linka", "/linkb", RenameFlags::kNone, &ctx) == 0);
            CHECK(canonical_path("/linka") == "/LinkA");
            CHECK(canonical_path("/linkb") == "/LinkB");
            REQUIRE(ops->vgetattr("/LinkA", &st, nullptr, &ctx) == 0);
            CHECK(st.st_nlink == 2);

            // Case-insensitive directory onto non-empty and empty target directory
            REQUIRE(ops->vmkdir("/MoveDir", 0755, &ctx) == 0);
            create_and_write_file(*ops, "/MoveDir/m.txt", "mv", ctx);
            REQUIRE(ops->vmkdir("/targetbusy", 0755, &ctx) == 0);
            create_and_write_file(*ops, "/targetbusy/t.txt", "busy", ctx);
            REQUIRE(ops->vmkdir("/targetfree", 0755, &ctx) == 0);

            CHECK(ops->vrename("/movedir", "/TARGETBUSY", RenameFlags::kNone, &ctx) == -ENOTEMPTY);
            CHECK(canonical_path("/targetbusy") == "/targetbusy");
            CHECK(read_entire_file(*ops, "/MoveDir/m.txt", 2, ctx) == "mv");
            CHECK(read_entire_file(*ops, "/targetbusy/t.txt", 4, ctx) == "busy");

            CHECK(ops->vrename("/movedir", "/TARGETFREE", RenameFlags::kNone, &ctx) == 0);
            CHECK(ops->vgetattr("/MoveDir", &st, nullptr, &ctx) == -ENOENT);
            CHECK(canonical_path("/targetfree") == "/TARGETFREE");
            CHECK(read_entire_file(*ops, "/TARGETFREE/m.txt", 2, ctx) == "mv");
        }

        SUBCASE("Unicode-normalization-agnostic same-entry NFC-to-NFD rename updates stored name")
        {
            testing::TempDir temp_dir("securefs_vrename_uninorm_");
            auto root = temp_dir.os_service();
            auto params = make_params(false);
            params.mutable_full_format_params()->set_unicode_normalization_agnostic(true);
            auto ops = make_full_format_fuse_high_level_ops(root, params, MountOptions{});
            auto ctx = make_ctx();

            auto canonical_path = [&](const char* path)
            {
                char buf[256]{};
                REQUIRE(ops->vgetpath(path, buf, sizeof(buf), nullptr, &ctx) == 0);
                return std::string(buf);
            };

            const std::string nfc_file = "/caf\xC3\xA9";
            const std::string nfd_file = "/cafe\xCC\x81";
            create_and_write_file(*ops, nfc_file.c_str(), "espresso", ctx);
            REQUIRE(canonical_path(nfd_file.c_str()) == nfc_file);
            CHECK(ops->vrename(nfc_file.c_str(), nfd_file.c_str(), RenameFlags::kNone, &ctx) == 0);
            CHECK(canonical_path(nfc_file.c_str()) == nfd_file);
            CHECK(read_entire_file(*ops, nfd_file.c_str(), 8, ctx) == "espresso");

            const std::string nfc_dir = "/r\xC3\xA9sum\xC3\xA9";
            const std::string nfd_dir = "/re\xCC\x81sume\xCC\x81";
            REQUIRE(ops->vmkdir(nfc_dir.c_str(), 0755, &ctx) == 0);
            create_and_write_file(*ops, (nfc_dir + "/doc.txt").c_str(), "cv", ctx);
            REQUIRE(canonical_path(nfd_dir.c_str()) == nfc_dir);
            CHECK(ops->vrename(nfc_dir.c_str(), nfd_dir.c_str(), RenameFlags::kNone, &ctx) == 0);
            CHECK(canonical_path(nfc_dir.c_str()) == nfd_dir);
            CHECK(read_entire_file(*ops, (nfd_dir + "/doc.txt").c_str(), 2, ctx) == "cv");
        }

        SUBCASE("Dangling target directory backing file fails fast with ENOENT instead of looping")
        {
            testing::TempDir temp_dir("securefs_vrename_dangling_");
            auto root = temp_dir.os_service();
            auto params = make_params();
            auto ctx = make_ctx();

            {
                auto ops = make_full_format_fuse_high_level_ops(root, params, MountOptions{});
                REQUIRE(ops->vmkdir("/dangling_target", 0755, &ctx) == 0);
            }

            // Delete all backing files belonging to /dangling_target while keeping the root
            // directory intact, leaving a dangling directory entry in root.
            const std::string root_hex = hexify(kRootId.data(), kRootId.size());
            const std::string root_rel
                = absl::StrCat(root_hex.substr(0, 2), "/", root_hex.substr(2));
            const std::string root_meta_rel = root_rel + ".meta";
            std::vector<std::string> dangling_files;
            root->recursive_traverse(".",
                                     [&](const std::string& dir, const std::string& name, int type)
                                     {
                                         if (type != S_IFREG)
                                             return;
                                         std::string_view clean_dir = absl::StripPrefix(dir, "./");
                                         std::string rel = clean_dir.empty() || clean_dir == "."
                                             ? name
                                             : absl::StrCat(clean_dir, "/", name);
                                         if (rel != root_rel && rel != root_meta_rel)
                                             dangling_files.push_back(std::move(rel));
                                     });
            REQUIRE_FALSE(dangling_files.empty());
            for (const auto& f : dangling_files)
            {
                root->remove_file(f);
            }

            auto ops = make_full_format_fuse_high_level_ops(root, params, MountOptions{});
            REQUIRE(ops->vmkdir("/src", 0755, &ctx) == 0);
            create_and_write_file(*ops, "/src/keep.txt", "safe", ctx);

            try
            {
                (void)ops->vrename("/src", "/dangling_target", RenameFlags::kNone, &ctx);
                FAIL("Expected ExceptionBase(ENOENT) on dangling target directory");
            }
            catch (const ExceptionBase& ex)
            {
                CHECK(ex.error_number() == ENOENT);
            }
            fuse_stat st{};
            CHECK(ops->vgetattr("/src", &st, nullptr, &ctx) == 0);
            CHECK(read_entire_file(*ops, "/src/keep.txt", 4, ctx) == "safe");
        }

        SUBCASE("Concurrent vrename with vrmdir/vmkdir/vcreate on overlapping target directories")
        {
            testing::TempDir temp_dir("securefs_vrename_race_");
            auto root = temp_dir.os_service();
            auto ops = make_full_format_fuse_high_level_ops(root, make_params(), MountOptions{});
            auto ctx = make_ctx();

            REQUIRE(ops->vmkdir("/p1", 0755, &ctx) == 0);
            REQUIRE(ops->vmkdir("/p2", 0755, &ctx) == 0);

            constexpr int kIterations = 80;
            std::atomic<bool> done{false};
            std::mutex err_mu;
            std::string first_error;
            auto record_error = [&](const std::string& msg)
            {
                std::lock_guard<std::mutex> lk(err_mu);
                if (first_error.empty())
                {
                    first_error = msg;
                }
            };

            auto is_expected_race_errno
                = [](int err) { return err == ENOENT || err == EEXIST || err == ENOTDIR; };

            std::thread dir_churner(
                [&]
                {
                    while (!done.load(std::memory_order_relaxed))
                    {
                        try
                        {
                            (void)ops->vmkdir("/p2/target", 0755, &ctx);
                        }
                        catch (const ExceptionBase& e)
                        {
                            if (!is_expected_race_errno(e.error_number()))
                                record_error(absl::StrCat("dir_churner vmkdir: ", e.what()));
                        }
                        try
                        {
                            fuse_file_info info{};
                            if (ops->vcreate("/p2/target/blocker", 0644, &info, &ctx) == 0)
                            {
                                (void)ops->vrelease("/p2/target/blocker", &info, &ctx);
                            }
                        }
                        catch (const InvalidCastException&)
                        {
                            // /p2/target was concurrently replaced by a regular file.
                        }
                        catch (const ExceptionBase& e)
                        {
                            if (!is_expected_race_errno(e.error_number()))
                                record_error(absl::StrCat("dir_churner vcreate: ", e.what()));
                        }
                        try
                        {
                            (void)ops->vunlink("/p2/target/blocker", &ctx);
                        }
                        catch (const InvalidCastException&)
                        {
                            // /p2/target was concurrently replaced by a regular file.
                        }
                        catch (const ExceptionBase& e)
                        {
                            if (!is_expected_race_errno(e.error_number()))
                                record_error(absl::StrCat("dir_churner vunlink: ", e.what()));
                        }
                        try
                        {
                            int rc = ops->vrmdir("/p2/target", &ctx);
                            if (rc != 0 && rc != -ENOENT && rc != -ENOTEMPTY && rc != -ENOTDIR)
                                record_error(absl::StrCat("dir_churner vrmdir rc=", rc));
                        }
                        catch (const ExceptionBase& e)
                        {
                            if (!is_expected_race_errno(e.error_number()))
                                record_error(absl::StrCat("dir_churner vrmdir: ", e.what()));
                        }
                    }
                });

            std::thread drainer_and_file_churner(
                [&]
                {
                    int step = 0;
                    while (!done.load(std::memory_order_relaxed))
                    {
                        ++step;
                        try
                        {
                            int rc = ops->vrename(
                                "/p2/target", "/p2/drained", RenameFlags::kNone, &ctx);
                            if (rc != 0 && rc != -ENOENT && rc != -ENOTEMPTY && rc != -EISDIR
                                && rc != -ENOTDIR)
                            {
                                record_error(absl::StrCat("drainer vrename rc=", rc));
                            }
                        }
                        catch (const ExceptionBase& e)
                        {
                            record_error(absl::StrCat("drainer vrename ex: ", e.what()));
                        }

                        // Clean up /p2/drained whether it is a directory or regular file
                        try
                        {
                            (void)ops->vunlink("/p2/drained/child.txt", &ctx);
                        }
                        catch (const InvalidCastException&)
                        {
                            // /p2/drained is a regular file rather than a directory.
                        }
                        catch (const ExceptionBase& e)
                        {
                            if (!is_expected_race_errno(e.error_number()))
                                record_error(absl::StrCat("drainer unlink child: ", e.what()));
                        }
                        try
                        {
                            (void)ops->vunlink("/p2/drained/blocker", &ctx);
                        }
                        catch (const InvalidCastException&)
                        {
                            // /p2/drained is a regular file rather than a directory.
                        }
                        catch (const ExceptionBase& e)
                        {
                            if (!is_expected_race_errno(e.error_number()))
                                record_error(absl::StrCat("drainer unlink blocker: ", e.what()));
                        }
                        int rrc = ops->vrmdir("/p2/drained", &ctx);
                        if (rrc == -ENOTDIR)
                        {
                            (void)ops->vunlink("/p2/drained", &ctx);
                        }

                        if ((step & 3) == 0)
                        {
                            try
                            {
                                fuse_file_info info{};
                                if (ops->vcreate("/p2/target", 0644, &info, &ctx) == 0)
                                {
                                    (void)ops->vrelease("/p2/target", &info, &ctx);
                                }
                            }
                            catch (const ExceptionBase& e)
                            {
                                if (!is_expected_race_errno(e.error_number()))
                                    record_error(absl::StrCat("file_churner vcreate: ", e.what()));
                            }
                            (void)ops->vunlink("/p2/target", &ctx);
                        }
                    }
                });

            int moved_count = 0;
            for (int i = 0; i < kIterations; ++i)
            {
                std::string src = absl::StrCat("/p1/src_", i);
                std::string child = src + "/child.txt";
                REQUIRE(ops->vmkdir(src.c_str(), 0755, &ctx) == 0);
                create_and_write_file(*ops, child.c_str(), "data", ctx);

                int rc = ops->vrename(src.c_str(), "/p2/target", RenameFlags::kNone, &ctx);
                if (rc == 0)
                {
                    ++moved_count;
                    fuse_stat st{};
                    CHECK(ops->vgetattr(src.c_str(), &st, nullptr, &ctx) == -ENOENT);
                }
                else
                {
                    CHECK((rc == -ENOTEMPTY || rc == -ENOTDIR));
                    fuse_stat st{};
                    CHECK(ops->vgetattr(src.c_str(), &st, nullptr, &ctx) == 0);
                    CHECK(read_entire_file(*ops, child.c_str(), 4, ctx) == "data");
                    REQUIRE(ops->vunlink(child.c_str(), &ctx) == 0);
                    REQUIRE(ops->vrmdir(src.c_str(), &ctx) == 0);
                }
            }

            done.store(true, std::memory_order_relaxed);
            dir_churner.join();
            drainer_and_file_churner.join();

            INFO("First background error: " << first_error);
            CHECK(first_error.empty());
            CHECK(moved_count >= 0);

            // Clean up any leftover target/drained state and verify tree integrity (/p1 and /p2
            // both become cleanly removable with zero orphaned entries)
            for (const char* p : {"/p2/target", "/p2/drained"})
            {
                fuse_stat st{};
                if (ops->vgetattr(p, &st, nullptr, &ctx) == 0)
                {
                    if ((st.st_mode & S_IFMT) == S_IFDIR)
                    {
                        (void)ops->vunlink(absl::StrCat(p, "/child.txt").c_str(), &ctx);
                        (void)ops->vunlink(absl::StrCat(p, "/blocker").c_str(), &ctx);
                        CHECK(ops->vrmdir(p, &ctx) == 0);
                    }
                    else
                    {
                        CHECK(ops->vunlink(p, &ctx) == 0);
                    }
                }
            }
            CHECK(ops->vrmdir("/p1", &ctx) == 0);
            CHECK(ops->vrmdir("/p2", &ctx) == 0);
        }
    }

    TEST_CASE("Full format vgetpath canonicalizes case-insensitive paths and checks buffer bounds")
    {
        testing::TempDir temp_dir("securefs_vgetpath_");
        auto root = temp_dir.os_service();
        auto cs_ops
            = make_full_format_fuse_high_level_ops(root, make_params(false), MountOptions{});
        CHECK_FALSE(cs_ops->has_getpath());
        cs_ops.reset();

        testing::TempDir ci_dir("securefs_vgetpath_ci_");
        auto ci_root = ci_dir.os_service();
        auto ops = make_full_format_fuse_high_level_ops(ci_root, make_params(true), MountOptions{});
        CHECK(ops->has_getpath());
        auto ctx = make_ctx();

        REQUIRE(ops->vmkdir("/AlphaDir", 0755, &ctx) == 0);
        REQUIRE(ops->vmkdir("/AlphaDir/BetaSub", 0755, &ctx) == 0);
        create_and_write_file(*ops, "/AlphaDir/BetaSub/GammaFile.txt", "abc", ctx);

        char buf[256]{};
        CHECK(ops->vgetpath("/", buf, sizeof(buf), nullptr, &ctx) == 0);
        CHECK(std::string(buf) == "/");

        CHECK(ops->vgetpath("/alphadir", buf, sizeof(buf), nullptr, &ctx) == 0);
        CHECK(std::string(buf) == "/AlphaDir");

        const std::string expected_deep = "/AlphaDir/BetaSub/GammaFile.txt";
        CHECK(ops->vgetpath("/alphadir/BETASUB/gammafile.TXT", buf, sizeof(buf), nullptr, &ctx)
              == 0);
        CHECK(std::string(buf) == expected_deep);

        // Missing component returns -ENOENT
        CHECK(ops->vgetpath("/alphadir/missing/file", buf, sizeof(buf), nullptr, &ctx) == -ENOENT);

        // Buffer boundary checks: size == 0 and size == expected_deep.size() fail; +1 succeeds
        CHECK(ops->vgetpath("/alphadir/betasub/gammafile.txt", nullptr, 0, nullptr, &ctx)
              == -ENAMETOOLONG);
        std::vector<char> exact_no_nul(expected_deep.size(), '\0');
        CHECK(ops->vgetpath("/alphadir/betasub/gammafile.txt",
                            exact_no_nul.data(),
                            exact_no_nul.size(),
                            nullptr,
                            &ctx)
              == -ENAMETOOLONG);
        std::vector<char> exact_with_nul(expected_deep.size() + 1, 'X');
        CHECK(ops->vgetpath("/alphadir/betasub/gammafile.txt",
                            exact_with_nul.data(),
                            exact_with_nul.size(),
                            nullptr,
                            &ctx)
              == 0);
        CHECK(std::string(exact_with_nul.data()) == expected_deep);
    }

    TEST_CASE("Full format absolute, relative, and empty symlink target resolution")
    {
        testing::TempDir temp_dir("securefs_symlinks_");
        auto root = temp_dir.os_service();
        auto ops = make_full_format_fuse_high_level_ops(root, make_params(), MountOptions{});
        auto ctx = make_ctx();

        REQUIRE(ops->vmkdir("/realdir", 0755, &ctx) == 0);
        REQUIRE(ops->vmkdir("/sub", 0755, &ctx) == 0);
        create_and_write_file(*ops, "/realdir/child.txt", "target-payload", ctx);

        // Relative symlink resolves relative to parent directory
        REQUIRE(ops->vsymlink("../realdir/child.txt", "/sub/rel_file", &ctx) == 0);
        CHECK(read_entire_file(*ops, "/sub/rel_file", 14, ctx) == "target-payload");

        // Empty symlink target returns -ENOENT on resolve_last_symlink=true and throws
        // VFSException(ENOENT) when traversed as an intermediate directory via open_base
        REQUIRE(ops->vsymlink("", "/sub/emptylink", &ctx) == 0);
        fuse_stat st{};
        try
        {
            (void)ops->vgetattr("/sub/emptylink/anything", &st, nullptr, &ctx);
            FAIL("Expected VFSException(ENOENT)");
        }
        catch (const VFSException& ex)
        {
            CHECK(ex.error_number() == ENOENT);
        }
        fuse_file_info info{};
        info.flags = O_RDONLY;
        CHECK(ops->vopen("/sub/emptylink", &info, &ctx) == -ENOENT);

        if (!is_windows())
        {
            // Absolute symlink as intermediate directory and as final target
            REQUIRE(ops->vsymlink("/realdir", "/sub/absdir", &ctx) == 0);
            CHECK(read_entire_file(*ops, "/sub/absdir/child.txt", 14, ctx) == "target-payload");

            REQUIRE(ops->vsymlink("/realdir/child.txt", "/sub/absfile", &ctx) == 0);
            CHECK(read_entire_file(*ops, "/sub/absfile", 14, ctx) == "target-payload");

            // Symlink pointing to "/"
            REQUIRE(ops->vsymlink("/", "/sub/rootlink", &ctx) == 0);
            CHECK(read_entire_file(*ops, "/sub/rootlink/realdir/child.txt", 14, ctx)
                  == "target-payload");
        }
        else
        {
            CHECK(ops->vsymlink("/realdir", "/sub/absdir", &ctx) == -EINVAL);
        }
    }

    TEST_CASE("Full format configuration options: store_time, max_padding, legacy v1, read_only, "
              "disable_verification, owner_override")
    {
        SUBCASE("store_time=true, max_padding=64, legacy_file_table_io=true, and owner_override")
        {
            testing::TempDir temp_dir("securefs_cfg_");
            auto root = temp_dir.os_service();
            auto params = make_params(false, true, 64, true);

            MountOptions mount_options;
            mount_options.set_uid_override(1234);
            mount_options.set_gid_override(5678);

            auto ctx = make_ctx(10, 20);
            {
                auto ops = make_full_format_fuse_high_level_ops(root, params, mount_options);
                create_and_write_file(*ops, "/padded.bin", "hello padded world", ctx);

                const fuse_timespec ts[2] = {{1700000300, 11}, {1700000200, 22}};
                REQUIRE(ops->vutimens("/padded.bin", ts, nullptr, &ctx) == 0);

                fuse_stat st{};
                REQUIRE(ops->vgetattr("/padded.bin", &st, nullptr, &ctx) == 0);
                CHECK(st.st_uid == 1234);
                CHECK(st.st_gid == 5678);
                CHECK(get_atim(st).tv_sec == 1700000300);
                CHECK(get_mtim(st).tv_sec == 1700000200);

                fuse_file_info info{};
                info.flags = O_RDONLY;
                REQUIRE(ops->vopen("/padded.bin", &info, &ctx) == 0);
                fuse_stat fst{};
                REQUIRE(ops->vgetattr("/padded.bin", &fst, &info, &ctx) == 0);
                CHECK(fst.st_uid == 1234);
                CHECK(fst.st_gid == 5678);
                REQUIRE(ops->vrelease("/padded.bin", &info, &ctx) == 0);
            }

            // Reopen and verify persisted timestamps before read, then verify persisted content
            auto reopened = make_full_format_fuse_high_level_ops(root, params, MountOptions{});
            fuse_stat st{};
            REQUIRE(reopened->vgetattr("/padded.bin", &st, nullptr, &ctx) == 0);
            CHECK(get_atim(st).tv_sec == 1700000300);
            CHECK(get_mtim(st).tv_sec == 1700000200);
            CHECK(read_entire_file(*reopened, "/padded.bin", 18, ctx) == "hello padded world");
        }

        SUBCASE("read_only=true reads persisted files without creating lockfile")
        {
            testing::TempDir temp_dir("securefs_ro_");
            auto root = temp_dir.os_service();
            auto params = make_params(false, false, 0, false);
            auto ctx = make_ctx();

            {
                auto ops = make_full_format_fuse_high_level_ops(root, params, MountOptions{});
                create_and_write_file(*ops, "/readme.txt", "readonly-content", ctx);
            }

            MountOptions ro_opts;
            ro_opts.set_read_only(true);
            auto ro_ops = make_full_format_fuse_high_level_ops(root, params, ro_opts);
            CHECK(read_entire_file(*ro_ops, "/readme.txt", 16, ctx) == "readonly-content");
            fuse_stat lock_st{};
            CHECK_FALSE(root->stat(RepoLocker::kLockFileName, &lock_st));
        }

        SUBCASE("disable_verification=true ignores tampered ciphertext while verification=true "
                "rejects it")
        {
            testing::TempDir temp_dir("securefs_verify_");
            auto root = temp_dir.os_service();
            auto params = make_params(false, false, 0, false);
            auto ctx = make_ctx();

            {
                auto ops = make_full_format_fuse_high_level_ops(root, params, MountOptions{});
                create_and_write_file(*ops, "/data.bin", "authentic-payload", ctx);
            }

            // Locate the non-root, non-.meta data file in the v2 directory layout and flip 1 byte
            std::string target_file;
            const std::string root_hex = hexify(kRootId.data(), kRootId.size());
            const std::string root_rel
                = absl::StrCat(root_hex.substr(0, 2), "/", root_hex.substr(2));
            root->recursive_traverse(".",
                                     [&](const std::string& dir, const std::string& name, int type)
                                     {
                                         if (type != S_IFREG)
                                             return;
                                         if (absl::EndsWith(name, ".meta"))
                                             return;
                                         std::string_view clean_dir = absl::StripPrefix(dir, "./");
                                         std::string rel = clean_dir.empty() || clean_dir == "."
                                             ? name
                                             : absl::StrCat(clean_dir, "/", name);
                                         if (rel != root_rel)
                                             target_file = rel;
                                     });
            REQUIRE_FALSE(target_file.empty());
            {
                auto s = root->open_file_stream(target_file, O_RDWR, 0);
                REQUIRE(s->size() > 0);
                byte b = 0;
                REQUIRE(s->read(&b, s->size() - 1, 1) == 1);
                b ^= 0x01;
                s->write(&b, s->size() - 1, 1);
                s->flush();
            }

            // With verification enabled, reading throws MessageVerificationException
            {
                auto ops = make_full_format_fuse_high_level_ops(root, params, MountOptions{});
                fuse_file_info info{};
                info.flags = O_RDONLY;
                REQUIRE(ops->vopen("/data.bin", &info, &ctx) == 0);
                char buf[32]{};
                CHECK_THROWS_AS(ops->vread("/data.bin", buf, 17, 0, &info, &ctx),
                                MessageVerificationException);
                REQUIRE(ops->vrelease("/data.bin", &info, &ctx) == 0);
            }

            // With disable_verification=true, reading succeeds without throwing
            {
                MountOptions no_verify_opts;
                no_verify_opts.set_disable_verification(true);
                auto ops = make_full_format_fuse_high_level_ops(root, params, no_verify_opts);
                fuse_file_info info{};
                info.flags = O_RDONLY;
                REQUIRE(ops->vopen("/data.bin", &info, &ctx) == 0);
                char buf[32]{};
                CHECK(ops->vread("/data.bin", buf, 17, 0, &info, &ctx) == 17);
                REQUIRE(ops->vrelease("/data.bin", &info, &ctx) == 0);
            }
        }

        SUBCASE("Negative offset/len rejected with -EINVAL in Full FUSE ops")
        {
            testing::TempDir temp_dir("securefs_full_neg_off_");
            auto root = temp_dir.os_service();
            auto params = make_params(false);
            auto ops = make_full_format_fuse_high_level_ops(root, params, MountOptions{});
            auto ctx = make_ctx();

            fuse_file_info info{};
            REQUIRE(ops->vcreate("/f.bin", 0644, &info, &ctx) == 0);
            char buf[8]{};
            CHECK(ops->vread("/f.bin", buf, sizeof(buf), -1, &info, &ctx) == -EINVAL);
            CHECK(ops->vwrite("/f.bin", "abc", 3, -1, &info, &ctx) == -EINVAL);
            CHECK(ops->vtruncate("/f.bin", -1, &info, &ctx) == -EINVAL);
            REQUIRE(ops->vrelease("/f.bin", &info, &ctx) == 0);
            CHECK(ops->vtruncate("/f.bin", -1, nullptr, &ctx) == -EINVAL);
        }

        SUBCASE("nullpath_ok: vgetattr, vtruncate, vchmod, vchown, vutimens with path == nullptr "
                "on open and unlinked files and directories")
        {
            for (bool store_time : {false, true})
            {
                CAPTURE(store_time);
                testing::TempDir temp_dir("securefs_full_nullpath_");
                auto root = temp_dir.os_service();
                auto params = make_params(false, store_time);
                auto ops = make_full_format_fuse_high_level_ops(root, params, MountOptions{});
                auto ctx = make_ctx();

                fuse_timespec times[2]{};
                times[0].tv_sec = 1700000111;
                times[0].tv_nsec = 0;
                times[1].tv_sec = 1700000222;
                times[1].tv_nsec = 0;

                // Both path == nullptr and info == nullptr -> -EINVAL
                fuse_stat st{};
                CHECK(ops->vgetattr(nullptr, &st, nullptr, &ctx) == -EINVAL);
                CHECK(ops->vtruncate(nullptr, 0, nullptr, &ctx) == -EINVAL);
                CHECK(ops->vchmod(nullptr, 0644, nullptr, &ctx) == -EINVAL);
                CHECK(ops->vchown(nullptr, 1000, 1000, nullptr, &ctx) == -EINVAL);
                CHECK(ops->vutimens(nullptr, times, nullptr, &ctx) == -EINVAL);

                // Open regular file, then unlink it while open
                fuse_file_info fi{};
                REQUIRE(ops->vcreate("/unlinked.bin", 0644, &fi, &ctx) == 0);
                REQUIRE(ops->vwrite(nullptr, "hello world", 11, 0, &fi, &ctx) == 11);
                REQUIRE(ops->vunlink("/unlinked.bin", &ctx) == 0);
                CHECK(ops->vgetattr("/unlinked.bin", &st, nullptr, &ctx) == -ENOENT);

                REQUIRE(ops->vgetattr(nullptr, &st, &fi, &ctx) == 0);
                CHECK(st.st_size == 11);
                CHECK((st.st_mode & S_IFMT) == S_IFREG);

                REQUIRE(ops->vtruncate(nullptr, 5, &fi, &ctx) == 0);
                REQUIRE(ops->vgetattr(nullptr, &st, &fi, &ctx) == 0);
                CHECK(st.st_size == 5);

                // chmod must update permission bits while preserving S_IFMT
                REQUIRE(ops->vchmod(nullptr, S_IFDIR | 0600, &fi, &ctx) == 0);
                REQUIRE(ops->vgetattr(nullptr, &st, &fi, &ctx) == 0);
                CHECK((st.st_mode & 0777) == 0600);
                CHECK((st.st_mode & S_IFMT) == S_IFREG);

                REQUIRE(ops->vchown(nullptr, 1234, 5678, &fi, &ctx) == 0);
                REQUIRE(ops->vgetattr(nullptr, &st, &fi, &ctx) == 0);
                CHECK(st.st_uid == 1234);
                CHECK(st.st_gid == 5678);
                REQUIRE(ops->vchown(nullptr, static_cast<fuse_uid_t>(-1), 9012, &fi, &ctx) == 0);
                REQUIRE(ops->vgetattr(nullptr, &st, &fi, &ctx) == 0);
                CHECK(st.st_uid == 1234);
                CHECK(st.st_gid == 9012);

                REQUIRE(ops->vutimens(nullptr, times, &fi, &ctx) == 0);
                REQUIRE(ops->vgetattr(nullptr, &st, &fi, &ctx) == 0);
                CHECK(get_mtim(st).tv_sec == 1700000222);
                if (store_time)
                {
                    CHECK(get_atim(st).tv_sec == 1700000111);
                }
                REQUIRE(ops->vrelease(nullptr, &fi, &ctx) == 0);

                // Open directory, then rmdir it while open
                REQUIRE(ops->vmkdir("/unlinked_dir", 0755, &ctx) == 0);
                fuse_file_info dir_fi{};
                REQUIRE(ops->vopendir("/unlinked_dir", &dir_fi, &ctx) == 0);
                REQUIRE(ops->vrmdir("/unlinked_dir", &ctx) == 0);
                CHECK(ops->vgetattr("/unlinked_dir", &st, nullptr, &ctx) == -ENOENT);

                REQUIRE(ops->vgetattr(nullptr, &st, &dir_fi, &ctx) == 0);
                CHECK((st.st_mode & S_IFMT) == S_IFDIR);

                REQUIRE(ops->vchmod(nullptr, S_IFREG | 0700, &dir_fi, &ctx) == 0);
                REQUIRE(ops->vgetattr(nullptr, &st, &dir_fi, &ctx) == 0);
                CHECK((st.st_mode & 0777) == 0700);
                CHECK((st.st_mode & S_IFMT) == S_IFDIR);

                REQUIRE(ops->vchown(nullptr, 2345, 6789, &dir_fi, &ctx) == 0);
                REQUIRE(ops->vgetattr(nullptr, &st, &dir_fi, &ctx) == 0);
                CHECK(st.st_uid == 2345);
                CHECK(st.st_gid == 6789);

                REQUIRE(ops->vutimens(nullptr, times, &dir_fi, &ctx) == 0);
                REQUIRE(ops->vgetattr(nullptr, &st, &dir_fi, &ctx) == 0);
                CHECK(get_mtim(st).tv_sec == 1700000222);

                // Truncating an open directory handle must return -EISDIR cleanly
                CHECK(ops->vtruncate(nullptr, 0, &dir_fi, &ctx) == -EISDIR);
                REQUIRE(ops->vreleasedir(nullptr, &dir_fi, &ctx) == 0);

                // Path-based truncate on a directory also returns -EISDIR
                REQUIRE(ops->vmkdir("/dir_trunc", 0755, &ctx) == 0);
                CHECK(ops->vtruncate("/dir_trunc", 0, nullptr, &ctx) == -EISDIR);
            }
        }

        SUBCASE("CreateCommand eagerly initializes Full root with custom config inside data_dir "
                "and cleans up config on failure")
        {
            testing::TempDir temp_dir("securefs_full_create_root_");
            const std::string data_dir = temp_dir.path() + "/repo";
            const std::string custom_cfg = data_dir + "/custom.pb";

            std::vector<std::string> args = {
                "securefs",
                "create",
                "-f",
                "full",
                "--pass",
                "secret123",
                "--argon2-t",
                "1",
                "--argon2-m",
                "64",
                "--argon2-p",
                "1",
                "--config",
                custom_cfg,
                data_dir,
            };
            std::vector<const char*> argv;
            for (const auto& a : args)
                argv.push_back(a.c_str());

            REQUIRE(commands_main(static_cast<int>(argv.size()), argv.data()) == 0);

            auto os = std::make_shared<OSService>(data_dir);
            const std::string root_hex = hexify(kRootId.data(), kRootId.size());
            const std::string root_rel
                = absl::StrCat(root_hex.substr(0, 2), "/", root_hex.substr(2));
            fuse_stat st{};
            CHECK(os->stat("custom.pb", &st));
            CHECK(os->stat(root_rel, &st));
            CHECK(os->stat(root_rel + ".meta", &st));

            // If kRootId already exists (forcing initialize_empty_root to fail with EEXIST),
            // CreateCommand cleans up the newly created config file.
            const std::string second_cfg = data_dir + "/second.pb";
            args[args.size() - 2] = second_cfg;
            argv.clear();
            for (const auto& a : args)
                argv.push_back(a.c_str());
            CHECK(commands_main(static_cast<int>(argv.size()), argv.data()) != 0);
            CHECK_FALSE(os->stat("second.pb", &st));
        }

        SUBCASE("FUSE 3 vrename flags (kNoReplace, kExchange, invalid) and vfsyncdir")
        {
            auto read_file = [](FuseHighLevelOpsBase& ops,
                                const char* path,
                                const fuse_context& ctx) -> std::string
            {
                fuse_stat st{};
                REQUIRE(ops.vgetattr(path, &st, nullptr, &ctx) == 0);
                fuse_file_info fi{};
                fi.flags = O_RDONLY;
                REQUIRE(ops.vopen(path, &fi, &ctx) == 0);
                std::string out(static_cast<size_t>(st.st_size), '\0');
                if (!out.empty())
                {
                    REQUIRE(ops.vread(path, out.data(), out.size(), 0, &fi, &ctx)
                            == static_cast<int>(out.size()));
                }
                REQUIRE(ops.vrelease(path, &fi, &ctx) == 0);
                return out;
            };
            auto write_file = [](FuseHighLevelOpsBase& ops,
                                 const char* path,
                                 std::string_view data,
                                 const fuse_context& ctx)
            {
                fuse_file_info fi{};
                REQUIRE(ops.vcreate(path, 0644, &fi, &ctx) == 0);
                if (!data.empty())
                {
                    REQUIRE(ops.vwrite(path, data.data(), data.size(), 0, &fi, &ctx)
                            == static_cast<int>(data.size()));
                }
                REQUIRE(ops.vrelease(path, &fi, &ctx) == 0);
            };

            // 1. Case-sensitive repo: kNoReplace, kExchange, cycle detection, and vfsyncdir
            {
                testing::TempDir temp_dir("securefs_full_rename_flags_");
                auto root = temp_dir.os_service();
                auto ops = make_full_format_fuse_high_level_ops(
                    root, make_params(false), MountOptions{});
                auto ctx = make_ctx();

                // Invalid combined / unknown flags fail with -EINVAL
                CHECK(ops->vrename("/a", "/b", static_cast<RenameFlags>(3), &ctx) == -EINVAL);
                CHECK(ops->vrename("/a", "/b", static_cast<RenameFlags>(4), &ctx) == -EINVAL);

                // Root and oversized component guards
                CHECK(ops->vrename("/", "/b", RenameFlags::kNoReplace, &ctx) == -EBUSY);
                CHECK(ops->vrename("/a", "/", RenameFlags::kExchange, &ctx) == -EBUSY);
                const std::string too_long
                    = "/" + std::string(Directory::MAX_FILENAME_LENGTH + 1, 'x');
                CHECK(ops->vrename("/a", too_long.c_str(), RenameFlags::kNoReplace, &ctx)
                      == -ENAMETOOLONG);

                // kNoReplace: absent dest succeeds, existing dest -> -EEXIST, same-file -> -EEXIST,
                // missing source -> -ENOENT
                write_file(*ops, "/src.txt", "alpha", ctx);
                write_file(*ops, "/existing.txt", "beta", ctx);
                CHECK(ops->vrename("/missing.txt", "/new.txt", RenameFlags::kNoReplace, &ctx)
                      == -ENOENT);
                CHECK(ops->vrename("/src.txt", "/existing.txt", RenameFlags::kNoReplace, &ctx)
                      == -EEXIST);
                CHECK(ops->vrename("/src.txt", "/src.txt", RenameFlags::kNoReplace, &ctx)
                      == -EEXIST);
                CHECK(read_file(*ops, "/src.txt", ctx) == "alpha");
                CHECK(read_file(*ops, "/existing.txt", ctx) == "beta");

                REQUIRE(ops->vrename("/src.txt", "/moved.txt", RenameFlags::kNoReplace, &ctx) == 0);
                fuse_stat st{};
                CHECK(ops->vgetattr("/src.txt", &st, nullptr, &ctx) == -ENOENT);
                CHECK(read_file(*ops, "/moved.txt", ctx) == "alpha");

                // kExchange: file <-> file
                REQUIRE(ops->vrename("/moved.txt", "/existing.txt", RenameFlags::kExchange, &ctx)
                        == 0);
                CHECK(read_file(*ops, "/moved.txt", ctx) == "beta");
                CHECK(read_file(*ops, "/existing.txt", ctx) == "alpha");

                // kExchange: missing source or dest -> -ENOENT
                CHECK(ops->vrename("/moved.txt", "/no_such.txt", RenameFlags::kExchange, &ctx)
                      == -ENOENT);
                CHECK(ops->vrename("/no_such.txt", "/moved.txt", RenameFlags::kExchange, &ctx)
                      == -ENOENT);

                // kExchange: file <-> dir
                REQUIRE(ops->vmkdir("/d1", 0755, &ctx) == 0);
                write_file(*ops, "/d1/inside.txt", "nested", ctx);
                REQUIRE(ops->vrename("/moved.txt", "/d1", RenameFlags::kExchange, &ctx) == 0);
                CHECK(ops->vgetattr("/moved.txt", &st, nullptr, &ctx) == 0);
                CHECK((st.st_mode & S_IFMT) == S_IFDIR);
                CHECK(read_file(*ops, "/moved.txt/inside.txt", ctx) == "nested");
                CHECK(ops->vgetattr("/d1", &st, nullptr, &ctx) == 0);
                CHECK((st.st_mode & S_IFMT) == S_IFREG);
                CHECK(read_file(*ops, "/d1", ctx) == "beta");

                // kExchange: cross-directory file <-> dir and dir <-> dir
                REQUIRE(ops->vmkdir("/d2", 0755, &ctx) == 0);
                REQUIRE(ops->vmkdir("/d2/sub", 0755, &ctx) == 0);
                write_file(*ops, "/d2/sub/leaf.txt", "leaf", ctx);
                REQUIRE(ops->vrename("/moved.txt", "/d2/sub", RenameFlags::kExchange, &ctx) == 0);
                CHECK(read_file(*ops, "/moved.txt/leaf.txt", ctx) == "leaf");
                CHECK(read_file(*ops, "/d2/sub/inside.txt", ctx) == "nested");

                // kExchange: hardlinks pointing to the same inode -> no-op 0
                REQUIRE(ops->vlink("/d1", "/d1_link", &ctx) == 0);
                CHECK(ops->vrename("/d1", "/d1_link", RenameFlags::kExchange, &ctx) == 0);
                CHECK(read_file(*ops, "/d1", ctx) == "beta");
                CHECK(read_file(*ops, "/d1_link", ctx) == "beta");

                // Multi-level directory <-> descendant cycle checks in BOTH directions -> -EINVAL
                REQUIRE(ops->vmkdir("/anc", 0755, &ctx) == 0);
                REQUIRE(ops->vmkdir("/anc/mid", 0755, &ctx) == 0);
                REQUIRE(ops->vmkdir("/anc/mid/desc", 0755, &ctx) == 0);
                write_file(*ops, "/anc/mid/file.txt", "deep", ctx);
                CHECK(ops->vrename("/anc", "/anc/mid/desc", RenameFlags::kExchange, &ctx)
                      == -EINVAL);
                CHECK(ops->vrename("/anc/mid/desc", "/anc", RenameFlags::kExchange, &ctx)
                      == -EINVAL);
                CHECK(ops->vrename("/anc", "/anc/mid/file.txt", RenameFlags::kExchange, &ctx)
                      == -EINVAL);
                CHECK(ops->vrename("/anc/mid/file.txt", "/anc", RenameFlags::kExchange, &ctx)
                      == -EINVAL);
                CHECK(ops->vrename("/anc", "/anc/mid/new_child", RenameFlags::kNoReplace, &ctx)
                      == -EINVAL);
                // Tree must remain intact after rejected cycles
                CHECK(read_file(*ops, "/anc/mid/file.txt", ctx) == "deep");

                // vfsyncdir: succeeds on directory handle, returns -ENOTDIR on regular file handle
                fuse_file_info dir_fi{};
                REQUIRE(ops->vopendir("/anc", &dir_fi, &ctx) == 0);
                CHECK(ops->vfsyncdir("/anc", 0, &dir_fi, &ctx) == 0);
                CHECK(ops->vfsyncdir(nullptr, 1, &dir_fi, &ctx) == 0);
                REQUIRE(ops->vreleasedir("/anc", &dir_fi, &ctx) == 0);

                fuse_file_info file_fi{};
                file_fi.flags = O_RDONLY;
                REQUIRE(ops->vopen("/d1", &file_fi, &ctx) == 0);
                CHECK(ops->vfsyncdir("/d1", 0, &file_fi, &ctx) == -ENOTDIR);
                REQUIRE(ops->vrelease("/d1", &file_fi, &ctx) == 0);
            }

            // 2. Case-insensitive repo: "Foo" -> "foo" under kNoReplace (-EEXIST) and kExchange (0)
            {
                testing::TempDir temp_dir("securefs_full_ci_rename_flags_");
                auto root = temp_dir.os_service();
                auto ops
                    = make_full_format_fuse_high_level_ops(root, make_params(true), MountOptions{});
                auto ctx = make_ctx();

                write_file(*ops, "/Foo", "case_data", ctx);
                write_file(*ops, "/Bar", "bar_data", ctx);
                CHECK(ops->vrename("/Foo", "/foo", RenameFlags::kNoReplace, &ctx) == -EEXIST);
                CHECK(ops->vrename("/Foo", "/foo", RenameFlags::kExchange, &ctx) == 0);
                CHECK(read_file(*ops, "/Foo", ctx) == "case_data");

                // Swapping two distinct entries preserves their existing stored names while
                // swapping their targets
                REQUIRE(ops->vrename("/foo", "/bar", RenameFlags::kExchange, &ctx) == 0);
                CHECK(read_file(*ops, "/Foo", ctx) == "bar_data");
                CHECK(read_file(*ops, "/Bar", ctx) == "case_data");
            }
        }
    }

    TEST_CASE("Full format concurrent cross-directory rename stays acyclic and deadlock-free")
    {
        for (RenameFlags mode : {RenameFlags::kNone, RenameFlags::kExchange})
        {
            CAPTURE(static_cast<unsigned int>(mode));
            for (int round = 0; round < 32; ++round)
            {
                CAPTURE(round);
                testing::TempDir temp_dir("securefs_full_conc_cycle_");
                auto root = temp_dir.os_service();
                auto ops = make_full_format_fuse_high_level_ops(
                    root, make_params(false), MountOptions{});
                auto ctx = make_ctx();

                REQUIRE(ops->vmkdir("/a", 0755, &ctx) == 0);
                REQUIRE(ops->vmkdir("/b", 0755, &ctx) == 0);
                auto touch = [&](const char* path)
                {
                    fuse_file_info fi{};
                    REQUIRE(ops->vcreate(path, 0644, &fi, &ctx) == 0);
                    REQUIRE(ops->vrelease(path, &fi, &ctx) == 0);
                };
                touch("/a/marker_a");
                touch("/b/marker_b");
                if (mode == RenameFlags::kExchange)
                {
                    REQUIRE(ops->vmkdir("/a/child", 0755, &ctx) == 0);
                    REQUIRE(ops->vmkdir("/b/child", 0755, &ctx) == 0);
                }

                std::atomic<int> ready{0};
                std::atomic<bool> go{false};
                auto run_rename = [&](const char* from, const char* to) -> int
                {
                    ready.fetch_add(1, std::memory_order_acq_rel);
                    while (!go.load(std::memory_order_acquire))
                    {
                        std::this_thread::yield();
                    }
                    try
                    {
                        return ops->vrename(from, to, mode, &ctx);
                    }
                    catch (const ExceptionBase& e)
                    {
                        return -e.error_number();
                    }
                };

                int rc1 = 0;
                int rc2 = 0;
                std::thread t1([&]() { rc1 = run_rename("/a", "/b/child"); });
                std::thread t2([&]() { rc2 = run_rename("/b", "/a/child"); });
                while (ready.load(std::memory_order_acquire) < 2)
                {
                    std::this_thread::yield();
                }
                go.store(true, std::memory_order_release);
                t1.join();
                t2.join();

                // At most one conflicting cross-directory move may succeed (exactly one wins, the
                // second observes either -ENOENT or -EINVAL — never creating a disconnected cycle).
                const int successes = (rc1 == 0 ? 1 : 0) + (rc2 == 0 ? 1 : 0);
                REQUIRE(successes == 1);
                const int loser_rc = (rc1 == 0) ? rc2 : rc1;
                CHECK((loser_rc == -ENOENT || loser_rc == -EINVAL));

                // Both original subtrees' markers must remain reachable from "/".
                fuse_stat st{};
                if (rc1 == 0)
                {
                    // "/a" moved to "/b/child"
                    CHECK(ops->vgetattr("/b/marker_b", &st, nullptr, &ctx) == 0);
                    CHECK(ops->vgetattr("/b/child/marker_a", &st, nullptr, &ctx) == 0);
                }
                else
                {
                    // "/b" moved to "/a/child"
                    CHECK(ops->vgetattr("/a/marker_a", &st, nullptr, &ctx) == 0);
                    CHECK(ops->vgetattr("/a/child/marker_b", &st, nullptr, &ctx) == 0);
                }
            }
        }
    }
}    // namespace
}    // namespace securefs::full_format
