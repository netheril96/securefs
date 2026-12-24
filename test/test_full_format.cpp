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

#include <cerrno>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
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
        CHECK(ops->vgetattr("/nonempty", &st, &ctx) == 0);
        CHECK((st.st_mode & S_IFMT) == S_IFDIR);
        CHECK(ops->vgetattr("/nonempty/child.txt", &st, &ctx) == 0);
        CHECK(read_entire_file(*ops, "/nonempty/child.txt", 7, ctx) == "keep-me");

        // Regular file returns -ENOTDIR and keeps file intact
        CHECK(ops->vrmdir("/plain.txt", &ctx) == -ENOTDIR);
        CHECK(ops->vgetattr("/plain.txt", &st, &ctx) == 0);
        CHECK(read_entire_file(*ops, "/plain.txt", 9, ctx) == "file-data");

        // Missing path returns -ENOENT
        CHECK(ops->vrmdir("/does_not_exist", &ctx) == -ENOENT);

        // Emptying directory then calling vrmdir succeeds
        REQUIRE(ops->vunlink("/nonempty/child.txt", &ctx) == 0);
        CHECK(ops->vrmdir("/nonempty", &ctx) == 0);
        CHECK(ops->vgetattr("/nonempty", &st, &ctx) == -ENOENT);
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
            (void)ops->vgetattr("/sub/emptylink/anything", &st, &ctx);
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
                REQUIRE(ops->vutimens("/padded.bin", ts, &ctx) == 0);

                fuse_stat st{};
                REQUIRE(ops->vgetattr("/padded.bin", &st, &ctx) == 0);
                CHECK(st.st_uid == 1234);
                CHECK(st.st_gid == 5678);
                CHECK(get_atim(st).tv_sec == 1700000300);
                CHECK(get_mtim(st).tv_sec == 1700000200);

                fuse_file_info info{};
                info.flags = O_RDONLY;
                REQUIRE(ops->vopen("/padded.bin", &info, &ctx) == 0);
                fuse_stat fst{};
                REQUIRE(ops->vfgetattr("/padded.bin", &fst, &info, &ctx) == 0);
                CHECK(fst.st_uid == 1234);
                CHECK(fst.st_gid == 5678);
                REQUIRE(ops->vrelease("/padded.bin", &info, &ctx) == 0);
            }

            // Reopen and verify persisted timestamps before read, then verify persisted content
            auto reopened = make_full_format_fuse_high_level_ops(root, params, MountOptions{});
            fuse_stat st{};
            REQUIRE(reopened->vgetattr("/padded.bin", &st, &ctx) == 0);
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
            CHECK(ops->vftruncate("/f.bin", -1, &info, &ctx) == -EINVAL);
            REQUIRE(ops->vrelease("/f.bin", &info, &ctx) == 0);
            CHECK(ops->vtruncate("/f.bin", -1, &ctx) == -EINVAL);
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
    }
}    // namespace
}    // namespace securefs::full_format
