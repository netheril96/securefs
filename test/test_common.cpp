#include "test_common.h"
#include "crypto.h"
#include "exceptions.h"
#include "fuse_high_level_ops_base.h"
#include "logger.h"
#include "myutils.h"
#include "stat_workaround.h"

#include <cryptopp/osrng.h>
#include <fuse.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <exception>
#include <initializer_list>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

std::mt19937& get_random_number_engine()
{
    struct Initializer
    {
        std::mt19937 mt;

        Initializer()
        {
            uint32_t data[64];
            const char* seed = std::getenv("SECUREFS_TEST_SEED");
            if (seed && seed[0])
            {
                securefs::parse_hex(seed, reinterpret_cast<unsigned char*>(data), sizeof(data));
            }
            else
            {
                CryptoPP::OS_GenerateRandomBlock(
                    false, reinterpret_cast<unsigned char*>(data), sizeof(data));
            }
            INFO_LOG("Random seed: %s",
                     securefs::hexify(reinterpret_cast<const unsigned char*>(data), sizeof(data))
                         .c_str());
            std::seed_seq seq(std::begin(data), std::end(data));
            mt.seed(seq);
        }
    };

    static thread_local Initializer initializer;
    return initializer.mt;
}

namespace securefs::testing
{
namespace
{
    constexpr const char* kTempRootDir = "tmp";

    // Removes all files and subdirectories under rel_dir (relative to dir_service) without
    // following symlinks. Handles Unix d_type == DT_UNKNOWN (type == 0) via stat() fallback and
    // closes each DirectoryTraverser before recursing or removing child directories.
    void remove_tree_contents(const OSService& dir_service, const std::string& rel_dir)
    {
        std::vector<std::string> files;
        std::vector<std::string> subdirs;
        {
            auto traverser = dir_service.create_traverser(rel_dir.empty() ? "." : rel_dir);
            std::string name;
            fuse_stat st{};
            while (traverser->next(&name, &st))
            {
                if (name == "." || name == "..")
                {
                    continue;
                }
                std::string child = rel_dir.empty() ? name : absl::StrCat(rel_dir, "/", name);
                int type = S_IFMT & st.st_mode;
                if (type == 0)
                {
                    fuse_stat full_st{};
                    if (dir_service.stat(child, &full_st))
                    {
                        type = S_IFMT & full_st.st_mode;
                    }
                }
                if (type == S_IFDIR)
                {
                    subdirs.push_back(std::move(child));
                }
                else
                {
                    files.push_back(std::move(child));
                }
            }
        }
        for (const auto& file : files)
        {
            dir_service.remove_file_nothrow(file);
        }
        for (const auto& subdir : subdirs)
        {
            remove_tree_contents(dir_service, subdir);
            dir_service.remove_directory_nothrow(subdir);
        }
    }
}    // namespace

TempDir::TempDir(std::string_view prefix)
{
    if (prefix.find_first_of(std::string_view("/\\\0", 3)) != std::string_view::npos)
    {
        throwInvalidArgumentException("TempDir prefix must not contain path separators or NUL");
    }

    // Initialize OSService::get_default() before registering std::atexit so the static OSService
    // outlives the exit callback (C++ destroys statics and runs atexit handlers in LIFO order).
    const OSService& default_os = OSService::get_default();
    static std::once_flag cleanup_registered;
    std::call_once(
        cleanup_registered,
        []()
        {
            std::atexit([]() { OSService::get_default().remove_directory_nothrow(kTempRootDir); });
        });

    // Keep path_ relative ("tmp/<name>"): never use OSService::norm_path_narrowed here because on
    // Windows its "\\?\" prefix disables '/' -> '\' normalization and breaks tmp.path() + "/..."
    // callers (e.g. _wfopen, Logger, SQLiteDB).
    constexpr int kMaxAttempts = 128;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt)
    {
        default_os.ensure_directory(kTempRootDir, 0755);
        std::string candidate = absl::StrCat(kTempRootDir, "/", OSService::temp_name(prefix, ""));
        try
        {
            default_os.mkdir(candidate, 0755);
            path_ = std::move(candidate);
            return;
        }
        catch (const ExceptionBase& e)
        {
            if (e.error_number() == EEXIST || e.error_number() == ENOENT)
            {
                continue;
            }
            throw;
        }
    }
    throw_runtime_error("Failed to create unique temporary directory");
}

TempDir::~TempDir() noexcept
{
    if (path_.empty())
    {
        return;
    }
    try
    {
        {
            OSService dir_service(path_);
            remove_tree_contents(dir_service, "");
        }
        // dir_service must be closed before removing path_ so its root handle does not block
        // RemoveDirectoryW on Windows.
        if (!OSService::get_default().remove_directory_nothrow(path_))
        {
            WARN_LOG("Failed to remove temporary directory %s", path_.c_str());
        }
    }
    catch (const std::exception& e)
    {
        try
        {
            WARN_LOG("Failed to remove temporary directory %s: %s", path_.c_str(), e.what());
        }
        catch (...)
        {
        }
    }
    catch (...)
    {
    }
}

std::shared_ptr<OSService> TempDir::os_service() const
{
    return std::make_shared<OSService>(path_);
}

std::string read_all_file(const OSService& os, const std::string& rel_path)
{
    return os.open_file_stream(rel_path, O_RDONLY, 0)->as_string();
}

namespace
{
    constexpr std::string_view kLongFileNameExample1
        = "✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅"
          "✅"
          "✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅✅";
    static_assert(kLongFileNameExample1.size() > 240 && kLongFileNameExample1.size() < 255);

    constexpr std::string_view kLongFileNameExample2 = "🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️";
    static_assert(kLongFileNameExample2.size() > 240 && kLongFileNameExample2.size() < 255);

    using ListDirResult = std::vector<std::pair<std::string, fuse_stat>>;
    ListDirResult listdir(FuseHighLevelOpsBase& op, const char* path)
    {
        ListDirResult result;
        fuse_file_info info{};
        REQUIRE(op.vopendir(path, &info, nullptr) == 0);
        DEFER(op.vreleasedir(path, &info, nullptr));
        REQUIRE(op.vreaddir(
                    path,
                    [&result](const char* name, const fuse_stat* st, fuse_off_t, FillDirFlags)
                    {
                        result.emplace_back(name, st ? *st : fuse_stat{});
                        return 0;
                    },
                    0,
                    &info,
                    ReaddirFlags::kNone,
                    nullptr)
                == 0);
        std::sort(result.begin(),
                  result.end(),
                  [](const auto& p1, const auto& p2) { return p1.first < p2.first; });
        return result;
    }
    std::vector<std::string> names(const ListDirResult& l)
    {
        std::vector<std::string> result;
        std::transform(l.begin(),
                       l.end(),
                       std::back_inserter(result),
                       [](const auto& pair) { return pair.first; });
        return result;
    }
    std::string getpath(FuseHighLevelOpsBase& ops, const char* path)
    {
        std::string result(strlen(path) * 2, 0);
        REQUIRE(ops.vgetpath(path, result.data(), result.size() + 1, nullptr, nullptr) == 0);
        result.resize(strlen(result.c_str()));
        return result;
    }
#if __has_include(<sys/xattr.h>)
    std::vector<std::string> listxattr(FuseHighLevelOpsBase& ops, const char* path)
    {
        auto size = ops.vlistxattr(path, nullptr, 0, nullptr);
        if (size <= 0)
        {
            return {};
        }
        std::vector<char> buffer(size);
        REQUIRE(ops.vlistxattr(path, buffer.data(), buffer.size(), nullptr) > 0);
        std::vector<std::string> result;
        for (const char* ptr = buffer.data(); ptr < buffer.data() + buffer.size();
             ptr += result.back().size() + 1)
        {
            result.emplace_back(ptr);
        }
        std::sort(result.begin(), result.end());
        return result;
    }
    std::string getxattr(FuseHighLevelOpsBase& ops, const char* path, const char* name)
    {
        auto size = ops.vgetxattr(path, name, nullptr, 0, 0, nullptr);
        REQUIRE(size > 0);
        std::string result(size, '\0');
        REQUIRE(ops.vgetxattr(path, name, result.data(), result.size(), 0, nullptr) > 0);
        return result;
    }
#endif
}    // namespace
void test_fuse_ops(FuseHighLevelOpsBase& ops,
                   OSService& repo_root,
                   CaseSensitivity case_sensitivity,
                   ResolveSymlinks resolve_symlinks)
{
    (void)repo_root;
    auto check_errno = [](auto&& fn, std::initializer_list<int> expected)
    {
        try
        {
            int rc = fn();
            INFO("Observed return code: " << rc);
            REQUIRE(rc < 0);
            int err = -rc;
            CHECK(std::find(expected.begin(), expected.end(), err) != expected.end());
        }
        catch (const ExceptionBase& ex)
        {
            int err = ex.error_number();
            INFO("Observed ExceptionBase errno: " << err << " (" << ex.what() << ")");
            CHECK(std::find(expected.begin(), expected.end(), err) != expected.end());
        }
    };

    {
        fuse_statvfs svfs{};
        REQUIRE(ops.vstatfs("/", &svfs, nullptr) == 0);
        CHECK(svfs.f_bsize > 0);
        CHECK(svfs.f_namemax > 0);
    }

    CHECK(names(listdir(ops, "/")) == std::vector<std::string>{".", ".."});

    fuse_context ctx{};
    ctx.uid = 2;
    ctx.gid = 3;

    {
        fuse_file_info info{};
        REQUIRE(ops.vcreate("/hello", 0644, &info, &ctx) == 0);
        REQUIRE(ops.vrelease(nullptr, &info, &ctx) == 0);

        fuse_stat st{};
        REQUIRE(ops.vgetattr("/hello", &st, nullptr, &ctx) == 0);
        CHECK((st.st_mode & S_IFMT) == S_IFREG);
        CHECK(st.st_size == 0);

        if (case_sensitivity == CaseSensitivity::CaseInsensitive)
        {
            CHECK(getpath(ops, "/HeLLo") == "/hello");
        }
    }

    CHECK(names(listdir(ops, "/")) == std::vector<std::string>{".", "..", "hello"});

    {
        fuse_file_info info{};
        REQUIRE(ops.vcreate(absl::StrCat("/", kLongFileNameExample1).c_str(), 0644, &info, &ctx)
                == 0);
        REQUIRE(ops.vrelease(nullptr, &info, &ctx) == 0);
        CHECK(names(listdir(ops, "/"))
              == std::vector<std::string>{".", "..", "hello", std::string(kLongFileNameExample1)});
    }

    {
        // Asserts read and write

        std::vector<char> written(333), read(444);
        generate_random(written.data(), written.size());
        fuse_file_info write_info{};
        write_info.flags = O_WRONLY;
        REQUIRE(ops.vopen(absl::StrCat("/", kLongFileNameExample1).c_str(), &write_info, &ctx)
                == 0);
        REQUIRE(ops.vwrite(nullptr, written.data(), written.size(), 1, &write_info, &ctx)
                == written.size());

        fuse_stat st{};
        CHECK(ops.vgetattr(nullptr, &st, &write_info, &ctx) == 0);
        CHECK(st.st_size == written.size() + 1);

        std::thread concurrent_read_thread(
            [&]()
            {
                fuse_file_info read_info{};
                read_info.flags = O_RDONLY;
                REQUIRE(
                    ops.vopen(absl::StrCat("/", kLongFileNameExample1).c_str(), &read_info, &ctx)
                    == 0);
                REQUIRE(ops.vread(nullptr, read.data(), read.size(), 0, &read_info, &ctx)
                        == written.size() + 1);
                REQUIRE(ops.vrelease(nullptr, &read_info, &ctx) == 0);
                CHECK(read.front() == 0);
                CHECK(std::string_view(written.data(), written.size())
                      == std::string_view(read.data() + 1, written.size()));
            });
        concurrent_read_thread.join();

        REQUIRE(ops.vrelease(nullptr, &write_info, &ctx) == 0);
    }

    CHECK(ops.vunlink("/hello", &ctx) == 0);
    CHECK(ops.vunlink(absl::StrCat("/", kLongFileNameExample1).c_str(), &ctx) == 0);
    CHECK(names(listdir(ops, "/")) == std::vector<std::string>{".", ".."});

    REQUIRE(ops.vmkdir("/cbd", 0755, &ctx) == 0);
    REQUIRE(ops.vmkdir("/aBc", 0755, &ctx) == 0);
    REQUIRE(ops.vmkdir("/aBc/yyyyY", 0755, &ctx) == 0);
    if (case_sensitivity == CaseSensitivity::CaseInsensitive)
    {
        CHECK(getpath(ops, "/ABC/YYYYY") == "/aBc/yyyyY");
    }
    CHECK(names(listdir(ops, "/")) == std::vector<std::string>{".", "..", "aBc", "cbd"});

    REQUIRE(
        ops.vrename(
            "/aBc", absl::StrCat("/cbd/", kLongFileNameExample2).c_str(), RenameFlags::kNone, &ctx)
        == 0);
    {
        fuse_stat st{};
        REQUIRE(ops.vgetattr("/abc", &st, nullptr, &ctx) == -ENOENT);
        REQUIRE(
            ops.vgetattr(absl::StrCat("/cbd/", kLongFileNameExample2).c_str(), &st, nullptr, &ctx)
            == 0);
        CHECK((st.st_mode & S_IFMT) == S_IFDIR);
        CHECK(names(listdir(ops, "/cbd"))
              == std::vector<std::string>{".", "..", std::string(kLongFileNameExample2)});
    }
    {
        REQUIRE(ops.vrename(absl::StrCat("/cbd/", kLongFileNameExample2).c_str(),
                            absl::StrCat("/cbd/", kLongFileNameExample1).c_str(),
                            RenameFlags::kNone,
                            &ctx)
                == 0);
        CHECK(names(listdir(ops, "/cbd"))
              == std::vector<std::string>{".", "..", std::string(kLongFileNameExample1)});
    }
    {
        REQUIRE(ops.vrename(absl::StrCat("/cbd/", kLongFileNameExample1).c_str(),
                            "/000",
                            RenameFlags::kNone,
                            &ctx)
                == 0);
        REQUIRE(ops.vrename("/000",
                            absl::StrCat("/cbd/", kLongFileNameExample2).c_str(),
                            RenameFlags::kNone,
                            &ctx)
                == 0);
    }

    if (resolve_symlinks == ResolveSymlinks::YES || !is_windows())
    {
        auto symlink_location = absl::StrCat("/cbd/", kLongFileNameExample2, "/", "sym");
        // Target is relative to the location of the symlink itself
        std::string symlink_target = "../../888888888888888888888888888888/🧬9999999999999999999🧬/"
                                     "66666666666666666/🧬🧬🧬🧬🧬🧬🧬🧬🧬🧬🧬🧬🧬🧬🧬🧬🧬🧬🧬🧬";
        REQUIRE(ops.vsymlink(symlink_target.c_str(), symlink_location.c_str(), &ctx) == 0);
        fuse_stat st{};
        REQUIRE(ops.vgetattr(symlink_location.c_str(), &st, nullptr, &ctx) == 0);
        CHECK((st.st_mode & S_IFMT) == S_IFLNK);
        CHECK(st.st_size == symlink_target.size());

        std::string read_symlink_target(st.st_size, '\0');
        REQUIRE(ops.vreadlink(symlink_location.c_str(),
                              read_symlink_target.data(),
                              read_symlink_target.size() + 1,
                              &ctx)
                == 0);
        CHECK(read_symlink_target == symlink_target);

        char tiny_buf[6]{};
        CHECK(ops.vreadlink(symlink_location.c_str(), tiny_buf, sizeof(tiny_buf), &ctx) == 0);
        CHECK(std::string(tiny_buf) == symlink_target.substr(0, sizeof(tiny_buf) - 1));

        char one_byte = 'X';
        CHECK(ops.vreadlink(symlink_location.c_str(), &one_byte, 1, &ctx) == 0);
        CHECK(one_byte == '\0');

        CHECK(ops.vreadlink(symlink_location.c_str(), &one_byte, 0, &ctx) == -EFAULT);
        CHECK(ops.vreadlink(symlink_location.c_str(), nullptr, 0, &ctx) == -EFAULT);
    }

    if (resolve_symlinks == ResolveSymlinks::YES)
    {
        // Test nested directories and relative symlinks
        const char* real_dir0_path = "/realdir0";
        const char* fake_dir0_path = "/fakedir0";
        const char* fake_dir0_target = "realdir0";            // Relative target for the symlink
        const char* real_dir1_path = "/fakedir0/realdir1";    // Will resolve to /realdir0/realdir1
        const char* fake_file0_path = "/fakedir0/realdir1/fakefile0";
        const char* fake_file0_target
            = "../../../../../realfile0";    // Relative path from fake_file0_path
        const char* real_file0_path = "/realfile0";
        const std::string real_file0_content = "Content of the real file!";

        // 1. Create realdir0
        REQUIRE(ops.vmkdir(real_dir0_path, 0755, &ctx) == 0);

        // 2. Create fakedir0 symlink (using relative target)
        REQUIRE(ops.vsymlink(fake_dir0_target, fake_dir0_path, &ctx) == 0);
        // Verify the symlink exists and points correctly
        fuse_stat symlink_st{};
        REQUIRE(ops.vgetattr(fake_dir0_path, &symlink_st, nullptr, &ctx) == 0);
        CHECK((symlink_st.st_mode & S_IFMT) == S_IFLNK);
        CHECK(symlink_st.st_size == strlen(fake_dir0_target));
        std::string read_link_target(symlink_st.st_size, '\0');
        REQUIRE(ops.vreadlink(
                    fake_dir0_path, read_link_target.data(), read_link_target.size() + 1, &ctx)
                == 0);
        CHECK(read_link_target == fake_dir0_target);

        // 3. Create directory via the symlink path
        REQUIRE(ops.vmkdir(real_dir1_path, 0755, &ctx) == 0);
        // Verify the actual directory was created
        fuse_stat real_dir1_st{};
        REQUIRE(ops.vgetattr("/realdir0/realdir1", &real_dir1_st, nullptr, &ctx) == 0);
        CHECK((real_dir1_st.st_mode & S_IFMT) == S_IFDIR);

        // 4. Create the relative symlink
        REQUIRE(ops.vsymlink(fake_file0_target, fake_file0_path, &ctx) == 0);
        // Verify symlink properties
        fuse_stat fake_file0_st{};
        REQUIRE(ops.vgetattr(fake_file0_path, &fake_file0_st, nullptr, &ctx) == 0);
        CHECK((fake_file0_st.st_mode & S_IFMT) == S_IFLNK);
        CHECK(fake_file0_st.st_size == strlen(fake_file0_target));
        std::string read_target(fake_file0_st.st_size, '\0');
        REQUIRE(ops.vreadlink(fake_file0_path, read_target.data(), read_target.size() + 1, &ctx)
                == 0);
        CHECK(read_target == fake_file0_target);

        // 5. Assert opening the symlink fails (target doesn't exist)
        fuse_file_info open_info_fail{};
        open_info_fail.flags = O_RDONLY;
        CHECK(ops.vopen(fake_file0_path, &open_info_fail, &ctx) == -ENOENT);

        // 6. Create the target file /realfile0
        fuse_file_info create_info{};
        REQUIRE(ops.vcreate(real_file0_path, 0644, &create_info, &ctx) == 0);
        REQUIRE(ops.vwrite(real_file0_path,
                           real_file0_content.data(),
                           real_file0_content.size(),
                           0,
                           &create_info,
                           &ctx)
                == real_file0_content.size());
        REQUIRE(ops.vrelease(real_file0_path, &create_info, &ctx) == 0);
        // Verify real file exists and has correct size
        fuse_stat real_file0_st{};
        REQUIRE(ops.vgetattr(real_file0_path, &real_file0_st, nullptr, &ctx) == 0);
        CHECK((real_file0_st.st_mode & S_IFMT) == S_IFREG);
        CHECK(real_file0_st.st_size == real_file0_content.size());

        // 7. Assert opening the symlink now succeeds
        fuse_file_info open_info_ok{};
        open_info_ok.flags = O_RDONLY;
        REQUIRE(ops.vopen(fake_file0_path, &open_info_ok, &ctx) == 0);

        // 8. Read content via symlink and assert it matches
        std::string read_content(real_file0_content.size() + 10, '\0');    // Extra space
        auto bytes_read = ops.vread(
            fake_file0_path, read_content.data(), read_content.size(), 0, &open_info_ok, &ctx);
        REQUIRE(bytes_read == real_file0_content.size());
        read_content.resize(bytes_read);
        CHECK(read_content == real_file0_content);

        REQUIRE(ops.vrelease(fake_file0_path, &open_info_ok, &ctx) == 0);

        // Clean up (order matters: files, links, then dirs)
        REQUIRE(ops.vunlink(real_file0_path, &ctx) == 0);
        REQUIRE(ops.vunlink(fake_file0_path, &ctx) == 0);
        REQUIRE(ops.vrmdir(real_dir1_path, &ctx) == 0);    // Remove via symlink path
        REQUIRE(ops.vunlink(fake_dir0_path, &ctx) == 0);
        REQUIRE(ops.vrmdir(real_dir0_path, &ctx) == 0);
    }

    if (resolve_symlinks == ResolveSymlinks::YES)
    {
        // Test case: Symlink loops with relative paths
        const char* symlink1_path = "/symlink1";
        const char* symlink2_path = "/symlink2";
        const char* symlink1_target = "../symlink2";    // Relative path to symlink2
        const char* symlink2_target = "../symlink1";    // Relative path to symlink1

        // Create the first symlink
        REQUIRE(ops.vsymlink(symlink1_target, symlink1_path, &ctx) == 0);

        // Create the second symlink
        REQUIRE(ops.vsymlink(symlink2_target, symlink2_path, &ctx) == 0);

        // Verify the first symlink exists and points correctly
        fuse_stat symlink1_st{};
        REQUIRE(ops.vgetattr(symlink1_path, &symlink1_st, nullptr, &ctx) == 0);
        CHECK((symlink1_st.st_mode & S_IFMT) == S_IFLNK);
        CHECK(symlink1_st.st_size == strlen(symlink1_target));
        std::string read_symlink1_target(symlink1_st.st_size, '\0');
        REQUIRE(
            ops.vreadlink(
                symlink1_path, read_symlink1_target.data(), read_symlink1_target.size() + 1, &ctx)
            == 0);
        CHECK(read_symlink1_target == symlink1_target);

        // Verify the second symlink exists and points correctly
        fuse_stat symlink2_st{};
        REQUIRE(ops.vgetattr(symlink2_path, &symlink2_st, nullptr, &ctx) == 0);
        CHECK((symlink2_st.st_mode & S_IFMT) == S_IFLNK);
        CHECK(symlink2_st.st_size == strlen(symlink2_target));
        std::string read_symlink2_target(symlink2_st.st_size, '\0');
        REQUIRE(
            ops.vreadlink(
                symlink2_path, read_symlink2_target.data(), read_symlink2_target.size() + 1, &ctx)
            == 0);
        CHECK(read_symlink2_target == symlink2_target);

        // Attempt to open the first symlink and assert it throws VFSException(ELOOP)
        fuse_file_info info{};
        try
        {
            ops.vopendir(symlink1_path, &info, &ctx);
            FAIL("Expected VFSException with ELOOP");
        }
        catch (const VFSException& ex)
        {
            CHECK(ex.error_number() == ELOOP);
        }

        // Attempt to open the second symlink and assert it throws VFSException(ELOOP)
        try
        {
            ops.vopendir(symlink2_path, &info, &ctx);
            FAIL("Expected VFSException with ELOOP");
        }
        catch (const VFSException& ex)
        {
            CHECK(ex.error_number() == ELOOP);
        }

        // Cleanup: Remove the symlinks
        REQUIRE(ops.vunlink(symlink1_path, &ctx) == 0);
        REQUIRE(ops.vunlink(symlink2_path, &ctx) == 0);
    }

    if (!is_windows())
    {
        auto link_target = absl::StrCat("/cbd/", kLongFileNameExample2, "/", kLongFileNameExample1);
        fuse_file_info info{};
        REQUIRE(ops.vcreate(link_target.c_str(), 0644, &info, &ctx) == 0);
        REQUIRE(ops.vlink(link_target.c_str(), "/check-mark", &ctx) == 0);
        fuse_stat st{};
        REQUIRE(ops.vgetattr(nullptr, &st, &info, &ctx) == 0);
        CHECK(st.st_nlink == 2);
        CHECK(ops.vrelease(nullptr, &info, &ctx) == 0);
        CHECK(ops.vunlink(link_target.c_str(), &ctx) == 0);
        REQUIRE(ops.vgetattr("/check-mark", &st, nullptr, &ctx) == 0);
        CHECK(st.st_nlink == 1);
    }

    if (!is_windows())
    {
        CHECK(ops.vchmod("/check-mark", 0600, nullptr, &ctx) == 0);
        fuse_stat st{};
        CHECK(ops.vgetattr("/check-mark", &st, nullptr, &ctx) == 0);
        CHECK(st.st_mode == 0100600);
    }

#if __has_include(<sys/xattr.h>)
    {
        CHECK(listxattr(ops, "/cbd") == std::vector<std::string>{});
        CHECK(ops.vsetxattr("/cbd", "com.apple.FinderInfo", "65535", 5, 0, 0, nullptr) >= 0);
        CHECK(ops.vsetxattr("/cbd", "org.securefs.test", "blah", 4, 0, 0, nullptr) >= 0);
        CHECK(listxattr(ops, "/cbd")
              == std::vector<std::string>{"com.apple.FinderInfo", "org.securefs.test"});
        CHECK(ops.vremovexattr("/cbd", "com.apple.FinderInfo", nullptr) == 0);
        CHECK(listxattr(ops, "/cbd") == std::vector<std::string>{"org.securefs.test"});
        CHECK(getxattr(ops, "/cbd", "org.securefs.test") == "blah");
    }
#endif

    // vtruncate (with/without fi), vfsync, vflush
    {
        fuse_file_info info{};
        REQUIRE(ops.vcreate("/trunc_test", 0644, &info, &ctx) == 0);
        REQUIRE(ops.vwrite("/trunc_test", "abcdef", 6, 0, &info, &ctx) == 6);
        CHECK(ops.vfsync("/trunc_test", 0, &info, &ctx) == 0);
        CHECK(ops.vfsync("/trunc_test", 1, &info, &ctx) == 0);
        CHECK(ops.vflush("/trunc_test", &info, &ctx) == 0);

        // vtruncate with fi grow (zero-filled)
        REQUIRE(ops.vtruncate("/trunc_test", 12, &info, &ctx) == 0);
        fuse_stat st{};
        REQUIRE(ops.vgetattr("/trunc_test", &st, &info, &ctx) == 0);
        CHECK(st.st_size == 12);
        std::string buf(12, 'x');
        REQUIRE(ops.vread("/trunc_test", buf.data(), buf.size(), 0, &info, &ctx) == 12);
        CHECK(buf == std::string("abcdef\0\0\0\0\0\0", 12));

        // vtruncate with fi shrink
        REQUIRE(ops.vtruncate("/trunc_test", 3, &info, &ctx) == 0);
        REQUIRE(ops.vgetattr("/trunc_test", &st, &info, &ctx) == 0);
        CHECK(st.st_size == 3);
        buf.assign(4, 'x');
        REQUIRE(ops.vread("/trunc_test", buf.data(), 3, 0, &info, &ctx) == 3);
        CHECK(buf.substr(0, 3) == "abc");
        REQUIRE(ops.vrelease("/trunc_test", &info, &ctx) == 0);

        // vtruncate by path grow (zero-filled) and truncate to 0
        REQUIRE(ops.vtruncate("/trunc_test", 7, nullptr, &ctx) == 0);
        REQUIRE(ops.vgetattr("/trunc_test", &st, nullptr, &ctx) == 0);
        CHECK(st.st_size == 7);
        {
            fuse_file_info rinfo{};
            rinfo.flags = O_RDONLY;
            REQUIRE(ops.vopen("/trunc_test", &rinfo, &ctx) == 0);
            std::string rbuf(7, 'x');
            REQUIRE(ops.vread("/trunc_test", rbuf.data(), rbuf.size(), 0, &rinfo, &ctx) == 7);
            CHECK(rbuf == std::string("abc\0\0\0\0", 7));
            REQUIRE(ops.vrelease("/trunc_test", &rinfo, &ctx) == 0);
        }
        REQUIRE(ops.vtruncate("/trunc_test", 0, nullptr, &ctx) == 0);
        REQUIRE(ops.vgetattr("/trunc_test", &st, nullptr, &ctx) == 0);
        CHECK(st.st_size == 0);
        REQUIRE(ops.vunlink("/trunc_test", &ctx) == 0);
    }

    // vutimens & vchown
    {
        fuse_file_info info{};
        REQUIRE(ops.vcreate("/meta_test", 0644, &info, &ctx) == 0);
        REQUIRE(ops.vrelease("/meta_test", &info, &ctx) == 0);

        fuse_timespec ts[2] = {{1700000100, 0}, {1700000200, 0}};
        REQUIRE(ops.vutimens("/meta_test", ts, nullptr, &ctx) == 0);
        fuse_stat st{};
        REQUIRE(ops.vgetattr("/meta_test", &st, nullptr, &ctx) == 0);
        CHECK(get_mtim(st).tv_sec == 1700000200);

        REQUIRE(ops.vutimens("/meta_test", nullptr, nullptr, &ctx) == 0);
        REQUIRE(ops.vgetattr("/meta_test", &st, nullptr, &ctx) == 0);
        CHECK(get_mtim(st).tv_sec != 1700000200);

        if (!is_windows())
        {
            CHECK(ops.vchown("/meta_test",
                             static_cast<fuse_uid_t>(-1),
                             static_cast<fuse_gid_t>(-1),
                             nullptr,
                             &ctx)
                  == 0);
            CHECK(ops.vchown("/meta_test", OSService::getuid(), OSService::getgid(), nullptr, &ctx)
                  == 0);
        }
        REQUIRE(ops.vunlink("/meta_test", &ctx) == 0);
    }

    // vreaddir early stop when filler returns non-zero
    {
        REQUIRE(ops.vmkdir("/readdir_stop", 0755, &ctx) == 0);
        for (const char* f : {"/readdir_stop/f1", "/readdir_stop/f2", "/readdir_stop/f3"})
        {
            fuse_file_info info{};
            REQUIRE(ops.vcreate(f, 0644, &info, &ctx) == 0);
            REQUIRE(ops.vrelease(f, &info, &ctx) == 0);
        }

        fuse_file_info dinfo{};
        REQUIRE(ops.vopendir("/readdir_stop", &dinfo, &ctx) == 0);
        std::vector<std::string> seen;
        auto stop_filler
            = [&seen](const char* name, const fuse_stat*, fuse_off_t, FillDirFlags) -> int
        {
            seen.emplace_back(name);
            return seen.size() >= 3 ? 1 : 0;
        };
        try
        {
            int rc
                = ops.vreaddir("/readdir_stop", stop_filler, 0, &dinfo, ReaddirFlags::kNone, &ctx);
            CHECK(rc < 0);
        }
        catch (const ExceptionBase& ex)
        {
            CHECK(ex.error_number() == 1);
        }
        CHECK(seen.size() <= 3);
        REQUIRE(ops.vreleasedir("/readdir_stop", &dinfo, &ctx) == 0);

        for (const char* f : {"/readdir_stop/f1", "/readdir_stop/f2", "/readdir_stop/f3"})
        {
            REQUIRE(ops.vunlink(f, &ctx) == 0);
        }
        REQUIRE(ops.vrmdir("/readdir_stop", &ctx) == 0);
    }

    // vrename overwriting an existing regular file atomically replaces its contents
    {
        auto write_all = [&](const char* path, std::string_view data)
        {
            fuse_file_info info{};
            REQUIRE(ops.vcreate(path, 0644, &info, &ctx) == 0);
            REQUIRE(ops.vwrite(path, data.data(), data.size(), 0, &info, &ctx)
                    == static_cast<int>(data.size()));
            REQUIRE(ops.vrelease(path, &info, &ctx) == 0);
        };
        write_all("/ren_src", "new-content");
        write_all("/ren_dst", "old-content-much-longer");
        REQUIRE(ops.vrename("/ren_src", "/ren_dst", RenameFlags::kNone, &ctx) == 0);

        fuse_stat st{};
        CHECK(ops.vgetattr("/ren_src", &st, nullptr, &ctx) == -ENOENT);
        REQUIRE(ops.vgetattr("/ren_dst", &st, nullptr, &ctx) == 0);
        CHECK(st.st_size == 11);

        fuse_file_info info{};
        info.flags = O_RDONLY;
        REQUIRE(ops.vopen("/ren_dst", &info, &ctx) == 0);
        std::string out(11, '\0');
        REQUIRE(ops.vread("/ren_dst", out.data(), out.size(), 0, &info, &ctx) == 11);
        CHECK(out == "new-content");
        REQUIRE(ops.vrelease("/ren_dst", &info, &ctx) == 0);
        REQUIRE(ops.vunlink("/ren_dst", &ctx) == 0);
    }

    // FUSE 3 guard rails: missing path/fi and unsupported rename flags fail fast with -EINVAL
    {
        fuse_stat st{};
        CHECK(ops.vgetattr(nullptr, &st, nullptr, &ctx) == -EINVAL);
        CHECK(ops.vtruncate(nullptr, 0, nullptr, &ctx) == -EINVAL);
        CHECK(ops.vchmod(nullptr, 0644, nullptr, &ctx) == -EINVAL);
        CHECK(ops.vchown(nullptr, 0, 0, nullptr, &ctx) == -EINVAL);
        CHECK(ops.vutimens(nullptr, nullptr, nullptr, &ctx) == -EINVAL);
        CHECK(ops.vrename("/a", "/b", static_cast<RenameFlags>(3), &ctx) == -EINVAL);
        CHECK(ops.vrename("/a", "/b", static_cast<RenameFlags>(4), &ctx) == -EINVAL);
    }

    // Negative cases: vunlink, vrmdir, vcreate, vmkdir, vlink
    {
        REQUIRE(ops.vmkdir("/neg_dir", 0755, &ctx) == 0);
        {
            fuse_file_info info{};
            REQUIRE(ops.vcreate("/neg_dir/child", 0644, &info, &ctx) == 0);
            REQUIRE(ops.vrelease("/neg_dir/child", &info, &ctx) == 0);
        }

        // vunlink negative cases
        check_errno([&] { return ops.vunlink("/no_such_file", &ctx); }, {ENOENT});
        check_errno([&] { return ops.vunlink("/neg_dir", &ctx); },
                    is_windows() ? std::initializer_list<int>{EISDIR, EPERM, EACCES}
                                 : std::initializer_list<int>{EISDIR, EPERM});
        fuse_stat st{};
        CHECK(ops.vgetattr("/neg_dir/child", &st, nullptr, &ctx) == 0);

        // vrmdir negative cases
        check_errno([&] { return ops.vrmdir("/no_such_dir", &ctx); }, {ENOENT});
        check_errno([&] { return ops.vrmdir("/neg_dir", &ctx); }, {ENOTEMPTY});
        CHECK(ops.vgetattr("/neg_dir/child", &st, nullptr, &ctx) == 0);
        check_errno([&] { return ops.vrmdir("/neg_dir/child", &ctx); }, {ENOTDIR});
        CHECK(ops.vgetattr("/neg_dir/child", &st, nullptr, &ctx) == 0);

        // vcreate / vmkdir / vlink EEXIST
        check_errno(
            [&]
            {
                fuse_file_info info{};
                return ops.vcreate("/neg_dir/child", 0644, &info, &ctx);
            },
            {EEXIST});
        check_errno([&] { return ops.vmkdir("/neg_dir", 0755, &ctx); }, {EEXIST});
        if (!is_windows())
        {
            check_errno([&] { return ops.vlink("/neg_dir/child", "/neg_dir/child", &ctx); },
                        {EEXIST});
        }

        REQUIRE(ops.vunlink("/neg_dir/child", &ctx) == 0);
        REQUIRE(ops.vrmdir("/neg_dir", &ctx) == 0);
    }
}
}    // namespace securefs::testing
