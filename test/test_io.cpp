#include "exceptions.h"
#include "myutils.h"
#include "platform.h"
#include "stat_workaround.h"
#include "test_common.h"
#include "win_reparse.h"

#include <absl/strings/str_cat.h>
#include <doctest/doctest.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

namespace securefs
{
namespace
{
    constexpr std::string_view kLongFileNameExample = u8"🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️🛡️";
    std::string construct_long_filename()
    {
        return absl::StrCat(
            kLongFileNameExample, "/", kLongFileNameExample, "/", kLongFileNameExample);
    }

    TEST_CASE("Test symlink, stat, and readlink")
    {
        if (is_windows())
        {
            return;
        }
        testing::TempDir temp_dir("securefs_io_");
        auto os_service_ptr = temp_dir.os_service();
        OSService& os_service = *os_service_ptr;

        // Create a temporary file and symlink
        auto target_file = OSService::temp_name("", construct_long_filename());
        auto symlink_file = OSService::temp_name("", ".symlink");
        auto symlink_file2 = OSService::temp_name("", ".symlink2");

        // Create a symlink
        os_service.symlink(target_file, symlink_file);

        // Test stat on the symlink
        fuse_stat symlink_stat;
        REQUIRE(os_service.stat(symlink_file, &symlink_stat));
        CHECK((symlink_stat.st_mode & S_IFMT) == S_IFLNK);

        {    // Test readlink
            char buffer[65535];
            auto link_size = os_service.readlink(symlink_file, buffer, sizeof(buffer));
            REQUIRE(link_size == symlink_stat.st_size);
            CHECK(std::string_view(buffer, link_size) == target_file);
        }

        os_service.rename(symlink_file, symlink_file2);
        fuse_stat symlink_stat2;
        REQUIRE(os_service.stat(symlink_file2, &symlink_stat2));
        CHECK((symlink_stat2.st_mode & S_IFMT) == S_IFLNK);
        CHECK(symlink_stat2.st_size == symlink_stat.st_size);

        {    // Test readlink
            char buffer[65535];
            auto link_size = os_service.readlink(symlink_file2, buffer, sizeof(buffer));
            REQUIRE(link_size == symlink_stat.st_size);
            CHECK(std::string_view(buffer, link_size) == target_file);
        }

        // Clean up
        os_service.remove_file(symlink_file2);
    }

#ifndef _WIN32
    TEST_CASE("Unix OSService::is_absolute and OSService::concat_and_norm")
    {
        CHECK_FALSE(OSService::is_absolute(""));
        CHECK_FALSE(OSService::is_absolute("a/b"));
        CHECK(OSService::is_absolute("/"));
        CHECK(OSService::is_absolute("/a/b"));

        CHECK(OSService::concat_and_norm("", "rel/path") == "rel/path");
        CHECK(OSService::concat_and_norm("/base", "/abs/path") == "/abs/path");
        CHECK(OSService::concat_and_norm("/base", "a/./b") == "/base/a/./b");
        CHECK(OSService::concat_and_norm("/base/", "a/../b") == "/base/a/../b");
        CHECK_THROWS_AS(OSService::concat_and_norm("rel_base", "a"), InvalidArgumentException);
    }

    TEST_CASE("UnixFileStream read, write, sequential I/O, resize, fstat, fsync, utimens, and lock")
    {
        testing::TempDir temp_dir("securefs_unix_stream_");
        auto os_service_ptr = temp_dir.os_service();
        OSService& os_service = *os_service_ptr;

        auto stream = os_service.open_file_stream("data.bin", O_RDWR | O_CREAT | O_TRUNC, 0644);
        REQUIRE(stream != nullptr);

        const std::string payload = "hello securefs";
        stream->write(payload.data(), 0, payload.size());
        CHECK(stream->size() == payload.size());

        char read_buf[32]{};
        CHECK(stream->read(read_buf, 6, 8) == 8);
        CHECK(std::string_view(read_buf, 8) == "securefs");

        stream->resize(5);
        CHECK(stream->size() == 5);
        stream->resize(10);
        CHECK(stream->size() == 10);

        char padded[10]{};
        CHECK(stream->read(padded, 0, sizeof(padded)) == 10);
        CHECK(std::memcmp(padded, "hello\0\0\0\0\0", 10) == 0);

        fuse_timespec times[2]{};
        times[0].tv_sec = 1700000001;
        times[0].tv_nsec = 123000000;
        times[1].tv_sec = 1700000002;
        times[1].tv_nsec = 456000000;
        stream->utimens(times);
        stream->fsync();

        fuse_stat st{};
        stream->fstat(&st);
        CHECK(st.st_size == 10);
        CHECK(get_mtim(st).tv_sec == 1700000002);

        // Unlink while open, then verify FD-based chmod/chown/fstat still work.
        os_service.remove_file("data.bin");
        stream->chmod(0600);
        stream->chown(static_cast<fuse_uid_t>(-1), static_cast<fuse_gid_t>(-1));
        stream->chown(OSService::getuid(), OSService::getgid());
        stream->fstat(&st);
        CHECK((st.st_mode & 0777) == 0600);

        stream->lock(true);
        stream->unlock();
        stream->lock(false);
        stream->unlock();
        stream->close();

        auto seq = os_service.open_file_stream("seq.bin", O_RDWR | O_CREAT | O_TRUNC, 0644);
        seq->sequential_write("abc", 3);
        seq->sequential_write("def", 3);
        seq->close();

        auto seq_read = os_service.open_file_stream("seq.bin", O_RDONLY, 0);
        char seq_buf[16]{};
        CHECK(seq_read->sequential_read(seq_buf, sizeof(seq_buf)) == 6);
        CHECK(std::string_view(seq_buf, 6) == "abcdef");
    }

    TEST_CASE("UnixDirectoryTraverser fstat, chmod, chown, and utimens on open/unlinked directory")
    {
        testing::TempDir temp_dir("securefs_unix_dir_fd_");
        auto os_service_ptr = temp_dir.os_service();
        OSService& os_service = *os_service_ptr;

        os_service.mkdir("sub", 0755);
        auto traverser = os_service.create_traverser("sub");
        REQUIRE(traverser != nullptr);

        // Remove directory while open to prove all ops use dirfd rather than path.
        os_service.remove_directory("sub");

        fuse_stat st{};
        traverser->fstat(&st);
        CHECK((st.st_mode & S_IFMT) == S_IFDIR);

        traverser->chmod(0700);
        traverser->fstat(&st);
        CHECK((st.st_mode & 0777) == 0700);

        traverser->chown(static_cast<fuse_uid_t>(-1), static_cast<fuse_gid_t>(-1));
        traverser->chown(OSService::getuid(), OSService::getgid());

        fuse_timespec times[2]{};
        times[0].tv_sec = 1700000111;
        times[0].tv_nsec = 0;
        times[1].tv_sec = 1700000222;
        times[1].tv_nsec = 0;
        traverser->utimens(times);
        traverser->fstat(&st);
        CHECK(get_mtim(st).tv_sec == 1700000222);

        CHECK_THROWS_AS(traverser->fstat(nullptr), VFSException);
    }

    TEST_CASE("UnixDirectoryTraverser::stat_entry stats files, dirs, symlinks (nofollow), and "
              "returns false on missing")
    {
        testing::TempDir temp_dir("securefs_unix_stat_entry_");
        auto os_service_ptr = temp_dir.os_service();
        OSService& os_service = *os_service_ptr;

        {
            auto s = os_service.open_file_stream("regular.bin", O_RDWR | O_CREAT | O_TRUNC, 0644);
            s->write("0123456789", 0, 10);
        }
        os_service.mkdir("child_dir", 0755);
        os_service.symlink("regular.bin", "link_to_file");
        os_service.symlink("does_not_exist", "dangling_link");

        auto traverser = os_service.create_traverser(".");
        REQUIRE(traverser != nullptr);
        CHECK_FALSE(traverser->next_populates_full_stat());

        fuse_stat st{};
        REQUIRE(traverser->stat_entry("regular.bin", &st));
        CHECK((st.st_mode & S_IFMT) == S_IFREG);
        CHECK(st.st_size == 10);

        REQUIRE(traverser->stat_entry("child_dir", &st));
        CHECK((st.st_mode & S_IFMT) == S_IFDIR);

        // AT_SYMLINK_NOFOLLOW: reports S_IFLNK even when pointing to an existing regular file
        REQUIRE(traverser->stat_entry("link_to_file", &st));
        CHECK((st.st_mode & S_IFMT) == S_IFLNK);

        // Dangling symlink still stats cleanly as S_IFLNK
        REQUIRE(traverser->stat_entry("dangling_link", &st));
        CHECK((st.st_mode & S_IFMT) == S_IFLNK);

        // Missing entry and nullptr st return false without throwing
        CHECK_FALSE(traverser->stat_entry("missing_entry", &st));
        CHECK_FALSE(traverser->stat_entry("regular.bin", nullptr));
    }

    TEST_CASE("Unix OSService::execute_child_process_with_data and is_process_running")
    {
        testing::TempDir temp_dir("securefs_child_");
        const std::string out_path = temp_dir.path() + "/captured.txt";
        const std::string stdin_payload = "line1\nline2 with spaces\n";

        auto wait_exit = [](OSService::ChildProcess& child) -> int
        {
            for (int i = 0; i < 1000; ++i)
            {
                if (auto code = child.exit_code(); code.has_value())
                {
                    return *code;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            FAIL("Timed out waiting for child process");
            return -1;
        };

        std::string_view cat_args[] = {"/bin/sh", "-c", "cat > \"$1\"", "sh", out_path};
        auto ok_child = OSService::execute_child_process_with_data(cat_args, stdin_payload);
        REQUIRE(ok_child != nullptr);
        CHECK(wait_exit(*ok_child) == 0);

        const std::string captured = testing::read_all_file(*temp_dir.os_service(), "captured.txt");
        CHECK(captured == stdin_payload);

        std::string_view fail_args[] = {"/bin/sh", "-c", "exit 7"};
        auto fail_child = OSService::execute_child_process_with_data(fail_args, "");
        REQUIRE(fail_child != nullptr);
        CHECK(wait_exit(*fail_child) == 7);

        CHECK(OSService::is_process_running(OSService::get_current_process_id()));
        CHECK(OSService::is_process_running(0));
        CHECK_FALSE(OSService::is_process_running(-1));
    }
#endif

    TEST_CASE("OSService::execute_child_process_with_data rejects non-absolute executable paths")
    {
        for (std::string_view bad_exe : {std::string_view(""),
                                         std::string_view("sh"),
                                         std::string_view("cmd.exe"),
                                         std::string_view("./sh"),
                                         std::string_view("bin/sh"),
                                         std::string_view("C:rel.exe")})
        {
            CAPTURE(bad_exe);
            std::string_view bad_args[] = {bad_exe};
            CHECK_THROWS_AS(OSService::execute_child_process_with_data(bad_args, ""),
                            InvalidArgumentException);
        }
    }

    TEST_CASE("OSService::get_current_executable_path returns an existing absolute regular file")
    {
        const std::string exe_path = OSService::get_current_executable_path();
        REQUIRE_FALSE(exe_path.empty());
#ifdef _WIN32
        CHECK(is_strict_windows_absolute_path(exe_path));
#else
        CHECK(exe_path[0] == '/');
#endif
        fuse_stat st{};
        REQUIRE(OSService::get_default().stat(exe_path, &st));
        CHECK((st.st_mode & S_IFMT) == S_IFREG);
    }

    TEST_CASE("OSService::stringify_system_error produces non-empty distinct messages")
    {
        const std::string e_noent = OSService::stringify_system_error(ENOENT);
        const std::string e_acces = OSService::stringify_system_error(EACCES);
        const std::string e_inval = OSService::stringify_system_error(EINVAL);

        CHECK_FALSE(e_noent.empty());
        CHECK_FALSE(e_acces.empty());
        CHECK_FALSE(e_inval.empty());
        CHECK(e_noent != e_acces);
        CHECK(e_noent != e_inval);
        CHECK(e_acces != e_inval);
    }

}    // namespace
}    // namespace securefs
