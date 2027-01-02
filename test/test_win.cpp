#ifdef _WIN32
#include "myutils.h"
#include "platform.h"
#include "test_common.h"

#include <absl/strings/escaping.h>
#include <absl/strings/str_format.h>
#include <doctest/doctest.h>    // IWYU pragma: keep

#include <random>
#include <string>
#include <vector>

#include <cctype>
#include <cerrno>
#include <cstdint>
#include <iomanip>
#include <string_view>

#include <shellapi.h>    // For CommandLineToArgvW

using ::securefs::OSService;

TEST_CASE("Test windows path normalization")
{
    REQUIRE(OSService::concat_and_norm("", R"(C:\abc.txt)") == LR"(C:\abc.txt)");
    REQUIRE(OSService::concat_and_norm(R"(C:\Users)", R"(C:\abc.txt)") == LR"(C:\abc.txt)");
    REQUIRE(OSService::concat_and_norm(R"(C:\Users)", R"(\\server\share)") == LR"(\\server\share)");
    REQUIRE(OSService::concat_and_norm(R"(C:\Users)", R"(/cygwin)") == LR"(/cygwin)");
    REQUIRE(OSService::concat_and_norm(R"(C:\Users)", R"(👌🎍😍)") == LR"(\\?\C:\Users\👌🎍😍)");
    REQUIRE(OSService::concat_and_norm(R"(C:\Users)", R"(cygwin\..\abc\.\.\.)")
            == LR"(\\?\C:\Users\abc)");
    REQUIRE(OSService::concat_and_norm(R"(\\server\share\)", R"(cygwin\..\abc\.\.\.)")
            == LR"(\\server\share\abc)");
    REQUIRE(OSService::concat_and_norm(R"(\\?\\C:\Users\\\.//..)", R"(cygwin/)")
            == LR"(\\?\C:\cygwin)");
    REQUIRE(OSService::concat_and_norm(R"(\\?\C:\Users)", R"(cygwin/../c)")
            == LR"(\\?\C:\Users\c)");
    REQUIRE(OSService::concat_and_norm(R"(\\?\C:\Users)", R"(cygwin/./c)")
            == LR"(\\?\C:\Users\cygwin\c)");
    REQUIRE(OSService::concat_and_norm(R"(\\?\C:\Users)", R"(cygwin)")
            == LR"(\\?\C:\Users\cygwin)");
    REQUIRE(OSService::concat_and_norm(R"(\\?\UNC\server\share)", R"(a\b\c)")
            == LR"(\\?\UNC\server\share\a\b\c)");
    REQUIRE(OSService::concat_and_norm(R"(C:\Users)", R"(..)") == LR"(\\?\C:)");
    REQUIRE(OSService::concat_and_norm(R"(C:\Users)", R"(..\..)") == LR"(\\?\C:)");
    REQUIRE(OSService::concat_and_norm(R"(C:\Users)", R"(..\..\..\sub)") == LR"(\\?\C:\sub)");
    REQUIRE(OSService::concat_and_norm(R"(\\?\C:\Users)", R"(..\..\sub)") == LR"(\\?\C:\sub)");
    REQUIRE(OSService::concat_and_norm(R"(\\server\share\dir)", R"(..\..\sub)")
            == LR"(\\server\share\sub)");
    REQUIRE(OSService::concat_and_norm(R"(\\?\UNC\server\share\dir)", R"(..\..\sub)")
            == LR"(\\?\UNC\server\share\sub)");
    for (const char* reserved : {"CON", "NUL", "AUX", "PRN", "COM1", "LPT1"})
    {
        REQUIRE(OSService::concat_and_norm(R"(C:\Users)", reserved)
                == securefs::widen_string(std::string(R"(\\?\C:\Users\)") + reserved));
    }
    REQUIRE_THROWS(OSService::concat_and_norm("abc", "def"));
}

TEST_CASE("Test windows_error_to_errno")
{
    CHECK(securefs::windows_error_to_errno(0) == 0);
    CHECK(securefs::windows_error_to_errno(ERROR_FILE_NOT_FOUND) == ENOENT);
    CHECK(securefs::windows_error_to_errno(ERROR_PATH_NOT_FOUND) == ENOENT);
    CHECK(securefs::windows_error_to_errno(ERROR_ACCESS_DENIED) == EACCES);
    CHECK(securefs::windows_error_to_errno(ERROR_INVALID_HANDLE) == EBADF);
    CHECK(securefs::windows_error_to_errno(ERROR_SHARING_VIOLATION) == EACCES);
    CHECK(securefs::windows_error_to_errno(ERROR_FILE_EXISTS) == EEXIST);
    CHECK(securefs::windows_error_to_errno(ERROR_DIR_NOT_EMPTY) == ENOTEMPTY);
    CHECK(securefs::windows_error_to_errno(ERROR_ALREADY_EXISTS) == EEXIST);
    CHECK(securefs::windows_error_to_errno(ERROR_FILENAME_EXCED_RANGE) == ENAMETOOLONG);
    CHECK(securefs::windows_error_to_errno(ERROR_DIRECTORY) == ENOTDIR);
    CHECK(securefs::windows_error_to_errno(ERROR_NOT_A_REPARSE_POINT) == EINVAL);
    CHECK(securefs::windows_error_to_errno(999999UL) == EPERM);
}

TEST_CASE("Test Windows filetime_to_unix_time and unix_time_to_filetime")
{
    auto check_roundtrip = [](int64_t sec, int64_t nsec)
    {
        fuse_timespec in{};
        in.tv_sec = static_cast<decltype(in.tv_sec)>(sec);
        in.tv_nsec = static_cast<decltype(in.tv_nsec)>(nsec);
        FILETIME ft = securefs::unix_time_to_filetime(&in);
        fuse_timespec out{};
        securefs::filetime_to_unix_time(&ft, &out);
        CHECK(out.tv_nsec >= 0);
        CHECK(out.tv_nsec < 1000000000);
        CHECK(out.tv_sec == sec);
        CHECK(out.tv_nsec == nsec);
    };

    check_roundtrip(0, 0);
    check_roundtrip(1700000000, 123456700);
    check_roundtrip(-10, 0);
    check_roundtrip(-1, 999999900);
    check_roundtrip(-86400, 123456700);
    check_roundtrip(-123456789, 500);

    // Explicitly verify 100ns before Unix epoch (1969-12-31 23:59:59.999999900).
    const uint64_t pre_epoch_tick = 116444736000000000ULL - 1ULL;
    FILETIME ft_pre{};
    ft_pre.dwLowDateTime = static_cast<DWORD>(pre_epoch_tick);
    ft_pre.dwHighDateTime = static_cast<DWORD>(pre_epoch_tick >> 32);
    fuse_timespec ts_pre{};
    securefs::filetime_to_unix_time(&ft_pre, &ts_pre);
    CHECK(ts_pre.tv_sec == -1);
    CHECK(ts_pre.tv_nsec == 999999900);

    // Minimum FILETIME boundary (1601-01-01 00:00:00.000000000).
    FILETIME ft_zero{0, 0};
    fuse_timespec ts_zero{};
    securefs::filetime_to_unix_time(&ft_zero, &ts_zero);
    CHECK(ts_zero.tv_sec == -11644473600LL);
    CHECK(ts_zero.tv_nsec == 0);
    FILETIME ft_zero_rt = securefs::unix_time_to_filetime(&ts_zero);
    CHECK(ft_zero_rt.dwLowDateTime == 0);
    CHECK(ft_zero_rt.dwHighDateTime == 0);
}

TEST_CASE("Test Windows symlink prefix helpers")
{
    const std::string prefixed = securefs::prepend_symlink_prefix("dir/sub/file.txt");
    CHECK(prefixed == R"(\??\UNC\securefs\Pdir\sub\file.txt)");
    CHECK(securefs::remove_symlink_prefix(prefixed) == "dir/sub/file.txt");

    CHECK(securefs::prepend_symlink_prefix("") == R"(\??\UNC\securefs\P)");
    CHECK(securefs::remove_symlink_prefix(R"(\??\UNC\securefs\P)") == "");
    CHECK(securefs::remove_symlink_prefix(R"(C:\plain\path)") == R"(C:\plain\path)");
}

struct BacktickEscapedString
{
    std::string_view str;
};

std::ostream& operator<<(std::ostream& os, const BacktickEscapedString& value)
{
    for (char ch : value.str)
    {
        if (ch == '`')
        {
            os << "``";
        }
        else if (ch == '\n')
        {
            os << "`n";
        }
        else if (ch == '\r')
        {
            os << "`r";
        }
        else if (ch == '\t')
        {
            os << "`t";
        }
        else
        {
            const auto uch = static_cast<unsigned char>(ch);
            if (std::isprint(uch))
            {
                os << ch;
            }
            else
            {
                os << "`x" << std::hex << std::setw(2) << std::setfill('0');
                os << static_cast<unsigned>(uch);
                os << std::dec;
                os << std::setfill(' ');
            }
        }
    }
    return os;
}

struct BacktickEscapedStringVector
{
    const std::vector<std::string>* strs;
};

std::ostream& operator<<(std::ostream& os, const BacktickEscapedStringVector& value)
{
    os << '\n';
    for (const auto& str : *value.strs)
    {
        os << BacktickEscapedString{str} << '\n';
    }
    return os;
}

TEST_CASE("Test win_quote_argv with CommandLineToArgvW")
{
    auto& eng = get_random_number_engine();
    std::uniform_int_distribution<size_t> length_dist(0, 19);
    // Characters 1-127 are ASCII and single-byte in UTF-8.
    // They have the same representation in UTF-16 (as single 16-bit units).
    std::uniform_int_distribution<int> prob_dist(0, 2);    // 0 for special, 1 or 2 for general
    constexpr std::string_view special_chars = "'\"\\ \n\r\t\f\b\v";
    std::uniform_int_distribution<unsigned> char_dist(1, 127);
    std::uniform_int_distribution<size_t> special_char_idx_dist(0, special_chars.length() - 1);

    std::vector<std::string> original_args;
    original_args.reserve(4);

    for (int i = 0; i < 100000; ++i)
    {
        original_args.clear();
        // The UCRT `parse_command_line` assumes that the first argument, which is the executable
        // path, has no funny characters worthy of escaping. So we don't generate a random string
        // here.
        original_args.emplace_back("securefs");
        for (int j = 0; j < 3; ++j)
        {
            size_t len = length_dist(eng);
            std::string arg_str;
            arg_str.reserve(len);
            for (size_t k = 0; k < len; ++k)
            {
                if (prob_dist(eng) == 0)
                {
                    // Choose from special characters
                    arg_str.push_back(special_chars[special_char_idx_dist(eng)]);
                }
                else
                {
                    arg_str.push_back(static_cast<char>(char_dist(eng)));
                }
            }
            original_args.push_back(std::move(arg_str));
        }

        std::string cmd_line_str_utf8;    // This will be UTF-8
        for (size_t j = 0; j < original_args.size(); ++j)
        {
            cmd_line_str_utf8 += OSService::win_quote_argv(original_args[j]);
            if (j < original_args.size() - 1)
            {
                cmd_line_str_utf8 += " ";
            }
        }

        std::wstring cmd_line_str_utf16 = securefs::widen_string(cmd_line_str_utf8);

        int argc_parsed = 0;
        LPWSTR* argvW = CommandLineToArgvW(cmd_line_str_utf16.c_str(), &argc_parsed);

        if (argvW == nullptr)
        {
            FAIL("CommandLineToArgvW failed with error: " << GetLastError() << " for command line: "
                                                          << cmd_line_str_utf8);
            continue;
        }
        DEFER(LocalFree((void*)argvW));

        std::vector<std::string> parsed_args;
        parsed_args.reserve(argc_parsed);
        for (int k = 0; k < argc_parsed; ++k)
        {
            parsed_args.push_back(securefs::narrow_string(argvW[k]));
        }

        CAPTURE(BacktickEscapedStringVector{&original_args});
        CAPTURE(BacktickEscapedString{cmd_line_str_utf8});
        CAPTURE(BacktickEscapedStringVector{&parsed_args});

        REQUIRE(argc_parsed == static_cast<int>(original_args.size()));
        REQUIRE(parsed_args.size() == original_args.size());
        CHECK(parsed_args == original_args);
    }
}
#endif
