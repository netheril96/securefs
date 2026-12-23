#pragma once

#include "fuse_high_level_ops_base.h"
#include "platform.h"

#include <absl/strings/escaping.h>
#include <absl/strings/str_cat.h>
#include <absl/strings/str_join.h>
#include <doctest/doctest.h>

#include <memory>
#include <random>
#include <string>
#include <string_view>
#include <vector>

std::mt19937& get_random_number_engine();

inline doctest::String to_doc_str(std::string_view view)
{
    return {view.data(), static_cast<doctest::String::size_type>(view.size())};
}

template <>
struct doctest::StringMaker<std::string_view>
{
    static doctest::String convert(const std::string_view& value) { return to_doc_str(value); }
};

template <>
struct doctest::StringMaker<std::vector<std::string>>
{
    static doctest::String convert(std::vector<std::string> value)
    {
        for (auto&& str : value)
        {
            str = absl::Utf8SafeCEscape(str);
        }
        return to_doc_str(absl::StrCat("[", absl::StrJoin(value, ", "), "]"));
    }
};

namespace securefs::testing
{

// Creates an isolated temporary directory under relative "tmp/" using OSService.
// Do NOT use C++ filesystem APIs here (broken UTF-8 / long-path handling on Windows; always use
// OSService) and do NOT use system temp_directory_path() / TMPDIR (typically tmpfs, which masks
// real filesystem behavior; always isolate under <cwd>/tmp).
class TempDir final
{
private:
    std::string path_;

public:
    DISABLE_COPY_MOVE(TempDir)

    explicit TempDir(std::string_view prefix = "securefs_test_");
    ~TempDir() noexcept;

    const std::string& path() const noexcept { return path_; }
    std::shared_ptr<OSService> os_service() const;
};

std::string read_all_file(const OSService& os, const std::string& rel_path);

enum class CaseSensitivity
{
    CaseSensitive,
    CaseInsensitive
};

enum class ResolveSymlinks
{
    NO,
    YES
};

void test_fuse_ops(FuseHighLevelOpsBase& ops,
                   OSService& repo_root,
                   CaseSensitivity case_sensitivity = CaseSensitivity::CaseSensitive,
                   ResolveSymlinks resolve_symlinks = ResolveSymlinks::NO);
}    // namespace securefs::testing
