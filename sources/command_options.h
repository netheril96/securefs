#pragma once

#include "commands.h"
#include "params.pb.h"

#include <absl/types/span.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace securefs
{
enum class UseInoMode
{
    kTrue,
    kFalse,
    kAuto,
};

UseInoMode parse_use_ino_mode(std::string_view value);

bool resolve_should_use_ino(UseInoMode mode,
                            bool is_full_format,
                            const std::function<bool()>& fs_supports_stable_ino);

enum class NormalizationMode
{
    kNone,
    kNfc,
    kCasefold,
    kCasefoldNfc,
};

std::optional<NormalizationMode> try_parse_normalization_mode(std::string_view value);
NormalizationMode parse_normalization_mode(std::string_view value);

struct MountOptionInputs
{
    bool disable_verification = false;
    int uid_override = -1;
    int gid_override = -1;
    bool enable_xattr = false;
    bool plain_text_names = false;
    NormalizationMode normalization = NormalizationMode::kNone;
    bool allow_sensitive_logging = false;
    int64_t max_idle_seconds = 0;
    bool use_ino = false;
};

MountOptions build_mount_options(const MountOptionInputs& inputs);

struct FuseArgsInputs
{
    std::string executable_name;
    std::string fsname = "securefs";
    std::string fssubtype = "securefs";
    int attr_timeout = 30;
    bool single_threaded = false;
    bool use_ino = false;
    bool disable_apple_double = false;
    std::vector<std::string> extra_fuse_options;
    std::string mount_point;
#ifdef _WIN32
    unsigned thread_count = 0;
#endif
};

std::vector<std::string> build_fuse_args(const FuseArgsInputs& inputs);

std::string format_params_info(const DecryptedSecurefsParams& params, bool unmask);

CommandBase* match_subcommand(std::string_view name,
                              absl::Span<const std::unique_ptr<CommandBase>> commands);
}    // namespace securefs
