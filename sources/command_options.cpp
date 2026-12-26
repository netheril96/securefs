#include "command_options.h"
#include "exceptions.h"

#include <absl/strings/match.h>
#include <absl/strings/str_cat.h>
#include <absl/strings/str_format.h>
#include <google/protobuf/util/json_util.h>

#include <cstdint>
#include <limits>
#include <utility>

namespace securefs
{
namespace
{
#ifdef _WIN32
    bool is_network_mount(std::string_view mount_point)
    {
        return absl::StartsWith(mount_point, "\\\\") && !absl::StartsWith(mount_point, "\\\\?\\");
    }
#endif

    template <class PrintOption>
    constexpr auto has_always_print_fields_with_no_presence(int)
        -> decltype(std::declval<PrintOption>().always_print_fields_with_no_presence, true)
    {
        return true;
    }

    template <class PrintOption>
    constexpr auto has_always_print_fields_with_no_presence(...)
    {
        return false;
    }

    template <class PrintOption>
    void set_has_always_print_fields_with_no_presence(PrintOption& opt)
    {
        // Compatibility helper between old and new protobuf library.
        if constexpr (has_always_print_fields_with_no_presence<PrintOption>(0))
        {
            opt.always_print_fields_with_no_presence = true;
        }
        else
        {
            opt.always_print_primitive_fields = true;
        }
    }
}    // namespace

UseInoMode parse_use_ino_mode(std::string_view value)
{
    if (value == "true")
    {
        return UseInoMode::kTrue;
    }
    if (value == "false")
    {
        return UseInoMode::kFalse;
    }
    if (value == "auto")
    {
        return UseInoMode::kAuto;
    }
    throwInvalidArgumentException("Invalid --use-ino. Must be true/false/auto.");
}

bool resolve_should_use_ino(UseInoMode mode,
                            bool is_full_format,
                            const std::function<bool()>& fs_supports_stable_ino)
{
    switch (mode)
    {
    case UseInoMode::kTrue:
        return true;
    case UseInoMode::kFalse:
        return false;
    case UseInoMode::kAuto:
        if (is_full_format)
        {
            return true;
        }
        return fs_supports_stable_ino ? fs_supports_stable_ino() : false;
    }
    UNREACHABLE();
}

std::optional<NormalizationMode> try_parse_normalization_mode(std::string_view value)
{
    if (value == "none")
    {
        return NormalizationMode::kNone;
    }
    if (value == "nfc")
    {
        return NormalizationMode::kNfc;
    }
    if (value == "casefold")
    {
        return NormalizationMode::kCasefold;
    }
    if (value == "casefold+nfc")
    {
        return NormalizationMode::kCasefoldNfc;
    }
    return std::nullopt;
}

NormalizationMode parse_normalization_mode(std::string_view value)
{
    auto parsed = try_parse_normalization_mode(value);
    if (!parsed.has_value())
    {
        throwInvalidArgumentException(
            absl::StrCat("Invalid --normalization mode: ",
                         value,
                         ". Valid values: none, nfc, casefold, casefold+nfc."));
    }
    return *parsed;
}

MountOptions build_mount_options(const MountOptionInputs& inputs)
{
    MountOptions mount_options;
    // read_only is always false for now (see tReadOnly provider)
    mount_options.set_read_only(false);
    mount_options.set_disable_verification(inputs.disable_verification);
    if (inputs.uid_override != -1)
    {
        mount_options.set_uid_override(inputs.uid_override);
    }
    if (inputs.gid_override != -1)
    {
        mount_options.set_gid_override(inputs.gid_override);
    }
    mount_options.set_enable_xattr(inputs.enable_xattr);
    if (inputs.plain_text_names)
    {
        mount_options.set_plain_text_names(true);
    }
    else
    {
        mount_options.set_plain_text_names(false);
        if (inputs.normalization == NormalizationMode::kCasefold
            || inputs.normalization == NormalizationMode::kCasefoldNfc)
        {
            mount_options.set_case_fold(true);
        }
        if (inputs.normalization == NormalizationMode::kNfc
            || inputs.normalization == NormalizationMode::kCasefoldNfc)
        {
            mount_options.set_unicode_normalize_nfc(true);
        }
    }
    mount_options.set_allow_sensitive_logging(inputs.allow_sensitive_logging);
    mount_options.set_max_idle_seconds(inputs.max_idle_seconds);
    mount_options.set_use_ino(inputs.use_ino);
    return mount_options;
}

std::vector<std::string> build_fuse_args(const FuseArgsInputs& inputs)
{
    constexpr int kMaxAttrTimeoutSeconds = std::numeric_limits<int>::max() / 1000;
    if (inputs.attr_timeout < 0 || inputs.attr_timeout > kMaxAttrTimeoutSeconds)
    {
        throwInvalidArgumentException(absl::StrFormat(
            "attr_timeout (%d) must be in [0, %d]", inputs.attr_timeout, kMaxAttrTimeoutSeconds));
    }
#ifdef _WIN32
    const bool network_mount = is_network_mount(inputs.mount_point);
#endif
    std::vector<std::string> fuse_args{
        inputs.executable_name,
#ifdef _WIN32
        "-o",
        "hard_remove",
#endif
        "-o",
        "fsname=" + inputs.fsname,
        "-o",
        "subtype=" + inputs.fssubtype,
        "-o",
        absl::StrFormat("entry_timeout=%d", inputs.attr_timeout),
        "-o",
        absl::StrFormat("attr_timeout=%d", inputs.attr_timeout),
        "-o",
        absl::StrFormat("negative_timeout=%d", inputs.attr_timeout),
    };
    if (inputs.single_threaded)
    {
        fuse_args.emplace_back("-s");
    }
    else
    {
#ifdef _WIN32
        fuse_args.emplace_back("-o");
        fuse_args.emplace_back(absl::StrFormat("ThreadCount=%d", inputs.thread_count));
#endif
    }
    // Handling `daemon` ourselves, as FUSE's version interferes with our initialization.
    fuse_args.emplace_back("-f");

#ifdef _WIN32
    // On Unix (libfuse3), hard_remove, atomic_o_trunc, big_writes, and use_ino are no longer
    // accepted as -o mount flags; they are configured in fuse_config / fuse_conn_info in init().
    // Windows stays on WinFsp's FUSE 2.8 API, where hard_remove and use_ino are still mount flags.
    if (inputs.use_ino)
    {
        fuse_args.emplace_back("-o");
        fuse_args.emplace_back("use_ino");
    }
#endif

#ifdef __APPLE__
    if (inputs.disable_apple_double)
    {
        fuse_args.emplace_back("-o");
        fuse_args.emplace_back("noappledouble");
    }
#elif defined(_WIN32)
    fuse_args.emplace_back("-ouid=-1,gid=-1,umask=0");
    if (network_mount)
    {
        fuse_args.emplace_back("--VolumePrefix=" + inputs.mount_point.substr(1));
    }
    const int64_t attr_timeout_ms = static_cast<int64_t>(inputs.attr_timeout) * 1000;
    fuse_args.emplace_back("-o");
    fuse_args.emplace_back(absl::StrFormat("FileInfoTimeout=%d", attr_timeout_ms));
    fuse_args.emplace_back("-o");
    fuse_args.emplace_back(absl::StrFormat("DirInfoTimeout=%d", attr_timeout_ms));
    fuse_args.emplace_back("-o");
    fuse_args.emplace_back(absl::StrFormat("EaTimeout=%d", attr_timeout_ms));
    fuse_args.emplace_back("-o");
    fuse_args.emplace_back(absl::StrFormat("VolumeInfoTimeout=%d", attr_timeout_ms));
#endif
    for (const std::string& opt : inputs.extra_fuse_options)
    {
        fuse_args.emplace_back("-o");
        fuse_args.emplace_back(opt);
    }

#ifdef _WIN32
    if (!network_mount)
#endif
        fuse_args.emplace_back(inputs.mount_point);

    return fuse_args;
}

std::string format_params_info(const DecryptedSecurefsParams& params, bool unmask)
{
    DecryptedSecurefsParams copy = params;
    if (!unmask)
    {
        if (copy.has_lite_format_params())
        {
            copy.mutable_lite_format_params()->mutable_content_key()->clear();
            copy.mutable_lite_format_params()->mutable_name_key()->clear();
            copy.mutable_lite_format_params()->mutable_padding_key()->clear();
            copy.mutable_lite_format_params()->mutable_xattr_key()->clear();
        }
        if (copy.has_full_format_params())
        {
            copy.mutable_full_format_params()->mutable_master_key()->clear();
        }
    }
    std::string json;
    google::protobuf::util::JsonPrintOptions options{};
    options.preserve_proto_field_names = true;
    options.add_whitespace = true;
    set_has_always_print_fields_with_no_presence(options);
    auto status = google::protobuf::util::MessageToJsonString(copy, &json, options);
    if (!status.ok())
    {
        throw_runtime_error("Failed to convert params to JSON: " + status.ToString());
    }
    return json;
}

CommandBase* match_subcommand(std::string_view name,
                              absl::Span<const std::unique_ptr<CommandBase>> commands)
{
    for (const auto& command : commands)
    {
        if (!command)
        {
            continue;
        }
        if (name == command->long_name())
        {
            return command.get();
        }
        if (name.size() == 1 && command->short_name() != 0 && name[0] == command->short_name())
        {
            return command.get();
        }
    }
    return nullptr;
}
}    // namespace securefs
