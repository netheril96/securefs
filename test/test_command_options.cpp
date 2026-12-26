#include "command_options.h"
#include "commands.h"
#include "exceptions.h"

#include <absl/strings/escaping.h>
#include <doctest/doctest.h>

#include <algorithm>
#include <limits>
#include <memory>
#include <string>
#include <vector>

namespace securefs
{
namespace
{
    class FakeCommand final : public CommandBase
    {
    public:
        FakeCommand(const char* long_name, char short_name, const char* help = "help")
            : long_name_(long_name), short_name_(short_name), help_(help)
        {
        }

        const char* long_name() const noexcept override { return long_name_; }
        char short_name() const noexcept override { return short_name_; }
        const char* help_message() const noexcept override { return help_; }
        int execute() override { return 0; }

    private:
        const char* long_name_;
        char short_name_;
        const char* help_;
    };

    bool contains_arg(const std::vector<std::string>& args, const std::string& target)
    {
        return std::find(args.begin(), args.end(), target) != args.end();
    }

    bool contains_option_pair(const std::vector<std::string>& args,
                              const std::string& flag,
                              const std::string& value)
    {
        for (size_t i = 0; i + 1 < args.size(); ++i)
        {
            if (args[i] == flag && args[i + 1] == value)
            {
                return true;
            }
        }
        return false;
    }

    TEST_CASE("parse_use_ino_mode and resolve_should_use_ino")
    {
        REQUIRE(parse_use_ino_mode("true") == UseInoMode::kTrue);
        REQUIRE(parse_use_ino_mode("false") == UseInoMode::kFalse);
        REQUIRE(parse_use_ino_mode("auto") == UseInoMode::kAuto);

        REQUIRE_THROWS_AS(parse_use_ino_mode(""), InvalidArgumentException);
        REQUIRE_THROWS_AS(parse_use_ino_mode("yes"), InvalidArgumentException);
        REQUIRE_THROWS_AS(parse_use_ino_mode("TRUE"), InvalidArgumentException);

        bool probe_called = false;
        auto probe_true = [&]()
        {
            probe_called = true;
            return true;
        };
        auto probe_false = [&]()
        {
            probe_called = true;
            return false;
        };

        REQUIRE(resolve_should_use_ino(UseInoMode::kTrue, false, probe_false));
        REQUIRE_FALSE(probe_called);

        REQUIRE_FALSE(resolve_should_use_ino(UseInoMode::kFalse, true, probe_true));
        REQUIRE_FALSE(probe_called);

        REQUIRE(resolve_should_use_ino(UseInoMode::kAuto, true, probe_false));
        REQUIRE_FALSE(probe_called);

        REQUIRE(resolve_should_use_ino(UseInoMode::kAuto, false, probe_true));
        REQUIRE(probe_called);

        probe_called = false;
        REQUIRE_FALSE(resolve_should_use_ino(UseInoMode::kAuto, false, probe_false));
        REQUIRE(probe_called);

        REQUIRE_FALSE(resolve_should_use_ino(UseInoMode::kAuto, false, {}));
    }

    TEST_CASE("parse_normalization_mode and try_parse_normalization_mode")
    {
        REQUIRE(try_parse_normalization_mode("none") == NormalizationMode::kNone);
        REQUIRE(try_parse_normalization_mode("nfc") == NormalizationMode::kNfc);
        REQUIRE(try_parse_normalization_mode("casefold") == NormalizationMode::kCasefold);
        REQUIRE(try_parse_normalization_mode("casefold+nfc") == NormalizationMode::kCasefoldNfc);

        REQUIRE_FALSE(try_parse_normalization_mode("").has_value());
        REQUIRE_FALSE(try_parse_normalization_mode("nfd").has_value());
        REQUIRE_FALSE(try_parse_normalization_mode("NFC").has_value());
        REQUIRE_FALSE(try_parse_normalization_mode("bogus").has_value());

        REQUIRE(parse_normalization_mode("none") == NormalizationMode::kNone);
        REQUIRE(parse_normalization_mode("nfc") == NormalizationMode::kNfc);
        REQUIRE(parse_normalization_mode("casefold") == NormalizationMode::kCasefold);
        REQUIRE(parse_normalization_mode("casefold+nfc") == NormalizationMode::kCasefoldNfc);

        REQUIRE_THROWS_AS(parse_normalization_mode(""), InvalidArgumentException);
        REQUIRE_THROWS_AS(parse_normalization_mode("bogus"), InvalidArgumentException);
        REQUIRE_THROWS_AS(parse_normalization_mode("nfd"), InvalidArgumentException);
    }

    TEST_CASE("build_mount_options covers normalization, plain_text_names, and overrides")
    {
        SUBCASE("defaults")
        {
            MountOptionInputs inputs;
            MountOptions opts = build_mount_options(inputs);
            REQUIRE_FALSE(opts.read_only());
            REQUIRE_FALSE(opts.disable_verification());
            REQUIRE_FALSE(opts.has_uid_override());
            REQUIRE_FALSE(opts.has_gid_override());
            REQUIRE_FALSE(opts.enable_xattr());
            REQUIRE_FALSE(opts.plain_text_names());
            REQUIRE_FALSE(opts.case_fold());
            REQUIRE_FALSE(opts.unicode_normalize_nfc());
            REQUIRE_FALSE(opts.allow_sensitive_logging());
            REQUIRE(opts.max_idle_seconds() == 0);
            REQUIRE_FALSE(opts.use_ino());
        }

        SUBCASE("normalization modes")
        {
            MountOptionInputs inputs;

            inputs.normalization = NormalizationMode::kNone;
            MountOptions none_opts = build_mount_options(inputs);
            REQUIRE_FALSE(none_opts.case_fold());
            REQUIRE_FALSE(none_opts.unicode_normalize_nfc());

            inputs.normalization = NormalizationMode::kNfc;
            MountOptions nfc_opts = build_mount_options(inputs);
            REQUIRE_FALSE(nfc_opts.case_fold());
            REQUIRE(nfc_opts.unicode_normalize_nfc());

            inputs.normalization = NormalizationMode::kCasefold;
            MountOptions cf_opts = build_mount_options(inputs);
            REQUIRE(cf_opts.case_fold());
            REQUIRE_FALSE(cf_opts.unicode_normalize_nfc());

            inputs.normalization = NormalizationMode::kCasefoldNfc;
            MountOptions cfnfc_opts = build_mount_options(inputs);
            REQUIRE(cfnfc_opts.case_fold());
            REQUIRE(cfnfc_opts.unicode_normalize_nfc());
        }

        SUBCASE("plain_text_names overrides normalization and explicit flags propagate")
        {
            MountOptionInputs inputs;
            inputs.disable_verification = true;
            inputs.uid_override = 1000;
            inputs.gid_override = 0;
            inputs.enable_xattr = true;
            inputs.plain_text_names = true;
            inputs.normalization = NormalizationMode::kCasefoldNfc;
            inputs.allow_sensitive_logging = true;
            inputs.max_idle_seconds = 300;
            inputs.use_ino = true;

            MountOptions opts = build_mount_options(inputs);
            REQUIRE(opts.disable_verification());
            REQUIRE(opts.has_uid_override());
            REQUIRE(opts.uid_override() == 1000);
            REQUIRE(opts.has_gid_override());
            REQUIRE(opts.gid_override() == 0);
            REQUIRE(opts.enable_xattr());
            REQUIRE(opts.plain_text_names());
            REQUIRE_FALSE(opts.case_fold());
            REQUIRE_FALSE(opts.unicode_normalize_nfc());
            REQUIRE(opts.allow_sensitive_logging());
            REQUIRE(opts.max_idle_seconds() == 300);
            REQUIRE(opts.use_ino());
        }
    }

    TEST_CASE("build_fuse_args builds expected FUSE argument vector")
    {
        FuseArgsInputs inputs;
        inputs.executable_name = "securefs";
        inputs.fsname = "myfs";
        inputs.fssubtype = "mysub";
        inputs.attr_timeout = 12;
        inputs.single_threaded = true;
        inputs.use_ino = true;
        inputs.disable_apple_double = true;
        inputs.extra_fuse_options = {"allow_other", "ro"};
        inputs.mount_point = "/mnt/point with spaces";
#ifdef _WIN32
        inputs.thread_count = 4;
#endif

        const std::vector<std::string> args = build_fuse_args(inputs);
        REQUIRE(args.front() == "securefs");
        REQUIRE(contains_option_pair(args, "-o", "fsname=myfs"));
        REQUIRE(contains_option_pair(args, "-o", "subtype=mysub"));
        REQUIRE(contains_option_pair(args, "-o", "entry_timeout=12"));
        REQUIRE(contains_option_pair(args, "-o", "attr_timeout=12"));
        REQUIRE(contains_option_pair(args, "-o", "negative_timeout=12"));
        REQUIRE(contains_arg(args, "-s"));
        REQUIRE(contains_arg(args, "-f"));
        REQUIRE(contains_option_pair(args, "-o", "allow_other"));
        REQUIRE(contains_option_pair(args, "-o", "ro"));
        REQUIRE(args.back() == "/mnt/point with spaces");

#ifndef _WIN32
        // Removed FUSE 2 mount flags must not be emitted on Unix (libfuse3 rejects them).
        REQUIRE_FALSE(contains_option_pair(args, "-o", "hard_remove"));
        REQUIRE_FALSE(contains_option_pair(args, "-o", "atomic_o_trunc"));
        REQUIRE_FALSE(contains_option_pair(args, "-o", "big_writes"));
        REQUIRE_FALSE(contains_option_pair(args, "-o", "use_ino"));
#endif
#ifdef __APPLE__
        REQUIRE(contains_option_pair(args, "-o", "noappledouble"));
#elif defined(_WIN32)
        REQUIRE(contains_option_pair(args, "-o", "hard_remove"));
        REQUIRE(contains_option_pair(args, "-o", "use_ino"));
        REQUIRE(contains_arg(args, "-ouid=-1,gid=-1,umask=0"));
        REQUIRE(contains_option_pair(args, "-o", "FileInfoTimeout=12000"));
        REQUIRE(contains_option_pair(args, "-o", "DirInfoTimeout=12000"));
        REQUIRE(contains_option_pair(args, "-o", "EaTimeout=12000"));
        REQUIRE(contains_option_pair(args, "-o", "VolumeInfoTimeout=12000"));

        FuseArgsInputs net_inputs = inputs;
        net_inputs.single_threaded = false;
        net_inputs.use_ino = false;
        net_inputs.mount_point = "\\\\server\\share";
        const std::vector<std::string> net_args = build_fuse_args(net_inputs);
        REQUIRE_FALSE(contains_arg(net_args, "-s"));
        REQUIRE_FALSE(contains_option_pair(net_args, "-o", "use_ino"));
        REQUIRE(contains_option_pair(net_args, "-o", "ThreadCount=4"));
        REQUIRE(contains_arg(net_args, "--VolumePrefix=\\server\\share"));
        REQUIRE_FALSE(contains_arg(net_args, "\\\\server\\share"));
#endif

        SUBCASE("attr_timeout rejects negative and overflow-inducing values")
        {
            FuseArgsInputs bad = inputs;
            bad.attr_timeout = -1;
            REQUIRE_THROWS_AS(build_fuse_args(bad), InvalidArgumentException);

            bad.attr_timeout = std::numeric_limits<int>::max() / 1000 + 1;
            REQUIRE_THROWS_AS(build_fuse_args(bad), InvalidArgumentException);

            bad.attr_timeout = std::numeric_limits<int>::max() / 1000;
            REQUIRE_NOTHROW(build_fuse_args(bad));
        }
    }

    TEST_CASE("format_params_info masks and unmasks FullFormatParams and LiteFormatParams")
    {
        SUBCASE("FullFormatParams")
        {
            DecryptedSecurefsParams params;
            params.mutable_size_params()->set_block_size(4096);
            params.mutable_size_params()->set_iv_size(12);
            params.mutable_size_params()->set_max_padding_size(16);
            auto* full = params.mutable_full_format_params();
            full->set_master_key("0123456789abcdef0123456789abcdef");
            full->set_case_insensitive(true);
            full->set_unicode_normalization_agnostic(true);
            full->set_store_time(true);

            const std::string encoded_key = absl::Base64Escape(full->master_key());

            const std::string masked = format_params_info(params, false);
            REQUIRE(masked.find("full_format_params") != std::string::npos);
            REQUIRE(masked.find("4096") != std::string::npos);
            REQUIRE(masked.find(encoded_key) == std::string::npos);
            REQUIRE(params.full_format_params().master_key() == "0123456789abcdef0123456789abcdef");

            const std::string unmasked = format_params_info(params, true);
            REQUIRE(unmasked.find(encoded_key) != std::string::npos);
        }

        SUBCASE("LiteFormatParams")
        {
            DecryptedSecurefsParams params;
            params.mutable_size_params()->set_block_size(4096);
            params.mutable_size_params()->set_iv_size(12);
            auto* lite = params.mutable_lite_format_params();
            lite->set_content_key("content-secret-key-0123456789abc");
            lite->set_name_key("name-secret-key-0123456789abcdef");
            lite->set_padding_key("padding-secret-key-0123456789abc");
            lite->set_xattr_key("xattr-secret-key-0123456789abcde");
            lite->set_long_name_threshold(128);
            lite->set_long_name_suffix(".ll");

            const std::string masked = format_params_info(params, false);
            REQUIRE(masked.find("lite_format_params") != std::string::npos);
            REQUIRE(masked.find(absl::Base64Escape(lite->content_key())) == std::string::npos);
            REQUIRE(masked.find(absl::Base64Escape(lite->name_key())) == std::string::npos);
            REQUIRE(masked.find(absl::Base64Escape(lite->padding_key())) == std::string::npos);
            REQUIRE(masked.find(absl::Base64Escape(lite->xattr_key())) == std::string::npos);
            REQUIRE(params.lite_format_params().content_key()
                    == "content-secret-key-0123456789abc");

            const std::string unmasked = format_params_info(params, true);
            REQUIRE(unmasked.find(absl::Base64Escape(lite->content_key())) != std::string::npos);
            REQUIRE(unmasked.find(absl::Base64Escape(lite->name_key())) != std::string::npos);
            REQUIRE(unmasked.find(absl::Base64Escape(lite->padding_key())) != std::string::npos);
            REQUIRE(unmasked.find(absl::Base64Escape(lite->xattr_key())) != std::string::npos);
        }
    }

    TEST_CASE("match_subcommand handles long, short, empty, unknown, and null entries")
    {
        std::vector<std::unique_ptr<CommandBase>> cmds;
        cmds.push_back(nullptr);
        cmds.push_back(std::make_unique<FakeCommand>("mount", 'm'));
        cmds.push_back(std::make_unique<FakeCommand>("create", '\0'));
        cmds.push_back(std::make_unique<FakeCommand>("info", 'i'));

        REQUIRE(match_subcommand("mount", cmds) == cmds[1].get());
        REQUIRE(match_subcommand("m", cmds) == cmds[1].get());
        REQUIRE(match_subcommand("create", cmds) == cmds[2].get());
        REQUIRE(match_subcommand("info", cmds) == cmds[3].get());
        REQUIRE(match_subcommand("i", cmds) == cmds[3].get());

        REQUIRE(match_subcommand("", cmds) == nullptr);
        REQUIRE(match_subcommand("bogus", cmds) == nullptr);
        REQUIRE(match_subcommand("mm", cmds) == nullptr);
        REQUIRE(match_subcommand("c", cmds) == nullptr);
    }

    TEST_CASE("commands_main bounds and ValuesConstraint validation")
    {
        const char* prog_only[] = {"securefs", nullptr};
        REQUIRE(commands_main(0, prog_only) == 1);
        REQUIRE(commands_main(1, prog_only) == 1);
        REQUIRE(commands_main(1, nullptr) == 1);

        const char* null_prog[] = {nullptr, "version", nullptr};
        REQUIRE(commands_main(2, null_prog) == 1);

        const char* empty_subcmd[] = {"securefs", "", nullptr};
        REQUIRE(commands_main(2, empty_subcmd) == 1);

        const char* null_subcmd[] = {"securefs", nullptr, nullptr};
        REQUIRE(commands_main(2, null_subcmd) == 1);

        const char* unknown_subcmd[] = {"securefs", "no_such_subcommand", nullptr};
        REQUIRE(commands_main(2, unknown_subcmd) == 1);

        const char* bad_norm[]
            = {"securefs", "mount", "--normalization", "bogus", "/data", "/mnt", nullptr};
        REQUIRE(commands_main(6, bad_norm) == 5);

        const char* bad_norm_plain[] = {"securefs",
                                        "mount",
                                        "--plain-text-names",
                                        "--normalization",
                                        "bogus",
                                        "/data",
                                        "/mnt",
                                        nullptr};
        REQUIRE(commands_main(7, bad_norm_plain) == 5);

        const char* bad_use_ino[]
            = {"securefs", "mount", "--use-ino", "bogus", "/data", "/mnt", nullptr};
        REQUIRE(commands_main(6, bad_use_ino) == 5);

        const char* help_cmd[] = {"securefs", "mount", "--help", nullptr};
        REQUIRE(commands_main(3, help_cmd) == 0);
    }
}    // namespace
}    // namespace securefs
