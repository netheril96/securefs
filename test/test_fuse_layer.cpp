#include "exceptions.h"
#include "fuse_high_level_ops_base.h"
#include "fuse_hook.h"
#include "fuse_tracer_v2.h"
#include "logger.h"
#include "myutils.h"
#include "platform.h"
#include "test_common.h"

#include <absl/base/thread_annotations.h>
#include <absl/synchronization/mutex.h>
#include <absl/time/clock.h>
#include <absl/time/time.h>
#include <doctest/doctest.h>

#include <cerrno>
#include <cstring>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <linux/fs.h>
#elif defined(__APPLE__)
#include <stdio.h>
#endif

namespace securefs
{
namespace
{
    class RecordingFuseHook final : public FuseHook
    {
    public:
        RecordingFuseHook() = default;
        RecordingFuseHook(std::string name, std::vector<std::string>* order_log)
            : name_(std::move(name)), order_log_(order_log)
        {
        }

        void notify_activity() override
        {
            ++count_;
            if (order_log_)
            {
                order_log_->push_back(name_);
            }
        }

        int count() const { return count_; }

    private:
        std::string name_;
        std::vector<std::string>* order_log_ = nullptr;
        int count_ = 0;
    };

    class FakeFuseHighLevelOps final : public FuseHighLevelOpsBase
    {
    public:
        bool statfs_enabled = true;
        bool getattr_enabled = true;
        bool opendir_enabled = true;
        bool releasedir_enabled = true;
        bool readdir_enabled = true;
        bool create_enabled = true;
        bool open_enabled = true;
        bool release_enabled = true;
        bool read_enabled = true;
        bool write_enabled = true;
        bool flush_enabled = true;
        bool unlink_enabled = true;
        bool mkdir_enabled = true;
        bool rmdir_enabled = true;
        bool chmod_enabled = true;
        bool chown_enabled = true;
        bool symlink_enabled = true;
        bool link_enabled = true;
        bool readlink_enabled = true;
        bool rename_enabled = true;
        bool fsync_enabled = true;
        bool fsyncdir_enabled = true;
        bool truncate_enabled = true;
        bool utimens_enabled = true;
        bool listxattr_enabled = true;
        bool getxattr_enabled = true;
        bool setxattr_enabled = true;
        bool removexattr_enabled = true;
        bool getpath_enabled = false;
        bool ioctl_enabled = false;
        bool use_ino_enabled = false;
        bool supports_readdir_plus_enabled = false;

        int ioctl_rc = -ENOSYS;
        fuse_conn_info* last_init_conn = nullptr;
        fuse_file_info* last_getattr_info = nullptr;
        ReaddirFlags last_readdir_flags = ReaddirFlags::kNone;
        fuse_file_info* last_chmod_info = nullptr;
        fuse_file_info* last_chown_info = nullptr;
        RenameFlags last_rename_flags = RenameFlags::kNone;
        fuse_file_info* last_truncate_info = nullptr;
        fuse_file_info* last_utimens_info = nullptr;
        std::function<int(const char*, const char*, char*, size_t, uint32_t, const fuse_context*)>
            getxattr_handler;
        std::vector<std::string> calls;

        bool use_ino() const override { return use_ino_enabled; }
        bool supports_readdir_plus() const override { return supports_readdir_plus_enabled; }

        void initialize(fuse_conn_info* conn, absl::FunctionRef<void(uint64_t)> enable_cap) override
        {
            last_init_conn = conn;
            enable_cap(1ull << 33);
            calls.emplace_back("initialize");
        }

        bool has_statfs() const override { return statfs_enabled; }
        int vstatfs(const char*, fuse_statvfs*, const fuse_context*) override
        {
            calls.emplace_back("vstatfs");
            return 101;
        }

        bool has_getattr() const override { return getattr_enabled; }
        int vgetattr(const char*, fuse_stat*, fuse_file_info* info, const fuse_context*) override
        {
            last_getattr_info = info;
            calls.emplace_back("vgetattr");
            return 102;
        }

        bool has_opendir() const override { return opendir_enabled; }
        int vopendir(const char*, fuse_file_info*, const fuse_context*) override
        {
            calls.emplace_back("vopendir");
            return 104;
        }

        bool has_releasedir() const override { return releasedir_enabled; }
        int vreleasedir(const char*, fuse_file_info*, const fuse_context*) override
        {
            calls.emplace_back("vreleasedir");
            return 105;
        }

        bool has_readdir() const override { return readdir_enabled; }
        int vreaddir(const char*,
                     DirFiller,
                     fuse_off_t,
                     fuse_file_info*,
                     ReaddirFlags flags,
                     const fuse_context*) override
        {
            last_readdir_flags = flags;
            calls.emplace_back("vreaddir");
            return 106;
        }

        bool has_create() const override { return create_enabled; }
        int vcreate(const char*, fuse_mode_t, fuse_file_info*, const fuse_context*) override
        {
            calls.emplace_back("vcreate");
            return 107;
        }

        bool has_open() const override { return open_enabled; }
        int vopen(const char*, fuse_file_info*, const fuse_context*) override
        {
            calls.emplace_back("vopen");
            return 108;
        }

        bool has_release() const override { return release_enabled; }
        int vrelease(const char*, fuse_file_info*, const fuse_context*) override
        {
            calls.emplace_back("vrelease");
            return 109;
        }

        bool has_read() const override { return read_enabled; }
        int
        vread(const char*, char*, size_t, fuse_off_t, fuse_file_info*, const fuse_context*) override
        {
            calls.emplace_back("vread");
            return 110;
        }

        bool has_write() const override { return write_enabled; }
        int vwrite(const char*,
                   const char*,
                   size_t,
                   fuse_off_t,
                   fuse_file_info*,
                   const fuse_context*) override
        {
            calls.emplace_back("vwrite");
            return 111;
        }

        bool has_flush() const override { return flush_enabled; }
        int vflush(const char*, fuse_file_info*, const fuse_context*) override
        {
            calls.emplace_back("vflush");
            return 112;
        }

        bool has_unlink() const override { return unlink_enabled; }
        int vunlink(const char*, const fuse_context*) override
        {
            calls.emplace_back("vunlink");
            return 114;
        }

        bool has_mkdir() const override { return mkdir_enabled; }
        int vmkdir(const char*, fuse_mode_t, const fuse_context*) override
        {
            calls.emplace_back("vmkdir");
            return 115;
        }

        bool has_rmdir() const override { return rmdir_enabled; }
        int vrmdir(const char*, const fuse_context*) override
        {
            calls.emplace_back("vrmdir");
            return 116;
        }

        bool has_chmod() const override { return chmod_enabled; }
        int vchmod(const char*, fuse_mode_t, fuse_file_info* info, const fuse_context*) override
        {
            last_chmod_info = info;
            calls.emplace_back("vchmod");
            return 117;
        }

        bool has_chown() const override { return chown_enabled; }
        int vchown(
            const char*, fuse_uid_t, fuse_gid_t, fuse_file_info* info, const fuse_context*) override
        {
            last_chown_info = info;
            calls.emplace_back("vchown");
            return 118;
        }

        bool has_symlink() const override { return symlink_enabled; }
        int vsymlink(const char*, const char*, const fuse_context*) override
        {
            calls.emplace_back("vsymlink");
            return 119;
        }

        bool has_link() const override { return link_enabled; }
        int vlink(const char*, const char*, const fuse_context*) override
        {
            calls.emplace_back("vlink");
            return 120;
        }

        bool has_readlink() const override { return readlink_enabled; }
        int vreadlink(const char*, char*, size_t, const fuse_context*) override
        {
            calls.emplace_back("vreadlink");
            return 121;
        }

        bool has_rename() const override { return rename_enabled; }
        int vrename(const char*, const char*, RenameFlags flags, const fuse_context*) override
        {
            last_rename_flags = flags;
            calls.emplace_back("vrename");
            return 122;
        }

        bool has_fsync() const override { return fsync_enabled; }
        int vfsync(const char*, int, fuse_file_info*, const fuse_context*) override
        {
            calls.emplace_back("vfsync");
            return 123;
        }

        bool has_fsyncdir() const override { return fsyncdir_enabled; }
        int vfsyncdir(const char*, int, fuse_file_info*, const fuse_context*) override
        {
            calls.emplace_back("vfsyncdir");
            return 131;
        }

        bool has_truncate() const override { return truncate_enabled; }
        int vtruncate(const char*, fuse_off_t, fuse_file_info* info, const fuse_context*) override
        {
            last_truncate_info = info;
            calls.emplace_back("vtruncate");
            return 124;
        }

        bool has_utimens() const override { return utimens_enabled; }
        int vutimens(const char*,
                     const fuse_timespec*,
                     fuse_file_info* info,
                     const fuse_context*) override
        {
            last_utimens_info = info;
            calls.emplace_back("vutimens");
            return 125;
        }

        bool has_listxattr() const override { return listxattr_enabled; }
        int vlistxattr(const char*, char*, size_t, const fuse_context*) override
        {
            calls.emplace_back("vlistxattr");
            return 126;
        }

        bool has_getxattr() const override { return getxattr_enabled; }
        int vgetxattr(const char* path,
                      const char* name,
                      char* value,
                      size_t size,
                      uint32_t position,
                      const fuse_context* ctx) override
        {
            calls.emplace_back("vgetxattr");
            if (getxattr_handler)
            {
                return getxattr_handler(path, name, value, size, position, ctx);
            }
            return 127;
        }

        bool has_setxattr() const override { return setxattr_enabled; }
        int vsetxattr(const char*,
                      const char*,
                      const char*,
                      size_t,
                      int,
                      uint32_t,
                      const fuse_context*) override
        {
            calls.emplace_back("vsetxattr");
            return 128;
        }

        bool has_removexattr() const override { return removexattr_enabled; }
        int vremovexattr(const char*, const char*, const fuse_context*) override
        {
            calls.emplace_back("vremovexattr");
            return 129;
        }

        bool has_getpath() const override { return getpath_enabled; }
        int vgetpath(const char*, char*, size_t, fuse_file_info*, const fuse_context*) override
        {
            calls.emplace_back("vgetpath");
            return 130;
        }

        bool has_ioctl() const override { return ioctl_enabled; }
        int vioctl(const char*,
                   unsigned int,
                   void*,
                   struct fuse_file_info*,
                   unsigned int,
                   void*,
                   const fuse_context*) override
        {
            calls.emplace_back("vioctl");
            return ioctl_rc;
        }
    };

    TEST_CASE("HookedFuseHighLevelOps, NoOpFuseHook, and MultiFuseHook")
    {
        SUBCASE("NoOpFuseHook and empty MultiFuseHook")
        {
            NoOpFuseHook noop;
            noop.notify_activity();

            MultiFuseHook empty_multi;
            empty_multi.notify_activity();
        }

        SUBCASE("MultiFuseHook invokes registered hooks in order")
        {
            std::vector<std::string> order;
            auto h1 = std::make_shared<RecordingFuseHook>("first", &order);
            auto h2 = std::make_shared<RecordingFuseHook>("second", &order);
            auto h3 = std::make_shared<RecordingFuseHook>("third", &order);

            MultiFuseHook multi;
            multi.add_hook(h1);
            multi.add_hook(h2);
            multi.add_hook(h3);

            multi.notify_activity();
            REQUIRE(order == std::vector<std::string>{"first", "second", "third"});
            REQUIRE(h1->count() == 1);
            REQUIRE(h2->count() == 1);
            REQUIRE(h3->count() == 1);
        }

        SUBCASE("HookedFuseHighLevelOps notifies hook and forwards all ops")
        {
            auto fake = std::make_shared<FakeFuseHighLevelOps>();
            auto hook = std::make_shared<RecordingFuseHook>();
            HookedFuseHighLevelOps hooked(fake, hook);

            fuse_statvfs svfs{};
            fuse_stat st{};
            fuse_file_info fi{};
            fuse_timespec ts[2]{};
            char buf[16]{};
            auto noop_filler
                = [](const char*, const fuse_stat*, fuse_off_t, FillDirFlags) { return 0; };

            fuse_conn_info conn{};
            uint64_t enabled_caps = 0;
            hooked.initialize(&conn, [&](uint64_t cap) { enabled_caps |= cap; });
            REQUIRE(fake->last_init_conn == &conn);
            REQUIRE(enabled_caps == (1ull << 33));
            REQUIRE(hook->count() == 0);

            REQUIRE(hooked.vstatfs("/", &svfs, nullptr) == 101);
            REQUIRE(hooked.vgetattr("/", &st, nullptr, nullptr) == 102);
            REQUIRE(fake->last_getattr_info == nullptr);
            REQUIRE(hooked.vgetattr("/", &st, &fi, nullptr) == 102);
            REQUIRE(fake->last_getattr_info == &fi);
            REQUIRE(hooked.vopendir("/", &fi, nullptr) == 104);
            REQUIRE(hooked.vreleasedir("/", &fi, nullptr) == 105);
            REQUIRE(hooked.vreaddir("/", noop_filler, 0, &fi, ReaddirFlags::kPlus, nullptr) == 106);
            REQUIRE(fake->last_readdir_flags == ReaddirFlags::kPlus);
            REQUIRE(hooked.vcreate("/a", 0644, &fi, nullptr) == 107);
            REQUIRE(hooked.vopen("/a", &fi, nullptr) == 108);
            REQUIRE(hooked.vrelease("/a", &fi, nullptr) == 109);
            REQUIRE(hooked.vread("/a", buf, sizeof(buf), 0, &fi, nullptr) == 110);
            REQUIRE(hooked.vwrite("/a", buf, sizeof(buf), 0, &fi, nullptr) == 111);
            REQUIRE(hooked.vflush("/a", &fi, nullptr) == 112);
            REQUIRE(hooked.vtruncate("/a", 0, &fi, nullptr) == 124);
            REQUIRE(fake->last_truncate_info == &fi);
            REQUIRE(hooked.vunlink("/a", nullptr) == 114);
            REQUIRE(hooked.vmkdir("/d", 0755, nullptr) == 115);
            REQUIRE(hooked.vrmdir("/d", nullptr) == 116);
            REQUIRE(hooked.vchmod("/a", 0600, &fi, nullptr) == 117);
            REQUIRE(fake->last_chmod_info == &fi);
            REQUIRE(hooked.vchown("/a", 1, 2, &fi, nullptr) == 118);
            REQUIRE(fake->last_chown_info == &fi);
            REQUIRE(hooked.vsymlink("target", "/link", nullptr) == 119);
            REQUIRE(hooked.vlink("/a", "/b", nullptr) == 120);
            REQUIRE(hooked.vreadlink("/link", buf, sizeof(buf), nullptr) == 121);
            REQUIRE(hooked.vrename("/a", "/b", RenameFlags::kExchange, nullptr) == 122);
            REQUIRE(fake->last_rename_flags == RenameFlags::kExchange);
            REQUIRE(hooked.vfsync("/a", 1, &fi, nullptr) == 123);
            REQUIRE(hooked.vfsyncdir("/d", 0, &fi, nullptr) == 131);
            REQUIRE(hooked.vtruncate("/a", 0, nullptr, nullptr) == 124);
            REQUIRE(fake->last_truncate_info == nullptr);
            REQUIRE(hooked.vutimens("/a", ts, &fi, nullptr) == 125);
            REQUIRE(fake->last_utimens_info == &fi);
            REQUIRE(hooked.vlistxattr("/a", buf, sizeof(buf), nullptr) == 126);
            REQUIRE(hooked.vgetxattr("/a", "user.k", buf, sizeof(buf), 0, nullptr) == 127);
            REQUIRE(hooked.vsetxattr("/a", "user.k", "v", 1, 0, 0, nullptr) == 128);
            REQUIRE(hooked.vremovexattr("/a", "user.k", nullptr) == 129);
            REQUIRE(hooked.vgetpath("/a", buf, sizeof(buf), &fi, nullptr) == 130);
            REQUIRE(hooked.vioctl("/a", 0, nullptr, &fi, 0, nullptr, nullptr) == -ENOSYS);

            REQUIRE(hook->count() == 32);
            REQUIRE(fake->calls.size() == 33);
        }
    }

    TEST_CASE("IdleShutdownHook timeout, activity reset, and destruction")
    {
        struct ShutdownTracker
        {
            mutable absl::Mutex mu;
            int count ABSL_GUARDED_BY(mu) = 0;
            absl::Time last_fired_at ABSL_GUARDED_BY(mu) = absl::InfinitePast();

            void fire()
            {
                absl::MutexLock l(mu);
                ++count;
                last_fired_at = absl::Now();
            }

            int get() const
            {
                absl::MutexLock l(mu);
                return count;
            }

            absl::Time get_last_fired_at() const
            {
                absl::MutexLock l(mu);
                return last_fired_at;
            }

            bool wait_for_count(int expected, absl::Duration timeout = absl::Seconds(5))
            {
                absl::MutexLock l(mu);
                struct State
                {
                    const ShutdownTracker* self;
                    int expected;
                };
                State state{this, expected};
                return mu.AwaitWithTimeout(absl::Condition(
                                               +[](const State* s)
                                                    ABSL_EXCLUSIVE_LOCKS_REQUIRED(s->self->mu)
                                               { return s->self->count >= s->expected; },
                                               &state),
                                           timeout);
            }
        };

        SUBCASE("notify_activity extends deadline and fires once at new deadline")
        {
            const absl::Duration timeout = absl::Milliseconds(250);
            ShutdownTracker tracker;

            IdleShutdownHook hook(timeout, [&]() { tracker.fire(); });
            absl::SleepFor(absl::Milliseconds(80));

            const absl::Time reset_at = absl::Now();
            hook.notify_activity();

            REQUIRE(tracker.wait_for_count(1));
            CHECK(tracker.get() == 1);
            CHECK(tracker.get_last_fired_at() >= reset_at + absl::Milliseconds(200));
        }

        SUBCASE("destroying IdleShutdownHook before timeout does not trigger shutdown")
        {
            ShutdownTracker tracker;
            {
                IdleShutdownHook hook(absl::Hours(1), [&]() { tracker.fire(); });
                absl::SleepFor(absl::Milliseconds(20));
            }
            REQUIRE(tracker.get() == 0);
        }
    }

    TEST_CASE("wrap_as_unmountable_fuse wrappers")
    {
        SUBCASE("use_fuse_t = false uses SpecialIoctlFuseHighLevelOps")
        {
            auto fake = std::make_shared<FakeFuseHighLevelOps>();
            int shutdown_calls = 0;
            auto wrapped = wrap_as_unmountable_fuse(fake, false, [&]() { ++shutdown_calls; });

            REQUIRE(wrapped->has_ioctl());

            unsigned magic = 0;
            REQUIRE(
                wrapped->vioctl(
                    "/", OSService::get_cmd_for_query_ioctl(), nullptr, nullptr, 0, &magic, nullptr)
                == 0);
            REQUIRE(magic == OSService::get_magic_for_mounted_status());
            REQUIRE(wrapped->vioctl("/",
                                    static_cast<int>(OSService::get_cmd_for_query_ioctl()),
                                    nullptr,
                                    nullptr,
                                    0,
                                    nullptr,
                                    nullptr)
                    == -EFAULT);
            // Verify unaligned byte buffer write succeeds without UB
            char unaligned_buf[sizeof(unsigned) + 1]{};
            REQUIRE(wrapped->vioctl("/",
                                    static_cast<int>(OSService::get_cmd_for_query_ioctl()),
                                    nullptr,
                                    nullptr,
                                    0,
                                    unaligned_buf + 1,
                                    nullptr)
                    == 0);
            unsigned unaligned_magic = 0;
            std::memcpy(&unaligned_magic, unaligned_buf + 1, sizeof(unaligned_magic));
            REQUIRE(unaligned_magic == OSService::get_magic_for_mounted_status());
            REQUIRE(shutdown_calls == 0);
            REQUIRE(fake->calls.empty());

            REQUIRE(wrapped->vioctl("/",
                                    OSService::get_cmd_for_trigger_unmount_ioctl(),
                                    nullptr,
                                    nullptr,
                                    0,
                                    nullptr,
                                    nullptr)
                    == 0);
            REQUIRE(shutdown_calls == 1);
            REQUIRE(fake->calls.empty());

            fake->ioctl_rc = -ENOSYS;
            REQUIRE(wrapped->vioctl("/", 0x1234, nullptr, nullptr, 0, nullptr, nullptr)
                    == -ENOTSUP);
            REQUIRE(fake->calls == std::vector<std::string>{"vioctl"});

            fake->ioctl_rc = -EACCES;
            REQUIRE(wrapped->vioctl("/", 0x1234, nullptr, nullptr, 0, nullptr, nullptr) == -EACCES);
            REQUIRE(shutdown_calls == 1);
        }

        SUBCASE("use_fuse_t = true uses SpecialFiledFuseHighLevelOps")
        {
            auto fake = std::make_shared<FakeFuseHighLevelOps>();
            fake->getattr_enabled = false;
            fake->rmdir_enabled = false;
            int shutdown_calls = 0;
            auto wrapped = wrap_as_unmountable_fuse(fake, true, [&]() { ++shutdown_calls; });

            REQUIRE(wrapped->has_getattr());
            REQUIRE(wrapped->has_rmdir());

            const std::string special_path = "/" + std::string(special_unmount_file_name());
            fuse_stat st{};
            fuse_context ctx{};
            ctx.uid = 1234;
            ctx.gid = 5678;

            REQUIRE(wrapped->vgetattr(special_path.c_str(), &st, nullptr, &ctx) == 0);
            REQUIRE(st.st_mode == (S_IFDIR | 0777));
            REQUIRE(st.st_nlink == 2);
            REQUIRE(st.st_uid == 1234);
            REQUIRE(st.st_gid == 5678);
            REQUIRE(fake->calls.empty());

            REQUIRE(wrapped->vgetattr("/regular", &st, nullptr, &ctx) == 102);
            REQUIRE(fake->last_getattr_info == nullptr);
            REQUIRE(fake->calls == std::vector<std::string>{"vgetattr"});

            fuse_file_info fi{};
            fi.fh = 42;
            REQUIRE(wrapped->vgetattr(nullptr, &st, &fi, &ctx) == 102);
            REQUIRE(fake->last_getattr_info == &fi);
            // Open handle (info != nullptr) always delegates even if special_path is also passed.
            REQUIRE(wrapped->vgetattr(special_path.c_str(), &st, &fi, &ctx) == 102);
            REQUIRE(fake->last_getattr_info == &fi);
            REQUIRE(fake->calls == std::vector<std::string>{"vgetattr", "vgetattr", "vgetattr"});

            REQUIRE(wrapped->vrmdir("/regular_dir", &ctx) == 116);
            REQUIRE(shutdown_calls == 0);
            REQUIRE(fake->calls
                    == std::vector<std::string>{"vgetattr", "vgetattr", "vgetattr", "vrmdir"});

            REQUIRE(wrapped->vrmdir(special_path.c_str(), &ctx) == 0);
            REQUIRE(shutdown_calls == 1);
            REQUIRE(fake->calls.size() == 4);
        }
    }

    TEST_CASE("AllowSensitiveLoggingFuseHighLevelOps, build_ops, and dispatch_getxattr")
    {
        SUBCASE("AllowSensitiveLoggingFuseHighLevelOps overrides allow_sensitive_logging")
        {
            auto fake = std::make_shared<FakeFuseHighLevelOps>();
            REQUIRE_FALSE(fake->allow_sensitive_logging());

            AllowSensitiveLoggingFuseHighLevelOps wrapped(fake);
            REQUIRE(wrapped.allow_sensitive_logging());
            fuse_stat st{};
            REQUIRE(wrapped.vgetattr("/x", &st, nullptr, nullptr) == 102);
            REQUIRE(fake->calls == std::vector<std::string>{"vgetattr"});
        }

        SUBCASE("use_ino() and supports_readdir_plus() propagate through DelegateFuseHighLevelOps "
                "wrapper stack")
        {
            for (bool expected : {false, true})
            {
                auto fake = std::make_shared<FakeFuseHighLevelOps>();
                fake->use_ino_enabled = expected;
                fake->supports_readdir_plus_enabled = expected;
                auto hooked = std::make_shared<HookedFuseHighLevelOps>(
                    fake, std::make_shared<NoOpFuseHook>());
                auto sensitive = std::make_shared<AllowSensitiveLoggingFuseHighLevelOps>(hooked);
                auto wrapped_ioctl = wrap_as_unmountable_fuse(sensitive, false, []() {});
                auto wrapped_fuset = wrap_as_unmountable_fuse(sensitive, true, []() {});

                REQUIRE(hooked->use_ino() == expected);
                REQUIRE(sensitive->use_ino() == expected);
                REQUIRE(wrapped_ioctl->use_ino() == expected);
                REQUIRE(wrapped_fuset->use_ino() == expected);
                REQUIRE(hooked->supports_readdir_plus() == expected);
                REQUIRE(sensitive->supports_readdir_plus() == expected);
                REQUIRE(wrapped_ioctl->supports_readdir_plus() == expected);
                REQUIRE(wrapped_fuset->supports_readdir_plus() == expected);
            }
        }

        SUBCASE("configure_init sets FUSE 3 config/capabilities and declines WRITEBACK_CACHE")
        {
            FakeFuseHighLevelOps fake;
            fake.use_ino_enabled = true;

            fuse_conn_info conn{};
            uint64_t all_caps = 0;
#ifdef FUSE_CAP_ASYNC_READ
            all_caps |= FUSE_CAP_ASYNC_READ;
#endif
#ifdef FUSE_CAP_ATOMIC_O_TRUNC
            all_caps |= FUSE_CAP_ATOMIC_O_TRUNC;
#endif
#if defined(_WIN32) && defined(FUSE_CAP_BIG_WRITES)
            all_caps |= FUSE_CAP_BIG_WRITES;
#endif
#ifdef FUSE_CAP_CACHE_SYMLINKS
            all_caps |= FUSE_CAP_CACHE_SYMLINKS;
#endif
#ifdef FUSE_CAP_IOCTL_DIR
            all_caps |= FUSE_CAP_IOCTL_DIR;
#endif
#if !defined(_WIN32) && defined(FUSE_CAP_PARALLEL_DIROPS)
            all_caps |= FUSE_CAP_PARALLEL_DIROPS;
#endif
#if defined(__APPLE__) && defined(FUSE_CAP_RENAME_EXCL)
            all_caps |= FUSE_CAP_RENAME_EXCL;
#endif
#if defined(__APPLE__) && defined(FUSE_CAP_RENAME_SWAP)
            all_caps |= FUSE_CAP_RENAME_SWAP;
#endif
#ifdef FUSE_CAP_WRITEBACK_CACHE
            all_caps |= FUSE_CAP_WRITEBACK_CACHE;
#endif
            conn.capable = static_cast<unsigned int>(all_caps);
#if !defined(_WIN32) && defined(FUSE_MAKE_VERSION) && FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
            conn.capable_ext = all_caps;
#endif

            uint64_t enabled = 0;
#ifndef _WIN32
            uint64_t disabled = 0;
            fuse_config cfg{};
            FuseHighLevelOpsBase::configure_init(
                &fake,
                &conn,
                &cfg,
                [&](uint64_t cap) { enabled |= cap; },
                [&](uint64_t cap) { disabled |= cap; });
            REQUIRE(cfg.hard_remove == 1);
            REQUIRE(cfg.nullpath_ok == 1);
            REQUIRE(cfg.use_ino == 1);
#ifdef FUSE_CAP_READDIRPLUS
            // fake.supports_readdir_plus_enabled defaults to false -> explicitly unset READDIRPLUS
            REQUIRE((disabled & FUSE_CAP_READDIRPLUS) != 0);
#endif
#ifdef FUSE_CAP_READDIRPLUS_AUTO
            REQUIRE((disabled & FUSE_CAP_READDIRPLUS_AUTO) != 0);
#endif
#if defined(FUSE_MAKE_VERSION) && FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
            REQUIRE(cfg.no_rofd_flush == 1);
            REQUIRE(conn.no_interrupt == 1);
#endif
#else
            FuseHighLevelOpsBase::configure_init(
                &fake, &conn, [&](uint64_t cap) { enabled |= cap; });
#endif

#ifdef FUSE_CAP_ASYNC_READ
            REQUIRE((enabled & FUSE_CAP_ASYNC_READ) != 0);
#endif
#ifdef FUSE_CAP_ATOMIC_O_TRUNC
            REQUIRE((enabled & FUSE_CAP_ATOMIC_O_TRUNC) != 0);
#endif
#if defined(_WIN32) && defined(FUSE_CAP_BIG_WRITES)
            REQUIRE((enabled & FUSE_CAP_BIG_WRITES) != 0);
#endif
#ifdef FUSE_CAP_CACHE_SYMLINKS
            REQUIRE((enabled & FUSE_CAP_CACHE_SYMLINKS) != 0);
#endif
#ifdef FUSE_CAP_IOCTL_DIR
            REQUIRE((enabled & FUSE_CAP_IOCTL_DIR) != 0);
#endif
#if !defined(_WIN32) && defined(FUSE_CAP_PARALLEL_DIROPS)
            REQUIRE((enabled & FUSE_CAP_PARALLEL_DIROPS) != 0);
#endif
#if defined(__APPLE__) && defined(FUSE_CAP_RENAME_EXCL)
            REQUIRE((enabled & FUSE_CAP_RENAME_EXCL) != 0);
#endif
#if defined(__APPLE__) && defined(FUSE_CAP_RENAME_SWAP)
            REQUIRE((enabled & FUSE_CAP_RENAME_SWAP) != 0);
#endif
#ifdef FUSE_CAP_WRITEBACK_CACHE
            REQUIRE((enabled & FUSE_CAP_WRITEBACK_CACHE) == 0);
#endif
            // FakeFuseHighLevelOps::initialize() was invoked and enabled 1ull << 33.
            REQUIRE((enabled & (1ull << 33)) != 0);
            REQUIRE(fake.last_init_conn == &conn);

            // When kernel advertises zero capabilities, configure_init must not enable any
            // unadvertised FUSE capability (only FakeFuseHighLevelOps::initialize's custom bit).
            fuse_conn_info empty_conn{};
            empty_conn.capable = 0;
#if !defined(_WIN32) && defined(FUSE_MAKE_VERSION) && FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
            empty_conn.capable_ext = 0;
#endif
            uint64_t empty_enabled = 0;
#ifndef _WIN32
            fuse_config cfg_empty{};
            FuseHighLevelOpsBase::configure_init(
                &fake,
                &empty_conn,
                &cfg_empty,
                [&](uint64_t cap) { empty_enabled |= cap; },
                [](uint64_t) {});
#else
            FuseHighLevelOpsBase::configure_init(
                &fake, &empty_conn, [&](uint64_t cap) { empty_enabled |= cap; });
#endif
            REQUIRE(empty_enabled == (1ull << 33));

#ifndef _WIN32
            fake.use_ino_enabled = false;
            fake.supports_readdir_plus_enabled = true;
            uint64_t disabled_when_rdp_supported = 0;
            fuse_config cfg_no_ino{};
            FuseHighLevelOpsBase::configure_init(
                &fake,
                &conn,
                &cfg_no_ino,
                [](uint64_t) {},
                [&](uint64_t cap) { disabled_when_rdp_supported |= cap; });
            REQUIRE(cfg_no_ino.use_ino == 0);
            REQUIRE(disabled_when_rdp_supported == 0);

            // Exercise the cfg == nullptr guard path safely.
            fuse_conn_info null_cfg_conn{};
            null_cfg_conn.capable = conn.capable;
#if defined(FUSE_MAKE_VERSION) && FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
            null_cfg_conn.capable_ext = conn.capable_ext;
#endif
            uint64_t null_cfg_enabled = 0;
            FuseHighLevelOpsBase::configure_init(
                &fake,
                &null_cfg_conn,
                nullptr,
                [&](uint64_t cap) { null_cfg_enabled |= cap; },
                [](uint64_t) {});
#ifdef FUSE_CAP_ASYNC_READ
            REQUIRE((null_cfg_enabled & FUSE_CAP_ASYNC_READ) != 0);
#endif
            REQUIRE((null_cfg_enabled & (1ull << 33)) != 0);
#if defined(FUSE_MAKE_VERSION) && FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
            REQUIRE(null_cfg_conn.no_interrupt == 1);
#endif
#endif
        }

        SUBCASE("build_ops reflects has_* capability flags")
        {
            FakeFuseHighLevelOps enabled;
            enabled.getpath_enabled = true;
            enabled.ioctl_enabled = true;
            fuse_operations ops_on = FuseHighLevelOpsBase::build_ops(&enabled);

#ifdef _WIN32
            REQUIRE(ops_on.flag_nopath);
            REQUIRE(ops_on.flag_nullpath_ok);
#endif
            REQUIRE(ops_on.init != nullptr);
            REQUIRE(ops_on.destroy != nullptr);
            REQUIRE(ops_on.statfs != nullptr);
            REQUIRE(ops_on.getattr != nullptr);
#ifdef _WIN32
            REQUIRE(ops_on.fgetattr != nullptr);
#endif
            REQUIRE(ops_on.opendir != nullptr);
            REQUIRE(ops_on.releasedir != nullptr);
            REQUIRE(ops_on.readdir != nullptr);
            REQUIRE(ops_on.create != nullptr);
            REQUIRE(ops_on.open != nullptr);
            REQUIRE(ops_on.release != nullptr);
            REQUIRE(ops_on.read != nullptr);
            REQUIRE(ops_on.write != nullptr);
            REQUIRE(ops_on.flush != nullptr);
            REQUIRE(ops_on.truncate != nullptr);
#ifdef _WIN32
            REQUIRE(ops_on.ftruncate != nullptr);
#endif
            REQUIRE(ops_on.unlink != nullptr);
            REQUIRE(ops_on.mkdir != nullptr);
            REQUIRE(ops_on.rmdir != nullptr);
            REQUIRE(ops_on.symlink != nullptr);
            REQUIRE(ops_on.readlink != nullptr);
            REQUIRE(ops_on.chmod != nullptr);
            REQUIRE(ops_on.chown != nullptr);
            REQUIRE(ops_on.link != nullptr);
#ifdef _WIN32
            REQUIRE(ops_on.getpath != nullptr);
#endif
            REQUIRE(ops_on.rename != nullptr);
            REQUIRE(ops_on.fsync != nullptr);
            REQUIRE(ops_on.fsyncdir != nullptr);
            REQUIRE(ops_on.utimens != nullptr);
            REQUIRE(ops_on.listxattr != nullptr);
            REQUIRE(ops_on.getxattr != nullptr);
            REQUIRE(ops_on.setxattr != nullptr);
            REQUIRE(ops_on.removexattr != nullptr);
            REQUIRE(ops_on.ioctl != nullptr);

            FakeFuseHighLevelOps disabled;
            disabled.statfs_enabled = false;
            disabled.getattr_enabled = false;
            disabled.opendir_enabled = false;
            disabled.releasedir_enabled = false;
            disabled.readdir_enabled = false;
            disabled.create_enabled = false;
            disabled.open_enabled = false;
            disabled.release_enabled = false;
            disabled.read_enabled = false;
            disabled.write_enabled = false;
            disabled.flush_enabled = false;
            disabled.truncate_enabled = false;
            disabled.unlink_enabled = false;
            disabled.mkdir_enabled = false;
            disabled.rmdir_enabled = false;
            disabled.symlink_enabled = false;
            disabled.readlink_enabled = false;
            disabled.chmod_enabled = false;
            disabled.chown_enabled = false;
            disabled.link_enabled = false;
            disabled.rename_enabled = false;
            disabled.fsync_enabled = false;
            disabled.fsyncdir_enabled = false;
            disabled.utimens_enabled = false;
            disabled.listxattr_enabled = false;
            disabled.getxattr_enabled = false;
            disabled.setxattr_enabled = false;
            disabled.removexattr_enabled = false;
            disabled.getpath_enabled = false;
            disabled.ioctl_enabled = false;

            fuse_operations ops_off = FuseHighLevelOpsBase::build_ops(&disabled);
            REQUIRE(ops_off.statfs == nullptr);
            REQUIRE(ops_off.getattr == nullptr);
#ifdef _WIN32
            REQUIRE(ops_off.fgetattr == nullptr);
#endif
            REQUIRE(ops_off.opendir == nullptr);
            REQUIRE(ops_off.releasedir == nullptr);
            REQUIRE(ops_off.readdir == nullptr);
            REQUIRE(ops_off.create == nullptr);
            REQUIRE(ops_off.open == nullptr);
            REQUIRE(ops_off.release == nullptr);
            REQUIRE(ops_off.read == nullptr);
            REQUIRE(ops_off.write == nullptr);
            REQUIRE(ops_off.flush == nullptr);
            REQUIRE(ops_off.truncate == nullptr);
#ifdef _WIN32
            REQUIRE(ops_off.ftruncate == nullptr);
#endif
            REQUIRE(ops_off.unlink == nullptr);
            REQUIRE(ops_off.mkdir == nullptr);
            REQUIRE(ops_off.rmdir == nullptr);
            REQUIRE(ops_off.symlink == nullptr);
            REQUIRE(ops_off.readlink == nullptr);
            REQUIRE(ops_off.chmod == nullptr);
            REQUIRE(ops_off.chown == nullptr);
            REQUIRE(ops_off.link == nullptr);
#ifdef _WIN32
            REQUIRE(ops_off.getpath == nullptr);
#endif
            REQUIRE(ops_off.rename == nullptr);
            REQUIRE(ops_off.fsync == nullptr);
            REQUIRE(ops_off.fsyncdir == nullptr);
            REQUIRE(ops_off.utimens == nullptr);
            REQUIRE(ops_off.listxattr == nullptr);
            REQUIRE(ops_off.getxattr == nullptr);
            REQUIRE(ops_off.setxattr == nullptr);
            REQUIRE(ops_off.removexattr == nullptr);
            REQUIRE(ops_off.ioctl == nullptr);
        }

#ifndef _WIN32
        SUBCASE("translate_os_rename_flags and dispatch_rename translate valid flags and reject "
                "invalid/combined flags")
        {
            FakeFuseHighLevelOps fake;
            REQUIRE(FuseHighLevelOpsBase::translate_os_rename_flags(0) == RenameFlags::kNone);
            REQUIRE(FuseHighLevelOpsBase::dispatch_rename(&fake, nullptr, "/a", "/b", 0) == 122);
            REQUIRE(fake.last_rename_flags == RenameFlags::kNone);
            REQUIRE(fake.calls.size() == 1);

#if defined(__linux__) && defined(RENAME_NOREPLACE) && defined(RENAME_EXCHANGE)
            REQUIRE(FuseHighLevelOpsBase::translate_os_rename_flags(RENAME_NOREPLACE)
                    == RenameFlags::kNoReplace);
            REQUIRE(FuseHighLevelOpsBase::translate_os_rename_flags(RENAME_EXCHANGE)
                    == RenameFlags::kExchange);
            REQUIRE(
                FuseHighLevelOpsBase::dispatch_rename(&fake, nullptr, "/a", "/b", RENAME_NOREPLACE)
                == 122);
            REQUIRE(fake.last_rename_flags == RenameFlags::kNoReplace);
            REQUIRE(
                FuseHighLevelOpsBase::dispatch_rename(&fake, nullptr, "/a", "/b", RENAME_EXCHANGE)
                == 122);
            REQUIRE(fake.last_rename_flags == RenameFlags::kExchange);
            const size_t calls_before_invalid = fake.calls.size();

            // Combined and declined flags must return -EINVAL without invoking vrename
            CHECK_FALSE(
                FuseHighLevelOpsBase::translate_os_rename_flags(RENAME_NOREPLACE | RENAME_EXCHANGE)
                    .has_value());
            CHECK(FuseHighLevelOpsBase::dispatch_rename(
                      &fake, nullptr, "/a", "/b", RENAME_NOREPLACE | RENAME_EXCHANGE)
                  == -EINVAL);
#ifdef RENAME_WHITEOUT
            CHECK_FALSE(
                FuseHighLevelOpsBase::translate_os_rename_flags(RENAME_WHITEOUT).has_value());
            CHECK(FuseHighLevelOpsBase::dispatch_rename(&fake, nullptr, "/a", "/b", RENAME_WHITEOUT)
                  == -EINVAL);
#endif
            CHECK(FuseHighLevelOpsBase::dispatch_rename(&fake, nullptr, "/a", "/b", 0x100u)
                  == -EINVAL);
            CHECK(fake.calls.size() == calls_before_invalid);
#elif defined(__APPLE__) && defined(RENAME_EXCL) && defined(RENAME_SWAP)
            REQUIRE(FuseHighLevelOpsBase::translate_os_rename_flags(RENAME_EXCL)
                    == RenameFlags::kNoReplace);
            REQUIRE(FuseHighLevelOpsBase::translate_os_rename_flags(RENAME_SWAP)
                    == RenameFlags::kExchange);
            REQUIRE(FuseHighLevelOpsBase::dispatch_rename(&fake, nullptr, "/a", "/b", RENAME_EXCL)
                    == 122);
            REQUIRE(fake.last_rename_flags == RenameFlags::kNoReplace);
            REQUIRE(FuseHighLevelOpsBase::dispatch_rename(&fake, nullptr, "/a", "/b", RENAME_SWAP)
                    == 122);
            REQUIRE(fake.last_rename_flags == RenameFlags::kExchange);
            const size_t calls_before_invalid = fake.calls.size();
            CHECK(FuseHighLevelOpsBase::dispatch_rename(
                      &fake, nullptr, "/a", "/b", RENAME_EXCL | RENAME_SWAP)
                  == -EINVAL);
#ifdef RENAME_SECLUDE
            CHECK(FuseHighLevelOpsBase::dispatch_rename(&fake, nullptr, "/a", "/b", RENAME_SECLUDE)
                  == -EINVAL);
#endif
            CHECK(fake.calls.size() == calls_before_invalid);
#else
            const size_t calls_before_invalid = fake.calls.size();
            CHECK_FALSE(FuseHighLevelOpsBase::translate_os_rename_flags(1u).has_value());
            CHECK(FuseHighLevelOpsBase::dispatch_rename(&fake, nullptr, "/a", "/b", 1u) == -EINVAL);
            CHECK(fake.calls.size() == calls_before_invalid);
#endif
        }
#endif

        SUBCASE("dispatch_getxattr swallows ENOATTR/ENODATA, maps errors, and redacts sensitive "
                "values")
        {
            testing::TempDir tmp("securefs_dispatch_getxattr_");
            auto tmp_os = tmp.os_service();
            const std::string log_path = tmp.path() + "/dispatch.log";

            auto saved_logger = std::move(global_logger);
            DEFER(global_logger = std::move(saved_logger));

            global_logger = Logger::create_file_logger(log_path);
            global_logger->set_level(LoggingLevel::kLogError);

            auto fake = std::make_shared<FakeFuseHighLevelOps>();
            char buf[32] = "SECRET_XATTR_PAYLOAD";
            const size_t payload_len = std::strlen(buf);

            fake->getxattr_handler
                = [](const char*, const char*, char*, size_t, uint32_t, const fuse_context*) -> int
            { return 5; };
            REQUIRE(FuseHighLevelOpsBase::dispatch_getxattr(
                        fake.get(), nullptr, "/f", "user.a", buf, payload_len, 0)
                    == 5);

#ifdef ENODATA
            fake->getxattr_handler
                = [](const char*, const char*, char*, size_t, uint32_t, const fuse_context*) -> int
            { throw POSIXException(ENODATA, "getxattr"); };
            REQUIRE(FuseHighLevelOpsBase::dispatch_getxattr(
                        fake.get(), nullptr, "/f", "user.missing", buf, payload_len, 0)
                    == -ENODATA);
#endif
#ifdef ENOATTR
            fake->getxattr_handler
                = [](const char*, const char*, char*, size_t, uint32_t, const fuse_context*) -> int
            { throw POSIXException(ENOATTR, "getxattr"); };
            REQUIRE(FuseHighLevelOpsBase::dispatch_getxattr(
                        fake.get(), nullptr, "/f", "user.missing2", buf, payload_len, 0)
                    == -ENOATTR);
#endif
            REQUIRE(testing::read_all_file(*tmp_os, "dispatch.log").empty());

            fake->getxattr_handler
                = [](const char*, const char*, char*, size_t, uint32_t, const fuse_context*) -> int
            { throw VFSException(EACCES); };
            REQUIRE(FuseHighLevelOpsBase::dispatch_getxattr(
                        fake.get(), nullptr, "/f", "user.denied", buf, payload_len, 0)
                    == -EACCES);
            REQUIRE(testing::read_all_file(*tmp_os, "dispatch.log").empty());

            fake->getxattr_handler
                = [](const char*, const char*, char*, size_t, uint32_t, const fuse_context*) -> int
            { throw POSIXException(EIO, "xattr_read"); };
            REQUIRE(FuseHighLevelOpsBase::dispatch_getxattr(
                        fake.get(), nullptr, "/f", "user.err", buf, payload_len, 0)
                    == -EIO);
            REQUIRE(testing::read_all_file(*tmp_os, "dispatch.log").find("[Error]")
                    != std::string::npos);

            const std::string trace_log_path = tmp.path() + "/dispatch_trace.log";
            global_logger = Logger::create_file_logger(trace_log_path);
            global_logger->set_level(LoggingLevel::kLogTrace);

            fake->getxattr_handler
                = [](const char*, const char*, char*, size_t, uint32_t, const fuse_context*) -> int
            { return 20; };
            REQUIRE(FuseHighLevelOpsBase::dispatch_getxattr(
                        fake.get(), nullptr, "/redacted", "user.s", buf, payload_len, 0)
                    == 20);
            const std::string redacted_log = testing::read_all_file(*tmp_os, "dispatch_trace.log");
            REQUIRE(redacted_log.find("<buffer at ") != std::string::npos);
            REQUIRE(redacted_log.find("SECRET_XATTR_PAYLOAD") == std::string::npos);

            const std::string plain_log_path = tmp.path() + "/dispatch_plain.log";
            global_logger = Logger::create_file_logger(plain_log_path);
            global_logger->set_level(LoggingLevel::kLogTrace);

            // Output buffer in dispatch_getxattr stays redacted even with
            // AllowSensitiveLoggingFuseHighLevelOps (avoids logging uninitialized stack/heap)
            AllowSensitiveLoggingFuseHighLevelOps sensitive(fake);
            REQUIRE(FuseHighLevelOpsBase::dispatch_getxattr(
                        &sensitive, nullptr, "/plain_get", "user.s", buf, payload_len, 0)
                    == 20);
            const std::string get_sensitive_log
                = testing::read_all_file(*tmp_os, "dispatch_plain.log");
            REQUIRE(get_sensitive_log.find("<buffer at ") != std::string::npos);
            REQUIRE(get_sensitive_log.find("SECRET_XATTR_PAYLOAD") == std::string::npos);

            // Initialized input buffer in dispatch_setxattr is redacted by default and logged
            // in plaintext under AllowSensitiveLoggingFuseHighLevelOps
            const std::string set_redacted_log_path = tmp.path() + "/dispatch_set_redacted.log";
            global_logger = Logger::create_file_logger(set_redacted_log_path);
            global_logger->set_level(LoggingLevel::kLogTrace);
            REQUIRE(FuseHighLevelOpsBase::dispatch_setxattr(
                        fake.get(), nullptr, "/redacted_set", "user.s", buf, payload_len, 0, 0)
                    == 128);
            const std::string set_redacted_log
                = testing::read_all_file(*tmp_os, "dispatch_set_redacted.log");
            REQUIRE(set_redacted_log.find("<buffer at ") != std::string::npos);
            REQUIRE(set_redacted_log.find("SECRET_XATTR_PAYLOAD") == std::string::npos);

            const std::string set_plain_log_path = tmp.path() + "/dispatch_set_plain.log";
            global_logger = Logger::create_file_logger(set_plain_log_path);
            global_logger->set_level(LoggingLevel::kLogTrace);
            REQUIRE(FuseHighLevelOpsBase::dispatch_setxattr(
                        &sensitive, nullptr, "/plain_set", "user.s", buf, payload_len, 0, 0)
                    == 128);
            const std::string set_plain_log
                = testing::read_all_file(*tmp_os, "dispatch_set_plain.log");
            REQUIRE(set_plain_log.find("SECRET_XATTR_PAYLOAD") != std::string::npos);
        }
    }

    TEST_CASE("FuseTracer::traced_call errno mapping, redaction, EEXIST suppression, and null args")
    {
        testing::TempDir tmp("securefs_tracer_");
        auto tmp_os = tmp.os_service();

        SUBCASE("exception-to-errno mapping")
        {
            const std::string log_path = tmp.path() + "/errno.log";
            auto logger = Logger::create_file_logger(log_path);
            logger->set_level(LoggingLevel::kLogError);

            REQUIRE(trace::FuseTracer::traced_call(
                        []() -> int { return 42; }, "ok_op", __LINE__, {}, logger.get())
                    == 42);
            REQUIRE(trace::FuseTracer::traced_call([]() -> int { throw VFSException(ENOENT); },
                                                   "vfs_op",
                                                   __LINE__,
                                                   {},
                                                   logger.get())
                    == -ENOENT);
            REQUIRE(trace::FuseTracer::traced_call([]() -> int
                                                   { throw POSIXException(EIO, "io_err"); },
                                                   "posix_op",
                                                   __LINE__,
                                                   {},
                                                   logger.get())
                    == -EIO);
            REQUIRE(trace::FuseTracer::traced_call([]() -> int
                                                   { throw std::runtime_error("unexpected"); },
                                                   "std_op",
                                                   __LINE__,
                                                   {},
                                                   logger.get())
                    == -EPERM);
            REQUIRE(trace::FuseTracer::traced_call(
                        []() -> int { throw 42; }, "unknown_op", __LINE__, {}, logger.get())
                    == -EIO);

            const std::string log = testing::read_all_file(*tmp_os, "errno.log");
            REQUIRE(log.find("vfs_op") == std::string::npos);
            REQUIRE(log.find("posix_op") != std::string::npos);
            REQUIRE(log.find("std_op") != std::string::npos);
            REQUIRE(log.find("unknown_op") != std::string::npos);
        }

        SUBCASE("nullptr logger is safe on normal return and exception")
        {
            REQUIRE(trace::FuseTracer::traced_call(
                        []() -> int { return 7; }, "null_log_ok", __LINE__, {}, nullptr)
                    == 7);
            REQUIRE(trace::FuseTracer::traced_call([]() -> int
                                                   { throw POSIXException(EIO, "io_err"); },
                                                   "null_log_err",
                                                   __LINE__,
                                                   {},
                                                   nullptr)
                    == -EIO);
        }

        SUBCASE("RedactedRawBuffer vs PlainRawBuffer")
        {
            const char secret[] = "TOP_SECRET_BUFFER_DATA";
            const size_t secret_len = std::strlen(secret);

            const std::string redacted_path = tmp.path() + "/redacted.log";
            auto redacted_logger = Logger::create_file_logger(redacted_path);
            redacted_logger->set_level(LoggingLevel::kLogTrace);
            REQUIRE(trace::FuseTracer::traced_call(
                        []() -> int { return 0; },
                        "read_redacted",
                        __LINE__,
                        {{"buf", trace::RedactedRawBuffer{secret, secret_len}}},
                        redacted_logger.get())
                    == 0);
            const std::string redacted_log = testing::read_all_file(*tmp_os, "redacted.log");
            REQUIRE(redacted_log.find("<buffer at ") != std::string::npos);
            REQUIRE(redacted_log.find(secret) == std::string::npos);

            const std::string plain_path = tmp.path() + "/plain.log";
            auto plain_logger = Logger::create_file_logger(plain_path);
            plain_logger->set_level(LoggingLevel::kLogTrace);
            REQUIRE(
                trace::FuseTracer::traced_call([]() -> int { return 0; },
                                               "read_plain",
                                               __LINE__,
                                               {{"buf", trace::PlainRawBuffer{secret, secret_len}}},
                                               plain_logger.get())
                == 0);
            const std::string plain_log = testing::read_all_file(*tmp_os, "plain.log");
            REQUIRE(plain_log.find(secret) != std::string::npos);
        }

        SUBCASE("EEXIST suppression respects logging level")
        {
            const std::string suppressed_path = tmp.path() + "/eexist_suppressed.log";
            auto suppressed_logger = Logger::create_file_logger(suppressed_path);
            suppressed_logger->set_level(LoggingLevel::kLogInfo);
            REQUIRE(trace::FuseTracer::traced_call([]() -> int
                                                   { throw POSIXException(EEXIST, "exists"); },
                                                   "mkdir_eexist",
                                                   __LINE__,
                                                   {},
                                                   suppressed_logger.get())
                    == -EEXIST);
            REQUIRE(testing::read_all_file(*tmp_os, "eexist_suppressed.log").empty());

            const std::string verbose_path = tmp.path() + "/eexist_verbose.log";
            auto verbose_logger = Logger::create_file_logger(verbose_path);
            verbose_logger->set_level(LoggingLevel::kLogVerbose);
            REQUIRE(trace::FuseTracer::traced_call([]() -> int
                                                   { throw POSIXException(EEXIST, "exists"); },
                                                   "mkdir_eexist",
                                                   __LINE__,
                                                   {},
                                                   verbose_logger.get())
                    == -EEXIST);
            const std::string verbose_log = testing::read_all_file(*tmp_os, "eexist_verbose.log");
            REQUIRE(verbose_log.find("[Error]") != std::string::npos);
            REQUIRE(verbose_log.find("exists") != std::string::npos);
        }

        SUBCASE("null pointer and structured arg formatting")
        {
            const std::string null_path = tmp.path() + "/null_args.log";
            auto logger = Logger::create_file_logger(null_path);
            logger->set_level(LoggingLevel::kLogTrace);

            fuse_stat st{};
            st.st_mode = S_IFREG | 0644;
            st.st_size = 128;
            fuse_file_info fi{};
            fi.fh = 7;
            fi.flags = 2;
            fuse_statvfs svfs{};
            svfs.f_bsize = 4096;
            fuse_timespec ts{};
            ts.tv_sec = 1700000000;
#ifdef UTIME_OMIT
            fuse_timespec ts_omit{};
            ts_omit.tv_nsec = UTIME_OMIT;
#endif
#ifdef UTIME_NOW
            fuse_timespec ts_now{};
            ts_now.tv_nsec = UTIME_NOW;
#endif

            REQUIRE(trace::FuseTracer::traced_call(
                        []() -> int { return 0; },
                        "null_and_struct",
                        __LINE__,
                        {
                            {"cstr", {static_cast<const char*>(nullptr)}},
                            {"vptr", {static_cast<const void*>(nullptr)}},
                            {"st_null", {static_cast<const fuse_stat*>(nullptr)}},
                            {"fi_null", {static_cast<const fuse_file_info*>(nullptr)}},
                            {"ts_null", {static_cast<const fuse_timespec*>(nullptr)}},
                            {"svfs_null", {static_cast<const fuse_statvfs*>(nullptr)}},
                            {"filler_null", {static_cast<fuse_fill_dir_t>(nullptr)}},
                            {"plain_null", {trace::PlainRawBuffer{nullptr, 0}}},
                            {"plain_null_nonzero", {trace::PlainRawBuffer{nullptr, 16}}},
                            {"redacted_null", {trace::RedactedRawBuffer{nullptr, 0}}},
                            {"st", {&st}},
                            {"fi", {&fi}},
                            {"ts", {&ts}},
#ifdef UTIME_OMIT
                            {"ts_omit", {&ts_omit}},
#endif
#ifdef UTIME_NOW
                            {"ts_now", {&ts_now}},
#endif
                            {"svfs", {&svfs}},
                            {"rd_none", {ReaddirFlags::kNone}},
                            {"rd_plus", {ReaddirFlags::kPlus}},
                            {"rd_other", {static_cast<ReaddirFlags>(2)}},
                            {"rn_none", {RenameFlags::kNone}},
                            {"rn_noreplace", {RenameFlags::kNoReplace}},
                            {"rn_exchange", {RenameFlags::kExchange}},
                            {"rn_other", {static_cast<RenameFlags>(3)}},
                        },
                        logger.get())
                    == 0);

            const std::string log = testing::read_all_file(*tmp_os, "null_args.log");
            REQUIRE(log.find("Function starts with arguments") != std::string::npos);
            REQUIRE(log.find("Function ends with arguments") != std::string::npos);
            REQUIRE(log.find("<null buffer with size 16>") != std::string::npos);
            REQUIRE(log.find("st_size=128") != std::string::npos);
            REQUIRE(log.find("f_bsize=4096") != std::string::npos);
#ifdef UTIME_OMIT
            REQUIRE(log.find("ts_omit=UTIME_OMIT") != std::string::npos);
#endif
#ifdef UTIME_NOW
            REQUIRE(log.find("ts_now=UTIME_NOW") != std::string::npos);
#endif
            REQUIRE(log.find("rd_none=ReaddirFlags::kNone") != std::string::npos);
            REQUIRE(log.find("rd_plus=ReaddirFlags::kPlus") != std::string::npos);
            REQUIRE(log.find("rd_other=ReaddirFlags(0x2)") != std::string::npos);
            REQUIRE(log.find("rn_none=RenameFlags::kNone") != std::string::npos);
            REQUIRE(log.find("rn_noreplace=RenameFlags::kNoReplace") != std::string::npos);
            REQUIRE(log.find("rn_exchange=RenameFlags::kExchange") != std::string::npos);
            REQUIRE(log.find("rn_other=RenameFlags(0x3)") != std::string::npos);
        }

        SUBCASE("output structs are not dereferenced on entry or failure")
        {
            const std::string out_path = tmp.path() + "/out_params.log";
            auto logger = Logger::create_file_logger(out_path);
            logger->set_level(LoggingLevel::kLogTrace);

            fuse_stat uninit_st;
            fuse_statvfs uninit_svfs;
            REQUIRE(trace::FuseTracer::traced_call(
                        []() -> int { return -ENOENT; },
                        "getattr_fail",
                        __LINE__,
                        {{"st", {static_cast<const fuse_stat*>(&uninit_st)}},
                         {"svfs", {static_cast<const fuse_statvfs*>(&uninit_svfs)}}},
                        logger.get())
                    == -ENOENT);
            REQUIRE(trace::FuseTracer::traced_call(
                        []() -> int { throw POSIXException(EIO, "boom"); },
                        "getattr_throw",
                        __LINE__,
                        {{"st", {static_cast<const fuse_stat*>(&uninit_st)}},
                         {"svfs", {static_cast<const fuse_statvfs*>(&uninit_svfs)}}},
                        logger.get())
                    == -EIO);

            const std::string log = testing::read_all_file(*tmp_os, "out_params.log");
            REQUIRE(log.find("st_size=") == std::string::npos);
            REQUIRE(log.find("f_bsize=") == std::string::npos);
        }
    }
}    // namespace
}    // namespace securefs
