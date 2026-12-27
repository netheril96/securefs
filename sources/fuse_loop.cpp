#include "fuse_loop.h"
#include "is_fuse_t.h"

#include <fuse.h>

#ifdef _WIN32
#include <csignal>
#include <fuse/winfsp_fuse.h>
#else
#include "lock_guard.h"
#include "logger.h"
#include "myutils.h"

#include <absl/base/thread_annotations.h>
#include <absl/synchronization/mutex.h>
#include <fuse_lowlevel.h>

#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <pthread.h>
#include <thread>
#include <unistd.h>
#endif

namespace securefs
{

#ifdef _WIN32
void clean_exit_fuse() { fsp_fuse_signal_handler(SIGINT); }
void clean_exit_fuse_from_worker() { fsp_fuse_signal_handler(SIGINT); }
#else
namespace
{
    absl::Mutex g_fuse_exit_mu;
    struct fuse* g_active_fuse ABSL_GUARDED_BY(g_fuse_exit_mu) = nullptr;
    pthread_t g_main_thread ABSL_GUARDED_BY(g_fuse_exit_mu){};

    void request_clean_exit(bool wake_main_thread)
    {
        if constexpr (is_fuse_t())
        {
            (void)wake_main_thread;
            std::thread t(
                []()
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds(200));
                    kill(getpid(), SIGINT);
                });
            t.detach();
            return;
        }
        else
        {
            LockGuard<absl::Mutex> lock(g_fuse_exit_mu);
            if (g_active_fuse != nullptr)
            {
                fuse_exit(g_active_fuse);
                if (wake_main_thread && !pthread_equal(pthread_self(), g_main_thread))
                {
                    // Wake the main thread blocked in fuse_loop() (read(/dev/fuse)) or
                    // fuse_loop_mt() (sem_wait) when exit is triggered from a non-FUSE thread
                    // such as IdleShutdownHook. Using pthread_kill targets the main loop thread
                    // directly rather than delivering SIGINT to the timer thread itself.
                    pthread_kill(g_main_thread, SIGINT);
                }
            }
        }
    }
}    // namespace

void clean_exit_fuse() { request_clean_exit(/*wake_main_thread=*/true); }

void clean_exit_fuse_from_worker() { request_clean_exit(/*wake_main_thread=*/false); }
#endif

int my_fuse_main(int argc, char** argv, fuse_operations* op, void* user_data)
{
#ifdef _WIN32
    return fuse_main(argc, argv, op, user_data);
#else
    // absl::InstallFailureSignalHandler() in main.cpp installs a handler for SIGTERM, which
    // prevents libfuse3's fuse_set_signal_handlers() (which only replaces SIG_DFL handlers)
    // from intercepting SIGTERM for clean unmount. Reset SIGTERM to SIG_DFL while the FUSE
    // session owns signal handling, and restore the previous disposition on exit.
    struct sigaction prev_sigterm{};
    struct sigaction default_sigterm{};
    default_sigterm.sa_handler = SIG_DFL;
    sigemptyset(&default_sigterm.sa_mask);
    const bool has_prev_sigterm = (sigaction(SIGTERM, &default_sigterm, &prev_sigterm) == 0);
    DEFER(if (has_prev_sigterm) { (void)sigaction(SIGTERM, &prev_sigterm, nullptr); });

    if constexpr (is_fuse_t())
    {
        return fuse_main(argc, argv, op, user_data);
    }
    else
    {
        struct fuse_args args = FUSE_ARGS_INIT(argc, argv);
        DEFER(fuse_opt_free_args(&args));

        struct fuse_cmdline_opts opts{};
        if (fuse_parse_cmdline(&args, &opts) != 0)
        {
            return 1;
        }
        DEFER(std::free(opts.mountpoint));

        if (opts.show_help)
        {
            std::printf("usage: %s [options] <mountpoint>\n\n", argc > 0 && argv[0] ? argv[0] : "");
            fuse_cmdline_help();
            fuse_lib_help(&args);
            return 0;
        }
        if (opts.show_version)
        {
            std::printf("FUSE library version %s\n", fuse_pkgversion());
            fuse_lowlevel_version();
            return 0;
        }
        if (opts.mountpoint == nullptr)
        {
            ERROR_LOG("Missing mountpoint in FUSE arguments");
            return 1;
        }

        struct fuse* fuse = fuse_new(&args, op, sizeof(*op), user_data);
        if (fuse == nullptr)
        {
            return 1;
        }
        DEFER(fuse_destroy(fuse));

        if (fuse_mount(fuse, opts.mountpoint) != 0)
        {
            return 1;
        }
        DEFER(fuse_unmount(fuse));

        if (fuse_set_signal_handlers(fuse_get_session(fuse)) != 0)
        {
            return 1;
        }
        DEFER(fuse_remove_signal_handlers(fuse_get_session(fuse)));

        if (fuse_daemonize(opts.foreground) != 0)
        {
            return 1;
        }

        {
            LockGuard<absl::Mutex> lock(g_fuse_exit_mu);
            g_active_fuse = fuse;
            g_main_thread = pthread_self();
        }
        // Clear g_active_fuse under g_fuse_exit_mu BEFORE fuse_remove_signal_handlers,
        // fuse_unmount, and fuse_destroy run so concurrent clean_exit_fuse() calls cannot
        // race teardown.
        DEFER({
            {
                LockGuard<absl::Mutex> lock(g_fuse_exit_mu);
                g_active_fuse = nullptr;
            }
            // Flush any queued unblocked SIGINT from IdleShutdownHook's pthread_kill to
            // libfuse3's exit_handler on syscall return before fuse_remove_signal_handlers()
            // restores SIG_DFL.
            sigset_t pending{};
            sigemptyset(&pending);
            (void)sigpending(&pending);
        });

        int ret = 0;
        if (opts.singlethread)
        {
            ret = fuse_loop(fuse);
        }
        else
        {
#if FUSE_USE_VERSION >= 312
            struct fuse_loop_config* config = fuse_loop_cfg_create();
            if (config == nullptr)
            {
                return 1;
            }
            DEFER(fuse_loop_cfg_destroy(config));
            fuse_loop_cfg_set_clone_fd(config, opts.clone_fd);
            fuse_loop_cfg_set_idle_threads(config, opts.max_idle_threads);
            fuse_loop_cfg_set_max_threads(config, opts.max_threads);
            ret = fuse_loop_mt(fuse, config);
#else
            struct fuse_loop_config config{};
            config.clone_fd = opts.clone_fd;
            config.max_idle_threads = opts.max_idle_threads;
            ret = fuse_loop_mt(fuse, &config);
#endif
        }

        // fuse_loop() / fuse_loop_mt() return 0 on unmount, a positive signal number when
        // terminated cleanly by fuse_set_signal_handlers(), and a negative -errno on error.
        return ret < 0 ? 1 : 0;
    }
#endif
}
}    // namespace securefs
