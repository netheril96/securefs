#include "commands.h"
#include "mystring.h"
#include "myutils.h"
#include "platform.h"

#include <absl/debugging/failure_signal_handler.h>
#include <absl/debugging/symbolize.h>
#include <absl/synchronization/mutex.h>

#include <clocale>

#ifdef _WIN32

int wmain(int argc, wchar_t** wargv)
{
#ifdef NDEBUG
    // When linking a Release (-DNDEBUG) build against a system shared libabsl compiled
    // without NDEBUG (e.g. Debian's libabsl_synchronization.so), absl::Mutex::~Mutex()
    // inlines an empty Mutex::Dtor() while lock() still populates the process-global
    // deadlock graph. Freed heap mutexes then leak graph entries and trigger spurious
    // SIGABRT deadlock cycles upon address reuse. Match Abseil's intended Release mode.
    absl::SetMutexDeadlockDetectionMode(absl::OnDeadlockCycle::kIgnore);
#endif
    auto str_argv = securefs::make_unique_array<std::string>(argc);
    for (int i = 0; i < argc; ++i)
        str_argv[i] = securefs::narrow_string(wargv[i]);
    auto argv = securefs::make_unique_array<const char*>(argc + 1);
    for (int i = 0; i < argc; ++i)
        argv[i] = str_argv[i].c_str();
    argv[argc] = nullptr;

    absl::InitializeSymbolizer(argv[0]);
    absl::FailureSignalHandlerOptions options;
    options.use_alternate_stack = true;
    absl::InstallFailureSignalHandler(options);

    ::securefs::windows_init();
    return securefs::commands_main(argc, argv.get());
}

#else
int main(int argc, char** argv)
{
#ifdef NDEBUG
    // When linking a Release (-DNDEBUG) build against a system shared libabsl compiled
    // without NDEBUG (e.g. Debian's libabsl_synchronization.so), absl::Mutex::~Mutex()
    // inlines an empty Mutex::Dtor() while lock() still populates the process-global
    // deadlock graph. Freed heap mutexes then leak graph entries and trigger spurious
    // SIGABRT deadlock cycles upon address reuse. Match Abseil's intended Release mode.
    absl::SetMutexDeadlockDetectionMode(absl::OnDeadlockCycle::kIgnore);
#endif
    absl::InitializeSymbolizer(argv[0]);
    absl::FailureSignalHandlerOptions options;
    options.use_alternate_stack = true;
    absl::InstallFailureSignalHandler(options);
    return securefs::commands_main(argc, argv);
}
#endif
