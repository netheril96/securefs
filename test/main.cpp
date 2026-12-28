#define DOCTEST_CONFIG_IMPLEMENT
#include "platform.h"
#include <absl/debugging/failure_signal_handler.h>
#include <absl/debugging/symbolize.h>
#include <absl/synchronization/mutex.h>
#include <doctest/doctest.h>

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

#ifdef _WIN32
    securefs::windows_init();
#endif

    doctest::Context context;
    context.applyCommandLine(argc, argv);
    return context.run();
}
