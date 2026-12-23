#include "fuse_hook.h"

#include "fuse2_workaround.h"
#include "logger.h"

#include <absl/time/clock.h>

namespace securefs
{
IdleShutdownHook::IdleShutdownHook(absl::Duration timeout, std::function<void()> on_shutdown)
    : timeout_(timeout)
    , on_shutdown_(on_shutdown ? std::move(on_shutdown) : std::function<void()>(clean_exit_fuse))
    , timer_(
          [this]()
          {
              INFO_LOG("Idling for too long (threshold: %v), shutting down...", timeout_);
              on_shutdown_();
          })
{
    notify_activity();
}

void IdleShutdownHook::notify_activity() { timer_.setTimePoint(absl::Now() + timeout_); }
}    // namespace securefs
