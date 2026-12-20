#include "fuse_hook.h"

#include "fuse2_workaround.h"
#include "logger.h"

namespace securefs
{
IdleShutdownHook::IdleShutdownHook(absl::Duration timeout,
                                   std::function<void()> on_shutdown,
                                   std::shared_ptr<TimerClock> clock)
    : timeout_(timeout)
    , on_shutdown_(on_shutdown ? std::move(on_shutdown) : std::function<void()>(clean_exit_fuse))
    , clock_(clock ? std::move(clock) : system_timer_clock())
    , timer_(
          [this]()
          {
              INFO_LOG("Idling for too long (threshold: %v), shutting down...", timeout_);
              on_shutdown_();
          },
          clock_)
{
    notify_activity();
}

void IdleShutdownHook::notify_activity() { timer_.setTimePoint(clock_->now() + timeout_); }
}    // namespace securefs
