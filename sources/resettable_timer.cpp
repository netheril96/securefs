#include "resettable_timer.h"
#include "lock_guard.h"

#include <absl/base/thread_annotations.h>
#include <absl/synchronization/mutex.h>
#include <absl/time/clock.h>

#include <thread>
#include <utility>

namespace securefs
{
ResettableTimer::ResettableTimer(std::function<void()> callback) : callback_(std::move(callback)) {}

ResettableTimer::~ResettableTimer()
{
    std::thread thread_to_join;
    {
        // Move work_thread_ out under mu_ while marking is_exiting_ = true: satisfies
        // -Wthread-safety and makes any concurrent or re-entrant setTimePoint() a safe no-op.
        LockGuard<absl::Mutex> ml(mu_);
        is_exiting_ = true;
        thread_to_join = std::move(work_thread_);
    }
    if (thread_to_join.joinable())
    {
        thread_to_join.join();
    }
}

void ResettableTimer::setTimePoint(absl::Time trigger_time)
{
    LockGuard<absl::Mutex> ml(mu_);
    if (is_exiting_)
    {
        return;
    }
    trigger_time_ = trigger_time;
    ++generation_;
    if (!work_thread_.joinable())
    {
        work_thread_ = std::thread(&ResettableTimer::workerLoop, this);
    }
}

void ResettableTimer::workerLoop()
{
    while (true)
    {
        {
            LockGuard<absl::Mutex> ml(mu_);
            while (!is_exiting_)
            {
                if (!trigger_time_.has_value())
                {
                    // Park while disarmed so post-fire setTimePoint() can reuse this thread
                    // without leaving a finished joinable std::thread behind.
                    mu_.Await(absl::Condition(
                        +[](const ResettableTimer* t) ABSL_EXCLUSIVE_LOCKS_REQUIRED(t->mu_)
                        { return t->is_exiting_ || t->trigger_time_.has_value(); },
                        this));
                    continue;
                }
                const absl::Time deadline = *trigger_time_;
                if (absl::Now() >= deadline)
                {
                    // Disarm before releasing mu_ so re-entrant setTimePoint() inside callback_
                    // starts a fresh armed cycle.
                    trigger_time_.reset();
                    break;
                }
                struct WaitState
                {
                    const ResettableTimer* self;
                    uint64_t seen_gen;
                };
                WaitState state{this, generation_};
                // Wait until destruction, any deadline update (earlier or later), or deadline.
                // absl::Mutex automatically re-evaluates the condition on unlock.
                mu_.AwaitWithDeadline(
                    absl::Condition(
                        +[](const WaitState* s) ABSL_EXCLUSIVE_LOCKS_REQUIRED(s->self->mu_)
                        { return s->self->is_exiting_ || s->self->generation_ != s->seen_gen; },
                        &state),
                    deadline);
            }
            if (is_exiting_)
            {
                return;
            }
        }
        callback_();
    }
}

}    // namespace securefs
