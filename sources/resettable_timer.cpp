#include "resettable_timer.h"
#include <absl/base/thread_annotations.h>
#include <absl/synchronization/mutex.h>
#include <absl/time/clock.h>
#include <thread>

namespace securefs
{
namespace
{
    class SystemTimerClock final : public TimerClock
    {
    public:
        absl::Time now() const override { return absl::Now(); }
        void await_with_deadline(absl::Mutex& mu, const absl::Condition& cond, absl::Time deadline)
            ABSL_EXCLUSIVE_LOCKS_REQUIRED(mu) override
        {
            mu.AwaitWithDeadline(cond, deadline);
        }
    };
}    // namespace

std::shared_ptr<TimerClock> system_timer_clock() { return std::make_shared<SystemTimerClock>(); }

ResettableTimer::ResettableTimer(std::function<void()> callback, std::shared_ptr<TimerClock> clock)
    : callback_(std::move(callback)), clock_(clock ? std::move(clock) : system_timer_clock())
{
}

ResettableTimer::~ResettableTimer()
{
    std::thread thread_to_join;
    {
        absl::MutexLock ml(mu_);
        is_exiting_ = true;
        thread_to_join = std::move(work_thread_);
        clock_->notify();
    }
    if (thread_to_join.joinable())
    {
        thread_to_join.join();
    }
}

void ResettableTimer::setTimePoint(absl::Time trigger_time)
{
    absl::MutexLock ml(mu_);
    if (is_exiting_)
    {
        return;
    }
    trigger_time_ = trigger_time;
    armed_ = true;
    deadline_changed_ = true;

    if (!work_thread_.joinable())
    {
        work_thread_ = std::thread(
            [this]()
            {
                while (true)
                {
                    bool should_fire = false;
                    {
                        absl::MutexLock ml(mu_);
                        while (!is_exiting_)
                        {
                            if (!armed_)
                            {
                                clock_->await_with_deadline(
                                    mu_,
                                    absl::Condition(
                                        +[](const ResettableTimer* t) ABSL_EXCLUSIVE_LOCKS_REQUIRED(
                                             t->mu_) { return t->is_exiting_ || t->armed_; },
                                        this),
                                    absl::InfiniteFuture());
                                continue;
                            }
                            deadline_changed_ = false;
                            if (clock_->now() >= trigger_time_)
                            {
                                armed_ = false;
                                should_fire = true;
                                break;
                            }
                            clock_->await_with_deadline(
                                mu_,
                                absl::Condition(
                                    +[](const ResettableTimer* t) ABSL_EXCLUSIVE_LOCKS_REQUIRED(
                                         t->mu_) { return t->is_exiting_ || t->deadline_changed_; },
                                    this),
                                trigger_time_);
                        }
                        if (is_exiting_)
                        {
                            return;
                        }
                    }
                    if (should_fire)
                    {
                        callback_();
                    }
                }
            });
    }
    clock_->notify();
}

}    // namespace securefs
