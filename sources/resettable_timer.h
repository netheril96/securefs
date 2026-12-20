#pragma once

#include "myutils.h"
#include "object.h"

#include <absl/base/thread_annotations.h>
#include <absl/synchronization/mutex.h>
#include <absl/time/time.h>

#include <functional>
#include <memory>
#include <thread>

namespace securefs
{
class TimerClock : public Object
{
public:
    virtual absl::Time now() const = 0;
    virtual void await_with_deadline(absl::Mutex& mu,
                                     const absl::Condition& cond,
                                     absl::Time deadline) ABSL_EXCLUSIVE_LOCKS_REQUIRED(mu)
        = 0;
    virtual void notify() {}
};

std::shared_ptr<TimerClock> system_timer_clock();

class ResettableTimer
{
public:
    // Note: the `callback` must be thread safe, that is, it can be called any time on any thread.
    explicit ResettableTimer(std::function<void()> callback,
                             std::shared_ptr<TimerClock> clock = nullptr);
    ~ResettableTimer();
    void setTimePoint(absl::Time trigger_time);

    DISABLE_COPY_MOVE(ResettableTimer);

private:
    absl::Mutex mu_;
    std::function<void()> callback_;
    const std::shared_ptr<TimerClock> clock_;
    absl::Time trigger_time_ ABSL_GUARDED_BY(mu_) = absl::UniversalEpoch();
    bool armed_ ABSL_GUARDED_BY(mu_) = false;
    bool deadline_changed_ ABSL_GUARDED_BY(mu_) = false;
    bool is_exiting_ ABSL_GUARDED_BY(mu_) = false;
    std::thread work_thread_ ABSL_GUARDED_BY(mu_);
};
}    // namespace securefs
