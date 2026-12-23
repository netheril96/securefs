#pragma once

#include "myutils.h"

#include <absl/base/thread_annotations.h>
#include <absl/synchronization/mutex.h>
#include <absl/time/time.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <thread>

namespace securefs
{
// Single-shot resettable timer backed by a lazily started worker thread.
// Uses absl::Mutex::AwaitWithDeadline with native absl::Now() directly: absl::Mutex automatically
// re-evaluates Await conditions on unlock, so no manual notify or fake clock seam is needed.
class ResettableTimer
{
public:
    // Note: the `callback` must be thread safe, that is, it can be called any time on any thread.
    explicit ResettableTimer(std::function<void()> callback);
    ~ResettableTimer();
    void setTimePoint(absl::Time trigger_time);

    DISABLE_COPY_MOVE(ResettableTimer);

private:
    void workerLoop();

    absl::Mutex mu_;
    std::function<void()> callback_;
    // Populated while armed; empty while disarmed/idle waiting for the next setTimePoint().
    std::optional<absl::Time> trigger_time_ ABSL_GUARDED_BY(mu_);
    // Monotonically incremented on every setTimePoint() so both earlier and later deadline
    // updates wake the worker cleanly without losing a wakeup.
    uint64_t generation_ ABSL_GUARDED_BY(mu_) = 0;
    bool is_exiting_ ABSL_GUARDED_BY(mu_) = false;
    std::thread work_thread_ ABSL_GUARDED_BY(mu_);
};
}    // namespace securefs
