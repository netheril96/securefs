#pragma once

#include "myutils.h"
#include "resettable_timer.h"

#include <absl/base/thread_annotations.h>
#include <absl/synchronization/mutex.h>
#include <absl/time/time.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace securefs::testing
{
class ManualTimerClock final : public TimerClock
{
public:
    explicit ManualTimerClock(absl::Time initial_now = absl::UnixEpoch()) : now_(initial_now) {}

    absl::Time now() const override
    {
        absl::MutexLock cl(clock_mu_);
        return now_;
    }

    void await_with_deadline(absl::Mutex& mu, const absl::Condition& cond, absl::Time deadline)
        ABSL_EXCLUSIVE_LOCKS_REQUIRED(mu) override
    {
        while (true)
        {
            if (cond.Eval())
            {
                return;
            }
            UnlockRelockGuard guard(mu);
            {
                absl::MutexLock cl(clock_mu_);
                if (now_ >= deadline)
                {
                    return;
                }
                const uint64_t seen_seq = seq_;
                WaiterGuard waiter_guard(*this, deadline);
                guard.unlock_now();

                struct WaitState
                {
                    const ManualTimerClock* self;
                    uint64_t seen_seq;
                    absl::Time deadline;
                };
                WaitState state{this, seen_seq, deadline};
                clock_mu_.Await(absl::Condition(
                    +[](const WaitState* s) ABSL_EXCLUSIVE_LOCKS_REQUIRED(s->self->clock_mu_)
                    { return s->self->seq_ != s->seen_seq || s->self->now_ >= s->deadline; },
                    &state));
            }
        }
    }

    void notify() override
    {
        absl::MutexLock cl(clock_mu_);
        ++seq_;
    }

    void advance(absl::Duration delta)
    {
        absl::MutexLock cl(clock_mu_);
        now_ += delta;
    }

    uint64_t notify_count() const
    {
        absl::MutexLock cl(clock_mu_);
        return seq_;
    }

    void wait_until_notified(uint64_t target) const
    {
        absl::MutexLock cl(clock_mu_);
        struct NotifyState
        {
            const ManualTimerClock* self;
            uint64_t target;
        };
        NotifyState state{this, target};
        clock_mu_.Await(absl::Condition(
            +[](const NotifyState* s) ABSL_EXCLUSIVE_LOCKS_REQUIRED(s->self->clock_mu_)
            { return s->self->seq_ >= s->target; },
            &state));
    }

    void wait_until_waiting(size_t expected = 1) const
    {
        absl::MutexLock cl(clock_mu_);
        struct WaitersState
        {
            const ManualTimerClock* self;
            size_t expected;
        };
        WaitersState state{this, expected};
        clock_mu_.Await(absl::Condition(
            +[](const WaitersState* s) ABSL_EXCLUSIVE_LOCKS_REQUIRED(s->self->clock_mu_)
            { return s->self->active_waiters_.size() >= s->expected; },
            &state));
    }

    void wait_until_waiting_for(absl::Time deadline) const
    {
        absl::MutexLock cl(clock_mu_);
        struct DeadlineState
        {
            const ManualTimerClock* self;
            absl::Time deadline;
        };
        DeadlineState state{this, deadline};
        clock_mu_.Await(absl::Condition(
            +[](const DeadlineState* s) ABSL_EXCLUSIVE_LOCKS_REQUIRED(s->self->clock_mu_)
            {
                return std::any_of(s->self->active_waiters_.begin(),
                                   s->self->active_waiters_.end(),
                                   [dl = s->deadline](const WaiterEntry& e)
                                   { return e.deadline == dl; });
            },
            &state));
    }

    DISABLE_COPY_MOVE(ManualTimerClock);

private:
    class UnlockRelockGuard final
    {
    public:
        explicit UnlockRelockGuard(absl::Mutex& mu) noexcept : mu_(mu) {}
        ~UnlockRelockGuard() ABSL_NO_THREAD_SAFETY_ANALYSIS
        {
            if (unlocked_)
            {
                mu_.lock();
            }
        }

        void unlock_now() ABSL_NO_THREAD_SAFETY_ANALYSIS
        {
            if (!unlocked_)
            {
                mu_.unlock();
                unlocked_ = true;
            }
        }

        DISABLE_COPY_MOVE(UnlockRelockGuard);

    private:
        absl::Mutex& mu_;
        bool unlocked_ = false;
    };

    struct WaiterEntry
    {
        uint64_t id;
        absl::Time deadline;
    };

    struct WaiterGuard
    {
        ManualTimerClock& self;
        uint64_t id;

        WaiterGuard(ManualTimerClock& s, absl::Time deadline)
            ABSL_EXCLUSIVE_LOCKS_REQUIRED(s.clock_mu_)
            : self(s), id(s.next_waiter_id_++)
        {
            self.active_waiters_.push_back({id, deadline});
        }

        ~WaiterGuard() ABSL_NO_THREAD_SAFETY_ANALYSIS
        {
            auto it = std::find_if(self.active_waiters_.begin(),
                                   self.active_waiters_.end(),
                                   [this](const WaiterEntry& e) { return e.id == id; });
            if (it != self.active_waiters_.end())
            {
                self.active_waiters_.erase(it);
            }
        }

        DISABLE_COPY_MOVE(WaiterGuard);
    };

    mutable absl::Mutex clock_mu_;
    absl::Time now_ ABSL_GUARDED_BY(clock_mu_);
    uint64_t seq_ ABSL_GUARDED_BY(clock_mu_) = 0;
    uint64_t next_waiter_id_ ABSL_GUARDED_BY(clock_mu_) = 0;
    std::vector<WaiterEntry> active_waiters_ ABSL_GUARDED_BY(clock_mu_);
};
}    // namespace securefs::testing
