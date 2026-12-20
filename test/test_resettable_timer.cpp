#include "manual_timer_clock.h"
#include "resettable_timer.h"

#include <absl/base/thread_annotations.h>
#include <absl/synchronization/mutex.h>
#include <absl/synchronization/notification.h>
#include <absl/time/clock.h>
#include <absl/time/time.h>
#include <doctest/doctest.h>

#include <memory>
#include <thread>

namespace securefs
{
namespace
{
    struct CallbackTracker
    {
        mutable absl::Mutex mu;
        int count ABSL_GUARDED_BY(mu) = 0;

        void record()
        {
            absl::MutexLock l(mu);
            ++count;
        }

        int get() const
        {
            absl::MutexLock l(mu);
            return count;
        }

        void wait_for_count(int expected)
        {
            absl::MutexLock l(mu);
            struct State
            {
                const CallbackTracker* self;
                int expected;
            };
            State state{this, expected};
            mu.Await(absl::Condition(
                +[](const State* s) ABSL_EXCLUSIVE_LOCKS_REQUIRED(s->self->mu)
                { return s->self->count >= s->expected; },
                &state));
        }
    };

    TEST_CASE("ResettableTimer earlier reset fires at new earlier deadline")
    {
        const absl::Time t0 = absl::UnixEpoch() + absl::Hours(1000);
        auto clock = std::make_shared<testing::ManualTimerClock>(t0);
        CallbackTracker tracker;

        ResettableTimer timer([&]() { tracker.record(); }, clock);
        timer.setTimePoint(t0 + absl::Hours(360));
        clock->wait_until_waiting_for(t0 + absl::Hours(360));

        timer.setTimePoint(t0 + absl::Seconds(10));
        clock->wait_until_waiting_for(t0 + absl::Seconds(10));

        clock->advance(absl::Seconds(9));
        REQUIRE(tracker.get() == 0);

        clock->advance(absl::Seconds(1));
        tracker.wait_for_count(1);
        REQUIRE(tracker.get() == 1);
    }

    TEST_CASE("ResettableTimer later reset extends deadline")
    {
        const absl::Time t0 = absl::UnixEpoch() + absl::Hours(1000);
        auto clock = std::make_shared<testing::ManualTimerClock>(t0);
        CallbackTracker tracker;

        ResettableTimer timer([&]() { tracker.record(); }, clock);
        timer.setTimePoint(t0 + absl::Seconds(10));
        clock->wait_until_waiting_for(t0 + absl::Seconds(10));

        timer.setTimePoint(t0 + absl::Hours(360));
        clock->wait_until_waiting_for(t0 + absl::Hours(360));

        clock->advance(absl::Seconds(10));
        REQUIRE(tracker.get() == 0);

        clock->advance(absl::Hours(360) - absl::Seconds(10));
        tracker.wait_for_count(1);
        REQUIRE(tracker.get() == 1);
    }

    TEST_CASE("ResettableTimer earlier-then-later reset does not lose wakeup")
    {
        const absl::Time t0 = absl::UnixEpoch() + absl::Hours(1000);
        auto clock = std::make_shared<testing::ManualTimerClock>(t0);
        CallbackTracker tracker;

        ResettableTimer timer([&]() { tracker.record(); }, clock);
        timer.setTimePoint(t0 + absl::Hours(100));
        clock->wait_until_waiting_for(t0 + absl::Hours(100));

        timer.setTimePoint(t0 + absl::Seconds(5));
        timer.setTimePoint(t0 + absl::Seconds(50));
        clock->wait_until_waiting_for(t0 + absl::Seconds(50));

        clock->advance(absl::Seconds(10));
        REQUIRE(tracker.get() == 0);

        clock->advance(absl::Seconds(40));
        tracker.wait_for_count(1);
        REQUIRE(tracker.get() == 1);
    }

    TEST_CASE("ResettableTimer supports post-fire reset")
    {
        const absl::Time t0 = absl::UnixEpoch() + absl::Hours(1000);
        auto clock = std::make_shared<testing::ManualTimerClock>(t0);
        CallbackTracker tracker;

        ResettableTimer timer([&]() { tracker.record(); }, clock);
        timer.setTimePoint(t0 + absl::Seconds(10));
        clock->wait_until_waiting_for(t0 + absl::Seconds(10));

        clock->advance(absl::Seconds(10));
        tracker.wait_for_count(1);
        clock->wait_until_waiting_for(absl::InfiniteFuture());

        timer.setTimePoint(t0 + absl::Seconds(30));
        clock->wait_until_waiting_for(t0 + absl::Seconds(30));

        clock->advance(absl::Seconds(19));
        REQUIRE(tracker.get() == 1);

        clock->advance(absl::Seconds(1));
        tracker.wait_for_count(2);
        REQUIRE(tracker.get() == 2);
    }

    TEST_CASE("ResettableTimer supports re-entrant setTimePoint inside callback")
    {
        const absl::Time t0 = absl::UnixEpoch() + absl::Hours(1000);
        auto clock = std::make_shared<testing::ManualTimerClock>(t0);
        CallbackTracker tracker;

        std::unique_ptr<ResettableTimer> timer;
        timer = std::make_unique<ResettableTimer>(
            [&]()
            {
                tracker.record();
                if (tracker.get() == 1)
                {
                    timer->setTimePoint(t0 + absl::Seconds(25));
                }
            },
            clock);
        timer->setTimePoint(t0 + absl::Seconds(10));
        clock->wait_until_waiting_for(t0 + absl::Seconds(10));

        clock->advance(absl::Seconds(10));
        tracker.wait_for_count(1);
        clock->wait_until_waiting_for(t0 + absl::Seconds(25));

        clock->advance(absl::Seconds(14));
        REQUIRE(tracker.get() == 1);

        clock->advance(absl::Seconds(1));
        tracker.wait_for_count(2);
        REQUIRE(tracker.get() == 2);
    }

    TEST_CASE("ResettableTimer setTimePoint during destruction is a safe no-op")
    {
        const absl::Time t0 = absl::UnixEpoch() + absl::Hours(1000);
        auto clock = std::make_shared<testing::ManualTimerClock>(t0);

        struct SyncState
        {
            absl::Mutex mu;
            bool in_callback ABSL_GUARDED_BY(mu) = false;
            bool allow_exit ABSL_GUARDED_BY(mu) = false;
        } sync;

        std::unique_ptr<ResettableTimer> timer;
        ResettableTimer* raw_timer = nullptr;
        timer = std::make_unique<ResettableTimer>(
            [&]()
            {
                {
                    absl::MutexLock l(sync.mu);
                    sync.in_callback = true;
                    sync.mu.Await(absl::Condition(
                        +[](const SyncState* s) ABSL_EXCLUSIVE_LOCKS_REQUIRED(s->mu)
                        { return s->allow_exit; },
                        &sync));
                }
                raw_timer->setTimePoint(t0 + absl::Seconds(20));
            },
            clock);
        raw_timer = timer.get();

        raw_timer->setTimePoint(t0 + absl::Seconds(10));
        clock->wait_until_waiting_for(t0 + absl::Seconds(10));
        clock->advance(absl::Seconds(10));

        {
            absl::MutexLock l(sync.mu);
            sync.mu.Await(absl::Condition(
                +[](const SyncState* s) ABSL_EXCLUSIVE_LOCKS_REQUIRED(s->mu)
                { return s->in_callback; },
                &sync));
        }

        const uint64_t notifies_before_destroy = clock->notify_count();
        std::thread destroyer([&]() { timer.reset(); });
        clock->wait_until_notified(notifies_before_destroy + 1);

        {
            absl::MutexLock l(sync.mu);
            sync.allow_exit = true;
        }
        destroyer.join();
        REQUIRE(clock->notify_count() == notifies_before_destroy + 1);
    }

    TEST_CASE("ResettableTimer past and immediate deadlines fire immediately")
    {
        const absl::Time t0 = absl::UnixEpoch() + absl::Hours(1000);
        auto clock = std::make_shared<testing::ManualTimerClock>(t0);

        SUBCASE("deadline equals now")
        {
            CallbackTracker tracker;
            ResettableTimer timer([&]() { tracker.record(); }, clock);
            timer.setTimePoint(t0);
            tracker.wait_for_count(1);
            REQUIRE(tracker.get() == 1);
        }

        SUBCASE("deadline in the past")
        {
            CallbackTracker tracker;
            ResettableTimer timer([&]() { tracker.record(); }, clock);
            timer.setTimePoint(t0 - absl::Seconds(10));
            tracker.wait_for_count(1);
            REQUIRE(tracker.get() == 1);
        }
    }

    TEST_CASE("ResettableTimer destruction does not fire callback")
    {
        const absl::Time t0 = absl::UnixEpoch() + absl::Hours(1000);
        auto clock = std::make_shared<testing::ManualTimerClock>(t0);

        SUBCASE("unused timer")
        {
            CallbackTracker tracker;
            {
                ResettableTimer timer([&]() { tracker.record(); }, clock);
            }
            REQUIRE(tracker.get() == 0);
        }

        SUBCASE("armed but unexpired timer")
        {
            CallbackTracker tracker;
            {
                ResettableTimer timer([&]() { tracker.record(); }, clock);
                timer.setTimePoint(t0 + absl::Hours(360));
                clock->wait_until_waiting_for(t0 + absl::Hours(360));
            }
            REQUIRE(tracker.get() == 0);
        }
    }

    TEST_CASE("ResettableTimer default SystemTimerClock smoke test")
    {
        absl::Notification fired;
        ResettableTimer timer([&]() { fired.Notify(); });
        timer.setTimePoint(absl::Now() - absl::Seconds(1));
        fired.WaitForNotification();
    }
}    // namespace
}    // namespace securefs
