#include "lock_guard.h"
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
        absl::Time last_fired_at ABSL_GUARDED_BY(mu) = absl::InfinitePast();

        void record()
        {
            LockGuard<absl::Mutex> l(mu);
            ++count;
            last_fired_at = absl::Now();
        }

        int get() const
        {
            LockGuard<absl::Mutex> l(mu);
            return count;
        }

        absl::Time get_last_fired_at() const
        {
            LockGuard<absl::Mutex> l(mu);
            return last_fired_at;
        }

        bool wait_for_count(int expected, absl::Duration timeout = absl::Seconds(5))
        {
            LockGuard<absl::Mutex> l(mu);
            struct State
            {
                const CallbackTracker* self;
                int expected;
            };
            State state{this, expected};
            return mu.AwaitWithTimeout(absl::Condition(
                                           +[](const State* s)
                                                ABSL_EXCLUSIVE_LOCKS_REQUIRED(s->self->mu)
                                           { return s->self->count >= s->expected; },
                                           &state),
                                       timeout);
        }
    };

    TEST_CASE("ResettableTimer earlier reset fires at new earlier deadline")
    {
        absl::Notification fired;
        ResettableTimer timer([&]() { fired.Notify(); });
        timer.setTimePoint(absl::Now() + absl::Hours(1));
        absl::SleepFor(absl::Milliseconds(20));

        timer.setTimePoint(absl::Now() + absl::Milliseconds(50));
        REQUIRE(fired.WaitForNotificationWithTimeout(absl::Seconds(5)));
    }

    TEST_CASE("ResettableTimer later reset extends deadline")
    {
        CallbackTracker tracker;
        ResettableTimer timer([&]() { tracker.record(); });
        timer.setTimePoint(absl::Now() + absl::Milliseconds(200));
        absl::SleepFor(absl::Milliseconds(20));

        const absl::Time reset_at = absl::Now();
        timer.setTimePoint(reset_at + absl::Milliseconds(450));
        REQUIRE(tracker.wait_for_count(1));
        CHECK(tracker.get() == 1);
        CHECK(tracker.get_last_fired_at() >= reset_at + absl::Milliseconds(400));
    }

    TEST_CASE("ResettableTimer earlier-then-later reset does not lose wakeup")
    {
        CallbackTracker tracker;
        ResettableTimer timer([&]() { tracker.record(); });
        timer.setTimePoint(absl::Now() + absl::Hours(1));
        absl::SleepFor(absl::Milliseconds(20));

        const absl::Time base = absl::Now();
        timer.setTimePoint(base + absl::Milliseconds(100));
        timer.setTimePoint(base + absl::Milliseconds(250));

        REQUIRE(tracker.wait_for_count(1));
        CHECK(tracker.get() == 1);
        CHECK(tracker.get_last_fired_at() >= base + absl::Milliseconds(200));
    }

    TEST_CASE("ResettableTimer supports post-fire reset")
    {
        CallbackTracker tracker;
        ResettableTimer timer([&]() { tracker.record(); });
        timer.setTimePoint(absl::Now() - absl::Milliseconds(1));
        REQUIRE(tracker.wait_for_count(1));

        absl::SleepFor(absl::Milliseconds(20));
        timer.setTimePoint(absl::Now() + absl::Milliseconds(30));
        REQUIRE(tracker.wait_for_count(2));
        REQUIRE(tracker.get() == 2);
    }

    TEST_CASE("ResettableTimer supports re-entrant setTimePoint inside callback")
    {
        CallbackTracker tracker;
        std::unique_ptr<ResettableTimer> timer;
        timer = std::make_unique<ResettableTimer>(
            [&]()
            {
                tracker.record();
                if (tracker.get() == 1)
                {
                    timer->setTimePoint(absl::Now() + absl::Milliseconds(30));
                }
            });
        timer->setTimePoint(absl::Now() - absl::Milliseconds(1));
        REQUIRE(tracker.wait_for_count(2));
        REQUIRE(tracker.get() == 2);
    }

    TEST_CASE("ResettableTimer setTimePoint during destruction is a safe no-op")
    {
        CallbackTracker tracker;
        absl::Notification entered;
        absl::Notification allow_exit;

        std::unique_ptr<ResettableTimer> timer;
        ResettableTimer* raw_timer = nullptr;
        timer = std::make_unique<ResettableTimer>(
            [&]()
            {
                tracker.record();
                entered.Notify();
                allow_exit.WaitForNotification();
                raw_timer->setTimePoint(absl::Now() + absl::Hours(1));
            });
        raw_timer = timer.get();

        raw_timer->setTimePoint(absl::Now() - absl::Milliseconds(1));
        REQUIRE(entered.WaitForNotificationWithTimeout(absl::Seconds(5)));

        std::thread destroyer([&]() { timer.reset(); });
        absl::SleepFor(absl::Milliseconds(30));
        allow_exit.Notify();
        destroyer.join();

        REQUIRE(tracker.get() == 1);
    }

    TEST_CASE("ResettableTimer past and immediate deadlines fire immediately")
    {
        SUBCASE("deadline equals now")
        {
            CallbackTracker tracker;
            ResettableTimer timer([&]() { tracker.record(); });
            timer.setTimePoint(absl::Now());
            REQUIRE(tracker.wait_for_count(1));
            REQUIRE(tracker.get() == 1);
        }

        SUBCASE("deadline in the past")
        {
            CallbackTracker tracker;
            ResettableTimer timer([&]() { tracker.record(); });
            timer.setTimePoint(absl::Now() - absl::Seconds(10));
            REQUIRE(tracker.wait_for_count(1));
            REQUIRE(tracker.get() == 1);
        }
    }

    TEST_CASE("ResettableTimer destruction does not fire callback")
    {
        SUBCASE("unused timer")
        {
            CallbackTracker tracker;
            {
                ResettableTimer timer([&]() { tracker.record(); });
            }
            REQUIRE(tracker.get() == 0);
        }

        SUBCASE("armed but unexpired timer")
        {
            CallbackTracker tracker;
            {
                ResettableTimer timer([&]() { tracker.record(); });
                timer.setTimePoint(absl::Now() + absl::Hours(1));
                absl::SleepFor(absl::Milliseconds(20));
            }
            REQUIRE(tracker.get() == 0);
        }
    }
}    // namespace
}    // namespace securefs
