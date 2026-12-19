#include <doctest/doctest.h>

#include "lock_enabled.h"
#include "lock_guard.h"
#include "myutils.h"

#include <absl/base/thread_annotations.h>
#include <absl/synchronization/mutex.h>

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <vector>

static_assert(std::is_constructible_v<securefs::LockGuard<absl::Mutex>, absl::Mutex&>);
static_assert(!std::is_constructible_v<securefs::LockGuard<absl::Mutex>, absl::Mutex&, bool>);
static_assert(!std::is_copy_constructible_v<securefs::LockGuard<absl::Mutex>>);
static_assert(!std::is_move_constructible_v<securefs::LockGuard<absl::Mutex>>);
static_assert(!std::is_copy_assignable_v<securefs::LockGuard<absl::Mutex>>);
static_assert(!std::is_move_assignable_v<securefs::LockGuard<absl::Mutex>>);

static_assert(std::is_constructible_v<securefs::ReaderLockGuard<absl::Mutex>, absl::Mutex&>);
static_assert(!std::is_copy_constructible_v<securefs::ReaderLockGuard<absl::Mutex>>);
static_assert(!std::is_move_constructible_v<securefs::ReaderLockGuard<absl::Mutex>>);
static_assert(!std::is_copy_assignable_v<securefs::ReaderLockGuard<absl::Mutex>>);
static_assert(!std::is_move_assignable_v<securefs::ReaderLockGuard<absl::Mutex>>);

namespace
{
class GuardedCounter
{
private:
    absl::Mutex mu_;
    int value_ ABSL_GUARDED_BY(mu_) = 0;

public:
    void increment()
    {
        securefs::LockGuard<absl::Mutex> lg(mu_);
        ++value_;
    }

    int read()
    {
        securefs::ReaderLockGuard<absl::Mutex> rg(mu_);
        return value_;
    }
};

class ABSL_LOCKABLE RecordingLockable
{
public:
    int lock_no_arg_calls = 0;
    int lock_exclusive_true_calls = 0;
    int lock_exclusive_false_calls = 0;
    int unlock_calls = 0;
    bool held = false;

    void lock() ABSL_EXCLUSIVE_LOCK_FUNCTION()
    {
        ++lock_no_arg_calls;
        held = true;
    }

    void lock(bool exclusive) ABSL_EXCLUSIVE_LOCK_FUNCTION()
    {
        if (exclusive)
        {
            ++lock_exclusive_true_calls;
        }
        else
        {
            ++lock_exclusive_false_calls;
        }
        held = true;
    }

    void unlock() ABSL_UNLOCK_FUNCTION()
    {
        ++unlock_calls;
        held = false;
    }
};
}    // namespace

TEST_CASE("LockGuard<absl::Mutex> exclusive mutual exclusion")
{
    absl::Mutex mu;
    std::atomic<int> active_in_cs{0};
    std::atomic<int> max_active_in_cs{0};
    int shared_sum = 0;

    constexpr int kThreads = 4;
    constexpr int kIterations = 2000;
    std::vector<std::thread> threads;
    threads.reserve(kThreads);

    for (int t = 0; t < kThreads; ++t)
    {
        threads.emplace_back(
            [&]
            {
                for (int i = 0; i < kIterations; ++i)
                {
                    securefs::LockGuard<absl::Mutex> lg(mu);
                    const int current = active_in_cs.fetch_add(1, std::memory_order_relaxed) + 1;
                    int prev_max = max_active_in_cs.load(std::memory_order_relaxed);
                    while (current > prev_max
                           && !max_active_in_cs.compare_exchange_weak(
                               prev_max, current, std::memory_order_relaxed))
                    {
                    }
                    ++shared_sum;
                    active_in_cs.fetch_sub(1, std::memory_order_relaxed);
                }
            });
    }

    for (auto& th : threads)
    {
        th.join();
    }

    CHECK(max_active_in_cs.load() == 1);
    CHECK(shared_sum == kThreads * kIterations);

    GuardedCounter counter;
    counter.increment();
    CHECK(counter.read() == 1);
}

TEST_CASE("ReaderLockGuard<absl::Mutex> allows concurrent readers and excludes writer")
{
    absl::Mutex mu;

    // Single-thread acquire/release followed by exclusive LockGuard verifies clean unlock_shared()
    // without triggering Abseil debug assertions on mutex mode mismatch.
    {
        securefs::ReaderLockGuard<absl::Mutex> rg(mu);
    }
    {
        securefs::LockGuard<absl::Mutex> lg(mu);
    }

    std::mutex sync_mu;
    std::condition_variable sync_cv;
    int active_readers = 0;
    bool both_readers_active = false;
    bool release_readers = false;

    bool writer_attempting = false;
    std::atomic<bool> writer_entered{false};
    std::atomic<int> readers_seen_by_writer{-1};

    auto reader_fn = [&]
    {
        securefs::ReaderLockGuard<absl::Mutex> rg(mu);
        std::unique_lock<std::mutex> lk(sync_mu);
        ++active_readers;
        if (active_readers == 2)
        {
            both_readers_active = true;
            sync_cv.notify_all();
        }
        sync_cv.wait(lk, [&] { return both_readers_active && release_readers; });
        --active_readers;
    };

    std::thread r1(reader_fn);
    std::thread r2(reader_fn);

    {
        std::unique_lock<std::mutex> lk(sync_mu);
        sync_cv.wait(lk, [&] { return both_readers_active; });
        CHECK(active_readers == 2);
    }

    // While both readers hold mu, an exclusive try_lock must fail immediately.
    bool exclusive_acquired = false;
    if (mu.try_lock())
    {
        exclusive_acquired = true;
        mu.unlock();
    }
    CHECK_FALSE(exclusive_acquired);

    std::thread writer(
        [&]
        {
            {
                std::lock_guard<std::mutex> lk(sync_mu);
                writer_attempting = true;
                sync_cv.notify_all();
            }
            securefs::LockGuard<absl::Mutex> wg(mu);
            {
                std::lock_guard<std::mutex> lk(sync_mu);
                readers_seen_by_writer.store(active_readers);
            }
            writer_entered.store(true);
        });

    {
        std::unique_lock<std::mutex> lk(sync_mu);
        sync_cv.wait(lk, [&] { return writer_attempting; });
        // Readers are still holding mu, so the exclusive writer must be blocked.
        CHECK_FALSE(writer_entered.load());
        release_readers = true;
        sync_cv.notify_all();
    }

    r1.join();
    r2.join();
    writer.join();

    CHECK(writer_entered.load());
    CHECK(readers_seen_by_writer.load() == 0);

    // Also verify generic ReaderLockGuard with std::shared_mutex across two threads.
    std::shared_mutex std_smu;
    std::mutex std_sync_mu;
    std::condition_variable std_sync_cv;
    int std_active_readers = 0;
    bool std_both_active = false;
    auto std_reader_fn = [&]
    {
        securefs::ReaderLockGuard<std::shared_mutex> rg(std_smu);
        std::unique_lock<std::mutex> lk(std_sync_mu);
        ++std_active_readers;
        if (std_active_readers == 2)
        {
            std_both_active = true;
            std_sync_cv.notify_all();
        }
        std_sync_cv.wait(lk, [&] { return std_both_active; });
    };
    std::thread sr1(std_reader_fn);
    std::thread sr2(std_reader_fn);
    sr1.join();
    sr2.join();
    CHECK(std_both_active);
    {
        securefs::LockGuard<std::shared_mutex> lg(std_smu);
    }
}

TEST_CASE("LockGuard<CustomLockable> supports 1-arg and 2-arg constructors")
{
    RecordingLockable lockable;

    {
        securefs::LockGuard<RecordingLockable> lg(lockable);
        CHECK(lockable.held);
        CHECK(lockable.lock_no_arg_calls == 1);
        CHECK(lockable.unlock_calls == 0);
    }
    CHECK_FALSE(lockable.held);
    CHECK(lockable.unlock_calls == 1);

    {
        securefs::LockGuard<RecordingLockable> lg(lockable, true);
        CHECK(lockable.held);
        CHECK(lockable.lock_exclusive_true_calls == 1);
        CHECK(lockable.unlock_calls == 1);
    }
    CHECK_FALSE(lockable.held);
    CHECK(lockable.unlock_calls == 2);

    {
        securefs::LockGuard<RecordingLockable> lg(lockable, false);
        CHECK(lockable.held);
        CHECK(lockable.lock_exclusive_false_calls == 1);
        CHECK(lockable.unlock_calls == 2);
    }
    CHECK_FALSE(lockable.held);
    CHECK(lockable.unlock_calls == 3);
}

TEST_CASE("Lock guards release cleanly on exception unwinding")
{
    absl::Mutex mu;
    bool caught_exclusive = false;
    try
    {
        securefs::LockGuard<absl::Mutex> lg(mu);
        throw std::runtime_error("unwind exclusive");
    }
    catch (const std::runtime_error&)
    {
        caught_exclusive = true;
    }
    CHECK(caught_exclusive);
    {
        securefs::LockGuard<absl::Mutex> lg(mu);
    }

    bool caught_reader = false;
    try
    {
        securefs::ReaderLockGuard<absl::Mutex> rg(mu);
        throw std::runtime_error("unwind reader");
    }
    catch (const std::runtime_error&)
    {
        caught_reader = true;
    }
    CHECK(caught_reader);
    {
        securefs::LockGuard<absl::Mutex> lg(mu);
    }

    RecordingLockable lockable;
    bool caught_custom = false;
    try
    {
        securefs::LockGuard<RecordingLockable> lg(lockable);
        CHECK(lockable.held);
        throw std::runtime_error("unwind custom");
    }
    catch (const std::runtime_error&)
    {
        caught_custom = true;
    }
    CHECK(caught_custom);
    CHECK_FALSE(lockable.held);
    CHECK(lockable.unlock_calls == 1);
}

TEST_CASE("lock_enabled toggles global lock flag and restores state")
{
    const bool prev = securefs::is_lock_enabled();
    DEFER(securefs::set_lock_enabled(prev));

    CHECK(prev == true);

    securefs::set_lock_enabled(false);
    CHECK_FALSE(securefs::is_lock_enabled());

    securefs::set_lock_enabled(true);
    CHECK(securefs::is_lock_enabled());
}
