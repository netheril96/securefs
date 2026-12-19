#include "thread_local.h"

#include <doctest/doctest.h>

#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <unordered_set>
#include <vector>

namespace securefs
{
namespace
{
    struct A
    {
        int value = 1;
        static inline std::atomic<int> destroy_count = 0;

        ~A() { ++destroy_count; }
    };

    struct Trackable
    {
        int value = 0;
        std::atomic<int>* destroyed_counter = nullptr;

        Trackable(int v, std::atomic<int>* counter) : value(v), destroyed_counter(counter) {}
        ~Trackable()
        {
            if (destroyed_counter)
            {
                destroyed_counter->fetch_add(1, std::memory_order_relaxed);
            }
        }
    };

    TEST_CASE("Test custom ThreadLocal")
    {
        const int baseline_destroyed = A::destroy_count.load();
        ThreadLocal<A> a1([]() { return std::make_unique<A>(); });
        {
            ThreadLocal<A> a2(
                []()
                {
                    auto result = std::make_unique<A>();
                    result->value = 2;
                    return result;
                });
            CHECK(a1.get().value == 1);
            CHECK(a2.get().value == 2);
        }
        // Now a2 is destroyed, and a3 will take over its slot.
        ThreadLocal<A> a3(
            []()
            {
                auto result = std::make_unique<A>();
                result->value = 3;
                return result;
            });
        CHECK(a1.get().value == 1);
        CHECK(a3.get().value == 3);
        CHECK(A::destroy_count.load() - baseline_destroyed == 1);
    }

    TEST_CASE("ThreadLocal provides per-thread isolation and thread-exit cleanup")
    {
        std::atomic<int> destroyed{0};
        std::atomic<int> init_count{0};
        ThreadLocal<Trackable> tl(
            [&]()
            {
                const int seq = init_count.fetch_add(1, std::memory_order_relaxed);
                return std::make_unique<Trackable>(seq, &destroyed);
            });

        constexpr int kThreads = 8;
        std::mutex barrier_mu;
        std::condition_variable barrier_cv;
        int ready_threads = 0;

        std::vector<Trackable*> observed_ptrs(kThreads, nullptr);
        std::vector<int> observed_values(kThreads, -1);
        std::vector<std::thread> threads;
        threads.reserve(kThreads);

        for (int t = 0; t < kThreads; ++t)
        {
            threads.emplace_back(
                [&, t]()
                {
                    Trackable& item = tl.get();
                    item.value = 1000 + t;
                    {
                        std::unique_lock<std::mutex> lk(barrier_mu);
                        ++ready_threads;
                        if (ready_threads == kThreads)
                        {
                            barrier_cv.notify_all();
                        }
                        else
                        {
                            barrier_cv.wait(lk, [&] { return ready_threads == kThreads; });
                        }
                    }
                    for (int iter = 0; iter < 50; ++iter)
                    {
                        Trackable& again = tl.get();
                        if (&again != &item || again.value != 1000 + t)
                        {
                            return;
                        }
                    }
                    observed_ptrs[t] = &item;
                    observed_values[t] = item.value;
                });
        }

        for (auto& th : threads)
        {
            th.join();
        }

        CHECK(init_count.load() == kThreads);
        CHECK(destroyed.load() == kThreads);

        std::unordered_set<Trackable*> unique_ptrs;
        for (int t = 0; t < kThreads; ++t)
        {
            CHECK(observed_ptrs[t] != nullptr);
            CHECK(observed_values[t] == 1000 + t);
            unique_ptrs.insert(observed_ptrs[t]);
        }
        CHECK(unique_ptrs.size() == kThreads);
    }

    TEST_CASE("ThreadLocal slot exhaustion and reuse across kMaxIndex")
    {
        std::vector<std::unique_ptr<ThreadLocal<int>>> slots;
        auto make_tl = [](int val)
        {
            return std::make_unique<ThreadLocal<int>>([val]()
                                                      { return std::make_unique<int>(val); });
        };

        bool exhausted = false;
        for (size_t i = 0; i <= ThreadLocalBase::kMaxIndex; ++i)
        {
            try
            {
                slots.push_back(make_tl(7));
            }
            catch (const std::runtime_error&)
            {
                exhausted = true;
                break;
            }
        }
        REQUIRE(exhausted);
        REQUIRE(!slots.empty());
        CHECK(slots.size() <= ThreadLocalBase::kMaxIndex);

        // Touch the first and last allocated slots to confirm they are usable.
        CHECK(slots.front()->get() == 7);
        CHECK(slots.back()->get() == 7);

        // Releasing one slot allows reusing it with a distinct initializer, and a second
        // allocation throws again.
        const size_t capacity_seen = slots.size();
        slots.pop_back();
        slots.push_back(make_tl(99));
        CHECK(slots.back()->get() == 99);
        CHECK_THROWS_AS(make_tl(7), std::runtime_error);

        // Clearing all slots restores full capacity for subsequent allocations.
        slots.clear();
        for (size_t i = 0; i < capacity_seen; ++i)
        {
            slots.push_back(make_tl(7));
        }
        CHECK(slots.size() == capacity_seen);
    }

    TEST_CASE("ThreadLocal registry contention across concurrent create/get/destroy")
    {
        constexpr int kThreads = 4;
        constexpr int kIterations = 50;
        std::atomic<int> successes{0};
        std::vector<std::thread> threads;
        threads.reserve(kThreads);

        for (int t = 0; t < kThreads; ++t)
        {
            threads.emplace_back(
                [&, t]()
                {
                    for (int iter = 0; iter < kIterations; ++iter)
                    {
                        const int expected = t * 1000 + iter;
                        ThreadLocal<int> local([expected]()
                                               { return std::make_unique<int>(expected); });
                        if (local.get() == expected)
                        {
                            successes.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                });
        }

        for (auto& th : threads)
        {
            th.join();
        }
        CHECK(successes.load() == kThreads * kIterations);
    }

    TEST_CASE("ThreadLocal retries cleanly when initializer throws")
    {
        SUBCASE("fresh slot throwing initializer")
        {
            std::atomic<int> attempts{0};
            std::atomic<int> destroyed{0};
            bool threw_first = false;
            int second_val = -1;

            std::thread worker(
                [&]()
                {
                    ThreadLocal<Trackable> tl(
                        [&]()
                        {
                            if (attempts.fetch_add(1) == 0)
                            {
                                throw std::runtime_error("init failed");
                            }
                            return std::make_unique<Trackable>(42, &destroyed);
                        });

                    try
                    {
                        (void)tl.get();
                    }
                    catch (const std::runtime_error&)
                    {
                        threw_first = true;
                    }
                    second_val = tl.get().value;
                });
            worker.join();

            CHECK(threw_first);
            CHECK(attempts.load() == 2);
            CHECK(second_val == 42);
            CHECK(destroyed.load() == 1);
        }

        SUBCASE("reused slot throwing initializer")
        {
            std::atomic<int> destroyed{0};
            std::atomic<int> attempts{0};
            int old_val = -1;
            int destroyed_after_old_scope = -1;
            bool threw_on_retry = false;
            int destroyed_after_failed_retry = -1;
            int new_val = -1;
            int destroyed_after_succeeded_retry = -1;

            std::thread worker(
                [&]()
                {
                    {
                        ThreadLocal<Trackable> old_tl(
                            [&]() { return std::make_unique<Trackable>(11, &destroyed); });
                        old_val = old_tl.get().value;
                    }
                    // old_tl released its registry slot; instance lives in worker's thread-local
                    // array until reused or thread exit.
                    destroyed_after_old_scope = destroyed.load();

                    ThreadLocal<Trackable> new_tl(
                        [&]()
                        {
                            if (attempts.fetch_add(1) == 0)
                            {
                                throw std::runtime_error("reused init failed");
                            }
                            return std::make_unique<Trackable>(99, &destroyed);
                        });

                    try
                    {
                        (void)new_tl.get();
                    }
                    catch (const std::runtime_error&)
                    {
                        threw_on_retry = true;
                    }
                    destroyed_after_failed_retry = destroyed.load();

                    new_val = new_tl.get().value;
                    destroyed_after_succeeded_retry = destroyed.load();
                });
            worker.join();

            CHECK(old_val == 11);
            CHECK(destroyed_after_old_scope == 0);
            CHECK(threw_on_retry);
            CHECK(attempts.load() == 2);
            // Previous slot owner was destroyed before retrying init.
            CHECK(destroyed_after_failed_retry == 1);
            CHECK(new_val == 99);
            CHECK(destroyed_after_succeeded_retry == 1);
            CHECK(destroyed.load() == 2);
        }
    }
}    // namespace
}    // namespace securefs
