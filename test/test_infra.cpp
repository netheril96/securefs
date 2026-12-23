#include <doctest/doctest.h>

#include "exceptions.h"
#include "internal_mount.h"
#include "lock_enabled.h"
#include "lock_guard.h"
#include "logger.h"
#include "myutils.h"
#include "params.pb.h"
#include "params_io.h"
#include "platform.h"
#include "tags.h"
#include "test_common.h"

#include <absl/base/thread_annotations.h>
#include <absl/container/flat_hash_map.h>
#include <absl/strings/str_format.h>
#include <absl/synchronization/mutex.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <vector>

#ifdef _WIN32
#include <Windows.h>
#include <io.h>
#else
#include <unistd.h>
#endif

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

namespace
{
FILE* open_binary_write_file(const std::string& path)
{
#ifdef _WIN32
    return _wfopen(securefs::widen_string(path).c_str(), L"wb");
#else
    return std::fopen(path.c_str(), "wb");
#endif
}

std::function<int()> make_char_reader(std::string_view data)
{
    size_t pos = 0;
    return [data, pos]() mutable -> int
    {
        if (pos >= data.size())
        {
            return EOF;
        }
        return static_cast<unsigned char>(data[pos++]);
    };
}

class StubFileStream final : public securefs::FileStream
{
public:
    void fsync() override {}
    void utimens(const fuse_timespec[2]) override {}
    void fstat(fuse_stat*) const override {}
    void close() noexcept override {}
    void lock(bool) override {}
    void unlock() noexcept override {}
    securefs::length_type sequential_read(void*, securefs::length_type) override { return 0; }
    void sequential_write(const void*, securefs::length_type) override {}
    securefs::length_type read(void*, securefs::offset_type, securefs::length_type) override
    {
        return 0;
    }
    void write(const void*, securefs::offset_type, securefs::length_type) override {}
    securefs::length_type size() const override { return 0; }
    void flush() override {}
    void resize(securefs::length_type) override {}
    bool is_sparse() const noexcept override { return false; }
};

struct ThrowingStringifyArg
{
    template <typename Sink>
    friend void AbslStringify(Sink&, const ThrowingStringifyArg&)
    {
        throw std::runtime_error("stringify boom");
    }
};

struct TraverseRecord
{
    std::string dir;
    std::string name;
    int type;

    bool operator==(const TraverseRecord& other) const
    {
        return dir == other.dir && name == other.name && type == other.type;
    }
};
}    // namespace

TEST_CASE("common_platform POSIXColourSetter, recursive_traverse, temp_name, and FileStream xattr")
{
    SUBCASE("POSIXColourSetter emits exact ANSI escape sequences including Blue")
    {
        securefs::testing::TempDir tmp("securefs_colour_");
        const std::string out_path = tmp.path() + "/colours.txt";
        FILE* fp = open_binary_write_file(out_path);
        REQUIRE(fp != nullptr);

        {
            securefs::POSIXColourSetter setter(fp);
            setter.use(securefs::Colour::Default);
            setter.use(securefs::Colour::White);
            setter.use(securefs::Colour::Red);
            setter.use(securefs::Colour::Green);
            setter.use(securefs::Colour::Blue);
            setter.use(securefs::Colour::Cyan);
            setter.use(securefs::Colour::Yellow);
            setter.use(securefs::Colour::Grey);
            setter.use(securefs::Colour::LightGrey);
            setter.use(securefs::Colour::BrightRed);
            setter.use(securefs::Colour::BrightGreen);
            setter.use(securefs::Colour::BrightWhite);
            setter.use(static_cast<securefs::Colour::Code>(0xFF));
        }
        std::fclose(fp);

        const std::string expected = "\033[0;39m"
                                     "\033[0m"
                                     "\033[0;31m"
                                     "\033[0;32m"
                                     "\033[0;34m"
                                     "\033[0;36m"
                                     "\033[0;33m"
                                     "\033[1;30m"
                                     "\033[0;37m"
                                     "\033[1;31m"
                                     "\033[1;32m"
                                     "\033[1;37m";
        CHECK(securefs::testing::read_all_file(*tmp.os_service(), "colours.txt") == expected);
    }

    SUBCASE("OSService::recursive_traverse handles empty dir and dot dir on nested directories")
    {
        securefs::testing::TempDir tmp("securefs_traverse_");
        auto root = tmp.os_service();
        root->ensure_directory("sub", 0755);
        root->ensure_directory("sub/nested", 0755);
        root->open_file_stream("top.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644)->close();
        root->open_file_stream("sub/mid.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644)->close();
        root->open_file_stream("sub/nested/leaf.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644)->close();

        std::vector<TraverseRecord> empty_dir_records;
        root->recursive_traverse("",
                                 [&](const std::string& dir, const std::string& name, int type)
                                 { empty_dir_records.push_back({dir, name, type}); });
        CHECK(empty_dir_records.size() == 5);
        CHECK(std::find(empty_dir_records.begin(),
                        empty_dir_records.end(),
                        TraverseRecord{"", "top.txt", S_IFREG})
              != empty_dir_records.end());
        CHECK(std::find(empty_dir_records.begin(),
                        empty_dir_records.end(),
                        TraverseRecord{"", "sub", S_IFDIR})
              != empty_dir_records.end());
        CHECK(std::find(empty_dir_records.begin(),
                        empty_dir_records.end(),
                        TraverseRecord{"sub", "mid.txt", S_IFREG})
              != empty_dir_records.end());
        CHECK(std::find(empty_dir_records.begin(),
                        empty_dir_records.end(),
                        TraverseRecord{"sub", "nested", S_IFDIR})
              != empty_dir_records.end());
        CHECK(std::find(empty_dir_records.begin(),
                        empty_dir_records.end(),
                        TraverseRecord{"sub/nested", "leaf.txt", S_IFREG})
              != empty_dir_records.end());

        std::vector<TraverseRecord> dot_dir_records;
        root->recursive_traverse(".",
                                 [&](const std::string& dir, const std::string& name, int type)
                                 { dot_dir_records.push_back({dir, name, type}); });
        CHECK(dot_dir_records.size() == 5);
        CHECK(std::find(dot_dir_records.begin(),
                        dot_dir_records.end(),
                        TraverseRecord{".", "top.txt", S_IFREG})
              != dot_dir_records.end());
        CHECK(std::find(dot_dir_records.begin(),
                        dot_dir_records.end(),
                        TraverseRecord{"./sub/nested", "leaf.txt", S_IFREG})
              != dot_dir_records.end());
    }

    SUBCASE("OSService::temp_name format and uniqueness")
    {
        const std::string n1 = securefs::OSService::temp_name("pre_", ".tmp");
        const std::string n2 = securefs::OSService::temp_name("pre_", ".tmp");
        CHECK(n1.size() == 4 + 32 + 4);
        CHECK(n1.rfind("pre_", 0) == 0);
        CHECK(n1.substr(n1.size() - 4) == ".tmp");
        CHECK(n1 != n2);
    }

    SUBCASE("Base FileStream xattr methods throw VFSException(ENOTSUP)")
    {
        StubFileStream stream;
        char buf[8]{};

        auto check_enotsup = [](auto&& fn)
        {
            try
            {
                fn();
                FAIL("Expected VFSException(ENOTSUP)");
            }
            catch (const securefs::VFSException& e)
            {
                CHECK(e.error_number() == ENOTSUP);
            }
        };

        check_enotsup([&]() { stream.listxattr(buf, sizeof(buf)); });
        check_enotsup([&]() { stream.getxattr("user.a", buf, sizeof(buf)); });
        check_enotsup([&]() { stream.setxattr("user.a", buf, sizeof(buf), 0); });
        check_enotsup([&]() { stream.removexattr("user.a"); });
    }
}

TEST_CASE("Logger filtering, native handle round-trip, and throwing formatter safety")
{
    securefs::testing::TempDir tmp("securefs_logger_");

    SUBCASE("level filtering and native handle round-trip")
    {
        const std::string log_path = tmp.path() + "/app.log";
        {
            auto logger = securefs::Logger::create_file_logger(log_path);
            REQUIRE(logger != nullptr);
            logger->set_level(securefs::LoggingLevel::kLogWarning);
            CHECK(logger->get_level() == securefs::LoggingLevel::kLogWarning);

            logger->log_v2(securefs::LoggingLevel::kLogTrace, "fn", 1, "trace_msg");
            logger->log_v2(securefs::LoggingLevel::kLogVerbose, "fn", 2, "verbose_msg");
            logger->log_v2(securefs::LoggingLevel::kLogInfo, "fn", 3, "info_msg");
            logger->log_v2(securefs::LoggingLevel::kLogWarning, "fn", 4, "warn_msg");
            logger->log_v2(securefs::LoggingLevel::kLogError, "fn", 5, "err_msg");

            int64_t handle = logger->get_native_handle();
#ifdef _WIN32
            HANDLE dup_handle = INVALID_HANDLE_VALUE;
            REQUIRE(DuplicateHandle(GetCurrentProcess(),
                                    reinterpret_cast<HANDLE>(handle),
                                    GetCurrentProcess(),
                                    &dup_handle,
                                    0,
                                    FALSE,
                                    DUPLICATE_SAME_ACCESS));
            auto cloned = securefs::Logger::create_logger_from_native_handle(
                reinterpret_cast<int64_t>(dup_handle));
#else
            int dup_fd = ::dup(static_cast<int>(handle));
            REQUIRE(dup_fd >= 0);
            auto cloned = securefs::Logger::create_logger_from_native_handle(dup_fd);
#endif
            REQUIRE(cloned != nullptr);
            cloned->set_level(securefs::LoggingLevel::kLogInfo);
            cloned->log_v2(securefs::LoggingLevel::kLogInfo, "fn2", 6, "cloned_info");
        }

        const std::string content = securefs::testing::read_all_file(*tmp.os_service(), "app.log");
        CHECK(content.find("trace_msg") == std::string::npos);
        CHECK(content.find("verbose_msg") == std::string::npos);
        CHECK(content.find("info_msg") == std::string::npos);
        CHECK(content.find("[Warning]") != std::string::npos);
        CHECK(content.find("warn_msg") != std::string::npos);
        CHECK(content.find("[Error]") != std::string::npos);
        CHECK(content.find("err_msg") != std::string::npos);
        CHECK(content.find("cloned_info") != std::string::npos);
    }

    SUBCASE("stringify(LoggingLevel) and create_stderr_logger")
    {
        CHECK(std::string_view(securefs::stringify(securefs::LoggingLevel::kLogTrace)) == "Trace");
        CHECK(std::string_view(securefs::stringify(securefs::LoggingLevel::kLogVerbose))
              == "Verbose");
        CHECK(std::string_view(securefs::stringify(securefs::LoggingLevel::kLogInfo)) == "Info");
        CHECK(std::string_view(securefs::stringify(securefs::LoggingLevel::kLogWarning))
              == "Warning");
        CHECK(std::string_view(securefs::stringify(securefs::LoggingLevel::kLogError)) == "Error");
        CHECK(std::string_view(securefs::stringify(static_cast<securefs::LoggingLevel>(99)))
              == "UNKNOWN");
        CHECK(securefs::Logger::create_stderr_logger() != nullptr);
    }

    SUBCASE("exception inside log formatter is caught cleanly")
    {
        const std::string log_path = tmp.path() + "/throw.log";
        {
            auto logger = securefs::Logger::create_file_logger(log_path);
            logger->set_level(securefs::LoggingLevel::kLogError);
            ThrowingStringifyArg bad_arg;
            logger->log_v2(securefs::LoggingLevel::kLogError, "fn", 10, "val=%v", bad_arg);
        }
        const std::string content
            = securefs::testing::read_all_file(*tmp.os_service(), "throw.log");
        CHECK(content.find("Logging itself throws exception: stringify boom") != std::string::npos);
    }
}

TEST_CASE("Exceptions what() stability, error_number(), and get_type_name()")
{
    securefs::id_type id;
    std::memset(id.data(), 0xAB, id.size());

    auto check_stable_what = [](const securefs::ExceptionBase& e, const std::string& expected_sub)
    {
        const char* w1 = e.what();
        const char* w2 = e.what();
        REQUIRE(w1 != nullptr);
        CHECK(w1 == w2);
        CHECK(std::string(w1).find(expected_sub) != std::string::npos);
        auto type_name = securefs::get_type_name(e);
        REQUIRE(type_name != nullptr);
        CHECK(std::strlen(type_name.get()) > 0);
    };

    securefs::VFSException vfs(ENOENT);
    CHECK(vfs.error_number() == ENOENT);
    check_stable_what(vfs, "");
    CHECK(std::string(securefs::get_type_name(vfs).get()).find("VFSException")
          != std::string::npos);

    securefs::POSIXException posix(EACCES, "open_file");
    CHECK(posix.error_number() == EACCES);
    check_stable_what(posix, "open_file");

    securefs::InvalidArgumentException inv("bad arg");
    CHECK(inv.error_number() == EINVAL);
    CHECK(std::string(inv.what()) == "bad arg");
    check_stable_what(inv, "bad arg");

    securefs::MessageVerificationException msg_ver(id, 4096);
    CHECK(msg_ver.error_number() == EPERM);
    check_stable_what(msg_ver, "4096");

    securefs::LiteMessageVerificationException lite_ver;
    CHECK(lite_ver.error_number() == EPERM);
    CHECK(std::string(lite_ver.what()) == "File content has invalid checksum");

    securefs::CorruptedMetaDataException corrupt(id, "bad header");
    CHECK(corrupt.error_number() == EPERM);
    check_stable_what(corrupt, "bad header");

    securefs::InvalidCastException bad_cast("File", "Directory");
    CHECK(bad_cast.error_number() == EPERM);
    check_stable_what(bad_cast, "Directory");

    securefs::FileTypeInconsistencyException type_err;
    CHECK(type_err.error_number() == EPERM);
    check_stable_what(type_err, "inconsistent type");

    securefs::PasswordOrKeyfileIncorrectException pw_err;
    CHECK(std::string(pw_err.what()) == "Password/keyfile is incorrect");

    securefs::StreamTooLongException too_long(100, 200);
    CHECK(too_long.error_number() == EFBIG);
    check_stable_what(too_long, "200");

    securefs::XattrVerificationException xattr_ver(id, "user.secret");
    CHECK(xattr_ver.error_number() == EPERM);
    check_stable_what(xattr_ver, "user.secret");

    securefs::UnreachableCodeException unreach("my_fn", "foo.cpp", 42);
    CHECK(unreach.error_number() == EPERM);
    check_stable_what(unreach, "my_fn");
}

TEST_CASE("internal_mount params_to_dir_name_comparison and make_fuse_high_level_ops")
{
    SUBCASE("params_to_dir_name_comparison covers all 4 mode combinations")
    {
        const std::string_view nfc = "\xc3\xa9";
        const std::string_view nfd = "e\xcc\x81";

        securefs::DecryptedSecurefsParams params;
        auto* full = params.mutable_full_format_params();

        full->set_case_insensitive(false);
        full->set_unicode_normalization_agnostic(false);
        auto cmp_bin = securefs::params_to_dir_name_comparison(params);
        CHECK(cmp_bin("a", "A") != 0);
        CHECK(cmp_bin(nfc, nfd) != 0);

        full->set_case_insensitive(true);
        full->set_unicode_normalization_agnostic(false);
        auto cmp_ci = securefs::params_to_dir_name_comparison(params);
        CHECK(cmp_ci("a", "A") == 0);
        CHECK(cmp_ci(nfc, nfd) != 0);

        full->set_case_insensitive(false);
        full->set_unicode_normalization_agnostic(true);
        auto cmp_uni = securefs::params_to_dir_name_comparison(params);
        CHECK(cmp_uni("a", "A") != 0);
        CHECK(cmp_uni(nfc, nfd) == 0);

        full->set_case_insensitive(true);
        full->set_unicode_normalization_agnostic(true);
        auto cmp_both = securefs::params_to_dir_name_comparison(params);
        CHECK(cmp_both("a", "A") == 0);
        CHECK(cmp_both(nfc, nfd) == 0);
    }

    SUBCASE("make_fuse_high_level_ops full, lite, wrappers, and unsupported empty params")
    {
        securefs::testing::TempDir tmp("securefs_internal_mount_");
        auto os_service = tmp.os_service();

        securefs::DecryptedSecurefsParams empty_params;
        securefs::MountOptions default_opts;
        CHECK_THROWS_AS(securefs::make_fuse_high_level_ops(os_service, empty_params, default_opts),
                        std::runtime_error);

        const std::string key32(32, '\x42');

        securefs::DecryptedSecurefsParams full_params;
        full_params.mutable_size_params()->set_block_size(4096);
        full_params.mutable_size_params()->set_iv_size(12);
        full_params.mutable_full_format_params()->set_master_key(key32);

        {
            securefs::testing::TempDir full_dir("securefs_im_full_");
            auto full_os = full_dir.os_service();
            auto ops = securefs::make_fuse_high_level_ops(full_os, full_params, default_opts);
            REQUIRE(ops != nullptr);
            CHECK_FALSE(ops->allow_sensitive_logging());
            CHECK((ops->has_ioctl() || ops->has_rmdir()));
        }

        {
            securefs::testing::TempDir full_dir2("securefs_im_full_wrap_");
            auto full_os2 = full_dir2.os_service();
            securefs::MountOptions wrapped_opts;
            wrapped_opts.set_allow_sensitive_logging(true);
            wrapped_opts.set_max_idle_seconds(60);
            auto ops = securefs::make_fuse_high_level_ops(full_os2, full_params, wrapped_opts);
            REQUIRE(ops != nullptr);
            CHECK(ops->allow_sensitive_logging());
            CHECK((ops->has_ioctl() || ops->has_rmdir()));
        }

        securefs::DecryptedSecurefsParams lite_params;
        lite_params.mutable_size_params()->set_block_size(4096);
        lite_params.mutable_size_params()->set_iv_size(12);
        lite_params.mutable_lite_format_params()->set_content_key(key32);
        lite_params.mutable_lite_format_params()->set_name_key(key32);
        lite_params.mutable_lite_format_params()->set_padding_key(key32);
        lite_params.mutable_lite_format_params()->set_xattr_key(key32);

        {
            securefs::testing::TempDir lite_dir("securefs_im_lite_");
            auto lite_os = lite_dir.os_service();
            auto ops = securefs::make_fuse_high_level_ops(lite_os, lite_params, default_opts);
            REQUIRE(ops != nullptr);
            CHECK_FALSE(ops->allow_sensitive_logging());
        }

        {
            securefs::testing::TempDir lite_dir2("securefs_im_lite_wrap_");
            auto lite_os2 = lite_dir2.os_service();
            securefs::MountOptions wrapped_opts;
            wrapped_opts.set_allow_sensitive_logging(true);
            wrapped_opts.set_max_idle_seconds(60);
            auto ops = securefs::make_fuse_high_level_ops(lite_os2, lite_params, wrapped_opts);
            REQUIRE(ops != nullptr);
            CHECK(ops->allow_sensitive_logging());
        }
    }
}

TEST_CASE("myutils pure password, user input, and user action readers")
{
    SUBCASE("read_password_line_from_reader")
    {
        CryptoPP::AlignedSecByteBlock out;

        securefs::read_password_line_from_reader(make_char_reader(""), &out);
        CHECK(out.empty());

        securefs::read_password_line_from_reader(make_char_reader("secret\nmore"), &out);
        CHECK(std::string_view(reinterpret_cast<const char*>(out.data()), out.size()) == "secret");

        securefs::read_password_line_from_reader(make_char_reader("winpass\r\n"), &out);
        CHECK(std::string_view(reinterpret_cast<const char*>(out.data()), out.size()) == "winpass");

        securefs::read_password_line_from_reader(make_char_reader("eofpass"), &out);
        CHECK(std::string_view(reinterpret_cast<const char*>(out.data()), out.size()) == "eofpass");

        securefs::read_password_line_from_reader(make_char_reader("abcde\n"), &out, 5);
        CHECK(std::string_view(reinterpret_cast<const char*>(out.data()), out.size()) == "abcde");

        CHECK_THROWS_AS(
            securefs::read_password_line_from_reader(make_char_reader("abcdef\n"), &out, 5),
            std::runtime_error);

        // Overwriting previously longer secret shrinks cleanly.
        securefs::read_password_line_from_reader(make_char_reader("very_long_secret\n"), &out);
        securefs::read_password_line_from_reader(make_char_reader("hi\n"), &out);
        CHECK(std::string_view(reinterpret_cast<const char*>(out.data()), out.size()) == "hi");

        CHECK_THROWS_AS(securefs::read_password_line_from_reader(make_char_reader("a\n"), nullptr),
                        securefs::InvalidArgumentException);
    }

    SUBCASE("get_user_input_until_enter_from_reader")
    {
        std::string str;

        securefs::get_user_input_until_enter_from_reader(make_char_reader("  hello world  \n"),
                                                         &str);
        CHECK(str == "hello world\n");

        securefs::get_user_input_until_enter_from_reader(make_char_reader("\tcmd \r\n"), &str);
        CHECK(str == "cmd\n");

        securefs::get_user_input_until_enter_from_reader(make_char_reader("   \n"), &str);
        CHECK(str == "\n");

        securefs::get_user_input_until_enter_from_reader(make_char_reader("partial"), &str);
        CHECK(str == "partial");

        CHECK_THROWS_AS(
            securefs::get_user_input_until_enter_from_reader(make_char_reader("a\n"), nullptr),
            securefs::InvalidArgumentException);
    }

    SUBCASE("respond_to_user_action_from_reader")
    {
        int yes_calls = 0;
        int no_calls = 0;
        absl::flat_hash_map<std::string, std::function<void()>> actions;
        actions["yes\n"] = [&]() { ++yes_calls; };
        actions["no\n"] = [&]() { ++no_calls; };

        securefs::respond_to_user_action_from_reader(make_char_reader("yes\n"), actions);
        CHECK(yes_calls == 1);
        CHECK(no_calls == 0);

        securefs::respond_to_user_action_from_reader(make_char_reader("invalid\n  no \r\nyes\n"),
                                                     actions);
        CHECK(yes_calls == 1);
        CHECK(no_calls == 1);

        securefs::respond_to_user_action_from_reader(make_char_reader("bogus\n"), actions);
        CHECK(yes_calls == 1);
        CHECK(no_calls == 1);
    }
}

TEST_CASE("StrongType construction, access, arithmetic, and comparisons")
{
    using BlockSize = securefs::StrongType<unsigned, securefs::tBlockSize>;
    using IvSize = securefs::StrongType<unsigned, securefs::tIvSize>;

    static_assert(!std::is_convertible_v<unsigned, BlockSize>);
    static_assert(!std::is_same_v<BlockSize, IvSize>);

    BlockSize a(4096);
    BlockSize b(1024);
    CHECK(a.get() == 4096);
    a.get() = 2048;
    CHECK(a.get() == 2048);

    CHECK((a + b).get() == 3072);
    CHECK((a - b).get() == 1024);
    CHECK((BlockSize(4) * BlockSize(3)).get() == 12);
    CHECK((a / BlockSize(2)).get() == 1024);

    CHECK(b < a);
    CHECK(a > b);
    CHECK(b <= a);
    CHECK(a >= b);
    CHECK(a == BlockSize(2048));
    CHECK(a <= BlockSize(2048));
    CHECK(a >= BlockSize(2048));
}

TEST_CASE("TempDir isolates under cwd/tmp, cleans nested trees without following symlinks, and "
          "read_all_file works")
{
    SUBCASE("rejects invalid prefixes")
    {
        CHECK_THROWS_AS(securefs::testing::TempDir("bad/prefix"),
                        securefs::InvalidArgumentException);
        CHECK_THROWS_AS(securefs::testing::TempDir("bad\\prefix"),
                        securefs::InvalidArgumentException);
        CHECK_THROWS_AS(securefs::testing::TempDir(std::string_view("bad\0prefix", 10)),
                        securefs::InvalidArgumentException);
    }

    SUBCASE("creates under tmp/, reads empty and non-empty files, and removes nested trees")
    {
        securefs::testing::TempDir external_dir("securefs_ext_");
        {
            auto ext_os = external_dir.os_service();
            auto s = ext_os->open_file_stream("keep.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
            s->write("preserved", 0, 9);
            s->close();
        }

        std::string created_path;
        {
            securefs::testing::TempDir tmp("securefs_td_");
            created_path = tmp.path();
            CHECK(created_path.rfind("tmp/securefs_td_", 0) == 0);

            auto os = tmp.os_service();
            os->open_file_stream("empty.txt", O_RDWR | O_CREAT | O_TRUNC, 0644)->close();
            CHECK(securefs::testing::read_all_file(*os, "empty.txt").empty());

            {
                auto f = os->open_file_stream("data.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
                f->write("hello\0world", 0, 11);
                f->close();
            }
            CHECK(securefs::testing::read_all_file(*os, "data.txt")
                  == std::string("hello\0world", 11));

            os->ensure_directory("a", 0755);
            os->ensure_directory("a/b", 0755);
            os->open_file_stream("a/b/leaf.txt", O_RDWR | O_CREAT | O_TRUNC, 0644)->close();
            if (!securefs::is_windows())
            {
                os->symlink("../../../" + external_dir.path(), "a/link_to_ext");
                CHECK(securefs::testing::read_all_file(*os, "a/link_to_ext/keep.txt")
                      == "preserved");
            }
        }

        fuse_stat st{};
        CHECK_FALSE(securefs::OSService::get_default().stat(created_path, &st));
        CHECK(securefs::testing::read_all_file(*external_dir.os_service(), "keep.txt")
              == "preserved");
    }
}
