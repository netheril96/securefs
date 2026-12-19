#include "platform.h"

#ifdef st_atime
#undef st_atime
#endif

#ifdef st_mtime
#undef st_mtime
#endif

#ifdef st_ctime
#undef st_ctime
#endif

#ifdef st_birthtime
#undef st_birthtime
#endif

#include "stat_workaround.h"

#include <doctest/doctest.h>

#include <limits>

namespace securefs
{
namespace
{
    struct Stat1
    {
        fuse_timespec st_atim;
        fuse_timespec st_mtim;
        fuse_timespec st_ctim;
    };
    struct Stat2
    {
        fuse_timespec st_atimespec;
        fuse_timespec st_mtimespec;
        fuse_timespec st_ctimespec;
        fuse_timespec st_birthtimespec;
    };
    struct Stat3
    {
        fuse_timespec st_atim;
        fuse_timespec st_mtim;
        fuse_timespec st_ctim;
        fuse_timespec st_birthtim;
    };

    void check_timespec_eq(const fuse_timespec& a, const fuse_timespec& b)
    {
        CHECK(a.tv_sec == b.tv_sec);
        CHECK(a.tv_nsec == b.tv_nsec);
    }

    template <typename Stat>
    void check_amc_roundtrip(Stat& st,
                             const fuse_timespec& a_ts,
                             const fuse_timespec& m_ts,
                             const fuse_timespec& c_ts)
    {
        set_atim(st, a_ts);
        set_mtim(st, m_ts);
        set_ctim(st, c_ts);

        check_timespec_eq(get_atim(st), a_ts);
        check_timespec_eq(get_mtim(st), m_ts);
        check_timespec_eq(get_ctim(st), c_ts);
    }

    TEST_CASE("Different stat structs and timestamp setters/getters")
    {
        using SecT = decltype(fuse_timespec::tv_sec);
        const fuse_timespec ts_a{static_cast<SecT>(1700000123), 123456789L};
        const fuse_timespec ts_m{static_cast<SecT>(1700000456), 999999999L};
        const fuse_timespec ts_c{static_cast<SecT>(0), 1L};
        const fuse_timespec ts_birth{std::numeric_limits<SecT>::max(), 500000000L};

        Stat1 st1{};
        Stat2 st2{};
        Stat3 st3{};

        CHECK(get_atim(st1).tv_sec == get_atim(st2).tv_sec);
        CHECK(get_mtim(st1).tv_sec == get_mtim(st2).tv_sec);
        CHECK(get_ctim(st1).tv_sec == get_ctim(st2).tv_sec);
        CHECK(!get_birthtim(st1).has_value());
        CHECK(get_birthtim(st2).has_value());
        CHECK(get_birthtim(st3).has_value());

        // Setting birthtim on Stat1 is a no-op and does not clobber existing timestamps.
        check_amc_roundtrip(st1, ts_a, ts_m, ts_c);
        set_birthtim(st1, ts_birth);
        CHECK_FALSE(get_birthtim(st1).has_value());
        check_timespec_eq(get_atim(st1), ts_a);
        check_timespec_eq(get_mtim(st1), ts_m);
        check_timespec_eq(get_ctim(st1), ts_c);

        // Stat2 (*timespec fields)
        check_amc_roundtrip(st2, ts_a, ts_m, ts_c);
        set_birthtim(st2, ts_birth);
        REQUIRE(get_birthtim(st2).has_value());
        check_timespec_eq(*get_birthtim(st2), ts_birth);
        check_timespec_eq(get_atim(st2), ts_a);
        check_timespec_eq(get_mtim(st2), ts_m);
        check_timespec_eq(get_ctim(st2), ts_c);

        // Stat3 (*tim + st_birthtim fields)
        check_amc_roundtrip(st3, ts_m, ts_c, ts_a);
        set_birthtim(st3, ts_birth);
        REQUIRE(get_birthtim(st3).has_value());
        check_timespec_eq(*get_birthtim(st3), ts_birth);
        check_timespec_eq(get_atim(st3), ts_m);
        check_timespec_eq(get_mtim(st3), ts_c);
        check_timespec_eq(get_ctim(st3), ts_a);

        // Platform fuse_stat round-trip
        fuse_stat real_st{};
        check_amc_roundtrip(real_st, ts_a, ts_m, ts_c);
        set_birthtim(real_st, ts_birth);
        if (auto b = get_birthtim(real_st); b.has_value())
        {
            check_timespec_eq(*b, ts_birth);
        }
    }
}    // namespace
}    // namespace securefs
