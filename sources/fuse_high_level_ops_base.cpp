#include "fuse_high_level_ops_base.h"
#include "exceptions.h"
#include "fuse_loop.h"
#include "fuse_tracer_v2.h"
#include "is_fuse_t.h"
#include "logger.h"
#include "platform.h"

#include <absl/functional/function_ref.h>
#include <cerrno>
#include <cstring>
#include <memory>

#if __has_include(<sys/ioctl.h>)
#include <sys/ioctl.h>
#endif

#if defined(__linux__)
#include <linux/fs.h>
#elif defined(__APPLE__)
#include <stdio.h>
#endif

namespace securefs
{
int FuseHighLevelOpsBase::static_statfs(const char* path, fuse_statvfs* buf)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vstatfs(path, buf, ctx); },
                                          "statfs",
                                          __LINE__,
                                          {{"path", {path}}, {"buf", {buf}}});
}
#ifndef _WIN32
int FuseHighLevelOpsBase::static_getattr(const char* path, fuse_stat* st, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vgetattr(path, st, info, ctx); },
                                          "getattr",
                                          __LINE__,
                                          {{"path", {path}}, {"st", {st}}, {"info", {info}}});
}
#else
int FuseHighLevelOpsBase::static_getattr(const char* path, fuse_stat* st)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vgetattr(path, st, nullptr, ctx); },
                                          "getattr",
                                          __LINE__,
                                          {{"path", {path}}, {"st", {st}}});
}
int FuseHighLevelOpsBase::static_fgetattr(const char* path, fuse_stat* st, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vgetattr(path, st, info, ctx); },
                                          "fgetattr",
                                          __LINE__,
                                          {{"path", {path}}, {"st", {st}}, {"info", {info}}});
}
#endif
int FuseHighLevelOpsBase::static_opendir(const char* path, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vopendir(path, info, ctx); },
                                          "opendir",
                                          __LINE__,
                                          {{"path", {path}}, {"info", {info}}});
}
int FuseHighLevelOpsBase::static_releasedir(const char* path, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vreleasedir(path, info, ctx); },
                                          "releasedir",
                                          __LINE__,
                                          {{"path", {path}}, {"info", {info}}});
}
#ifndef _WIN32
int FuseHighLevelOpsBase::static_readdir(const char* path,
                                         void* buf,
                                         fuse_fill_dir_t filler,
                                         fuse_off_t off,
                                         fuse_file_info* info,
                                         fuse_readdir_flags flags)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    const ReaddirFlags rd_flags = (static_cast<unsigned int>(flags) & FUSE_READDIR_PLUS) != 0
        ? ReaddirFlags::kPlus
        : ReaddirFlags::kNone;
    return trace::FuseTracer::traced_call(
        [=]()
        {
            return op->vreaddir(
                path,
                [buf, filler](const char* name,
                              const fuse_stat* st,
                              fuse_off_t entry_off,
                              FillDirFlags fill_dir_flags)
                {
                    const auto fflags = (fill_dir_flags == FillDirFlags::kPlus)
                        ? FUSE_FILL_DIR_PLUS
                        : static_cast<fuse_fill_dir_flags>(0);
                    return filler(buf, name, st, entry_off, fflags);
                },
                off,
                info,
                rd_flags,
                ctx);
        },
        "readdir",
        __LINE__,
        {{"path", {path}},
         {"buf", {buf}},
         {"filler", {filler}},
         {"off", {off}},
         {"info", {info}},
         {"flags", {rd_flags}}});
}
#else
int FuseHighLevelOpsBase::static_readdir(
    const char* path, void* buf, fuse_fill_dir_t filler, fuse_off_t off, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call(
        [=]()
        {
            return op->vreaddir(
                path,
                [buf,
                 filler](const char* name, const fuse_stat* st, fuse_off_t entry_off, FillDirFlags)
                { return filler(buf, name, st, entry_off); },
                off,
                info,
                ReaddirFlags::kNone,
                ctx);
        },
        "readdir",
        __LINE__,
        {{"path", {path}}, {"buf", {buf}}, {"filler", {filler}}, {"off", {off}}, {"info", {info}}});
}
#endif
int FuseHighLevelOpsBase::static_create(const char* path, fuse_mode_t mode, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vcreate(path, mode, info, ctx); },
                                          "create",
                                          __LINE__,
                                          {{"path", {path}}, {"mode", {mode}}, {"info", {info}}});
}
int FuseHighLevelOpsBase::static_open(const char* path, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vopen(path, info, ctx); },
                                          "open",
                                          __LINE__,
                                          {{"path", {path}}, {"info", {info}}});
}
int FuseHighLevelOpsBase::static_release(const char* path, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vrelease(path, info, ctx); },
                                          "release",
                                          __LINE__,
                                          {{"path", {path}}, {"info", {info}}});
}
int FuseHighLevelOpsBase::static_read(
    const char* path, char* buf, size_t size, fuse_off_t offset, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call(
        [=]() { return op->vread(path, buf, size, offset, info, ctx); },
        "read",
        __LINE__,
        {{"path", {path}},
         trace::WrappedFuseArg{"buf", trace::RedactedRawBuffer{buf, size}},
         {"size", {size}},
         {"offset", {offset}},
         {"info", {info}}});
}
int FuseHighLevelOpsBase::static_write(
    const char* path, const char* buf, size_t size, fuse_off_t offset, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call(
        [=]() { return op->vwrite(path, buf, size, offset, info, ctx); },
        "write",
        __LINE__,
        {{"path", {path}},
         op->allow_sensitive_logging()
             ? trace::WrappedFuseArg{"buf", trace::PlainRawBuffer{buf, size}}
             : trace::WrappedFuseArg{"buf", trace::RedactedRawBuffer{buf, size}},
         {"size", {size}},
         {"offset", {offset}},
         {"info", {info}}});
}
int FuseHighLevelOpsBase::static_flush(const char* path, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vflush(path, info, ctx); },
                                          "flush",
                                          __LINE__,
                                          {{"path", {path}}, {"info", {info}}});
}
#ifdef _WIN32
int FuseHighLevelOpsBase::static_ftruncate(const char* path, fuse_off_t len, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vtruncate(path, len, info, ctx); },
                                          "ftruncate",
                                          __LINE__,
                                          {{"path", {path}}, {"len", {len}}, {"info", {info}}});
}
#endif
int FuseHighLevelOpsBase::static_unlink(const char* path)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call(
        [=]() { return op->vunlink(path, ctx); }, "unlink", __LINE__, {{"path", {path}}});
}
int FuseHighLevelOpsBase::static_mkdir(const char* path, fuse_mode_t mode)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vmkdir(path, mode, ctx); },
                                          "mkdir",
                                          __LINE__,
                                          {{"path", {path}}, {"mode", {mode}}});
}
int FuseHighLevelOpsBase::static_rmdir(const char* path)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call(
        [=]() { return op->vrmdir(path, ctx); }, "rmdir", __LINE__, {{"path", {path}}});
}
#ifndef _WIN32
int FuseHighLevelOpsBase::static_chmod(const char* path, fuse_mode_t mode, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vchmod(path, mode, info, ctx); },
                                          "chmod",
                                          __LINE__,
                                          {{"path", {path}}, {"mode", {mode}}, {"info", {info}}});
}
int FuseHighLevelOpsBase::static_chown(const char* path,
                                       fuse_uid_t uid,
                                       fuse_gid_t gid,
                                       fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call(
        [=]() { return op->vchown(path, uid, gid, info, ctx); },
        "chown",
        __LINE__,
        {{"path", {path}}, {"uid", {uid}}, {"gid", {gid}}, {"info", {info}}});
}
#else
int FuseHighLevelOpsBase::static_chmod(const char* path, fuse_mode_t mode)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vchmod(path, mode, nullptr, ctx); },
                                          "chmod",
                                          __LINE__,
                                          {{"path", {path}}, {"mode", {mode}}});
}
int FuseHighLevelOpsBase::static_chown(const char* path, fuse_uid_t uid, fuse_gid_t gid)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]()
                                          { return op->vchown(path, uid, gid, nullptr, ctx); },
                                          "chown",
                                          __LINE__,
                                          {{"path", {path}}, {"uid", {uid}}, {"gid", {gid}}});
}
#endif
int FuseHighLevelOpsBase::static_symlink(const char* to, const char* from)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vsymlink(to, from, ctx); },
                                          "symlink",
                                          __LINE__,
                                          {{"to", {to}}, {"from", {from}}});
}
int FuseHighLevelOpsBase::static_link(const char* src, const char* dest)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vlink(src, dest, ctx); },
                                          "link",
                                          __LINE__,
                                          {{"src", {src}}, {"dest", {dest}}});
}
int FuseHighLevelOpsBase::static_readlink(const char* path, char* buf, size_t size)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call(
        [=]() { return op->vreadlink(path, buf, size, ctx); },
        "readlink",
        __LINE__,
        {{"path", {path}},
         trace::WrappedFuseArg{"buf", trace::RedactedRawBuffer{buf, size}},
         {"size", {size}}});
}
#ifndef _WIN32
std::optional<RenameFlags>
FuseHighLevelOpsBase::translate_os_rename_flags(unsigned int flags) noexcept
{
    if (flags == 0)
    {
        return RenameFlags::kNone;
    }
#if defined(__linux__) && defined(RENAME_NOREPLACE) && defined(RENAME_EXCHANGE)
    // RENAME_WHITEOUT is deliberately declined: overlayfs whiteout character devices (0,0) are
    // unsupported because securefs does not support special device nodes. Combined flags such as
    // RENAME_NOREPLACE | RENAME_EXCHANGE are mutually exclusive and also rejected with -EINVAL.
    if (flags == RENAME_NOREPLACE)
    {
        return RenameFlags::kNoReplace;
    }
    if (flags == RENAME_EXCHANGE)
    {
        return RenameFlags::kExchange;
    }
    return std::nullopt;
#elif defined(__APPLE__) && defined(RENAME_EXCL) && defined(RENAME_SWAP)
    // RENAME_SECLUDE is deliberately declined: securefs has no APFS/HFS+ unlinked-entry seclusion
    // semantics. Combined flags (RENAME_EXCL | RENAME_SWAP) are also rejected with -EINVAL.
    if (flags == RENAME_EXCL)
    {
        return RenameFlags::kNoReplace;
    }
    if (flags == RENAME_SWAP)
    {
        return RenameFlags::kExchange;
    }
    return std::nullopt;
#else
    return std::nullopt;
#endif
}

int FuseHighLevelOpsBase::dispatch_rename(FuseHighLevelOpsBase* op,
                                          const fuse_context* ctx,
                                          const char* from,
                                          const char* to,
                                          unsigned int flags)
{
    auto translated = translate_os_rename_flags(flags);
    if (!translated.has_value())
    {
        return -EINVAL;
    }
    return op->vrename(from, to, *translated, ctx);
}

int FuseHighLevelOpsBase::static_rename(const char* from, const char* to, unsigned int flags)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    auto translated = translate_os_rename_flags(flags);
    if (!translated.has_value())
    {
        return trace::FuseTracer::traced_call(
            []() { return -EINVAL; },
            "rename",
            __LINE__,
            {{"from", {from}}, {"to", {to}}, {"raw_flags", {flags}}});
    }
    return trace::FuseTracer::traced_call(
        [=]() { return op->vrename(from, to, *translated, ctx); },
        "rename",
        __LINE__,
        {{"from", {from}}, {"to", {to}}, {"flags", {*translated}}});
}
#else
int FuseHighLevelOpsBase::static_rename(const char* from, const char* to)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call(
        [=]() { return op->vrename(from, to, RenameFlags::kNone, ctx); },
        "rename",
        __LINE__,
        {{"from", {from}}, {"to", {to}}});
}
#endif
int FuseHighLevelOpsBase::static_fsync(const char* path, int datasync, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call(
        [=]() { return op->vfsync(path, datasync, info, ctx); },
        "fsync",
        __LINE__,
        {{"path", {path}}, {"datasync", {datasync}}, {"info", {info}}});
}
int FuseHighLevelOpsBase::static_fsyncdir(const char* path, int datasync, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call(
        [=]() { return op->vfsyncdir(path, datasync, info, ctx); },
        "fsyncdir",
        __LINE__,
        {{"path", {path}}, {"datasync", {datasync}}, {"info", {info}}});
}
#ifndef _WIN32
int FuseHighLevelOpsBase::static_truncate(const char* path, fuse_off_t len, fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vtruncate(path, len, info, ctx); },
                                          "truncate",
                                          __LINE__,
                                          {{"path", {path}}, {"len", {len}}, {"info", {info}}});
}
int FuseHighLevelOpsBase::static_utimens(const char* path,
                                         const fuse_timespec ts[2],
                                         fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vutimens(path, ts, info, ctx); },
                                          "utimens",
                                          __LINE__,
                                          {{"path", {path}},
                                           {"atime", {ts ? &ts[0] : nullptr}},
                                           {"mtime", {ts ? &ts[1] : nullptr}},
                                           {"info", {info}}});
}
#else
int FuseHighLevelOpsBase::static_truncate(const char* path, fuse_off_t len)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vtruncate(path, len, nullptr, ctx); },
                                          "truncate",
                                          __LINE__,
                                          {{"path", {path}}, {"len", {len}}});
}
int FuseHighLevelOpsBase::static_utimens(const char* path, const fuse_timespec* ts)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call(
        [=]() { return op->vutimens(path, ts, nullptr, ctx); },
        "utimens",
        __LINE__,
        {{"path", {path}}, {"atime", {ts ? &ts[0] : nullptr}}, {"mtime", {ts ? &ts[1] : nullptr}}});
}
#endif
int FuseHighLevelOpsBase::static_listxattr(const char* path, char* list, size_t size)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call(
        [=]() { return op->vlistxattr(path, list, size, ctx); },
        "listxattr",
        __LINE__,
        {{"path", {path}},
         trace::WrappedFuseArg{"list", trace::RedactedRawBuffer{list, size}},
         {"size", {size}}});
}
int FuseHighLevelOpsBase::dispatch_getxattr(FuseHighLevelOpsBase* op,
                                            const fuse_context* ctx,
                                            const char* path,
                                            const char* name,
                                            char* value,
                                            size_t size,
                                            uint32_t position)
{
    return trace::FuseTracer::traced_call(
        [=]()
        {
            try
            {
                return op->vgetxattr(path, name, value, size, position, ctx);
            }
            catch (const ExceptionBase& e)
            {
                auto err = e.error_number();
#ifdef ENOATTR
                // This happens so frequently that we don't want to log it.
                if (err == ENOATTR)
                {
                    return -err;
                }
#endif
#ifdef ENODATA
                // This happens so frequently that we don't want to log it.
                if (err == ENODATA)
                {
                    return -err;
                }
#endif
                throw;
            }
        },
        "getxattr",
        __LINE__,
        {{"path", {path}},
         {"name", {name}},
         trace::WrappedFuseArg{"value", trace::RedactedRawBuffer{value, size}},
         {"size", {size}},
         {"position", {position}}});
}

int FuseHighLevelOpsBase::static_getxattr(
    const char* path, const char* name, char* value, size_t size, uint32_t position)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return dispatch_getxattr(op, ctx, path, name, value, size, position);
}
int FuseHighLevelOpsBase::dispatch_setxattr(FuseHighLevelOpsBase* op,
                                            const fuse_context* ctx,
                                            const char* path,
                                            const char* name,
                                            const char* value,
                                            size_t size,
                                            int flags,
                                            uint32_t position)
{
    return trace::FuseTracer::traced_call(
        [=]() { return op->vsetxattr(path, name, value, size, flags, position, ctx); },
        "setxattr",
        __LINE__,
        {{"path", {path}},
         {"name", {name}},
         op->allow_sensitive_logging()
             ? trace::WrappedFuseArg{"value", trace::PlainRawBuffer{value, size}}
             : trace::WrappedFuseArg{"value", trace::RedactedRawBuffer{value, size}},
         {"size", {size}},
         {"flags", {flags}},
         {"position", {position}}});
}
int FuseHighLevelOpsBase::static_setxattr(const char* path,
                                          const char* name,
                                          const char* value,
                                          size_t size,
                                          int flags,
                                          uint32_t position)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return dispatch_setxattr(op, ctx, path, name, value, size, flags, position);
}
int FuseHighLevelOpsBase::static_removexattr(const char* path, const char* name)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]() { return op->vremovexattr(path, name, ctx); },
                                          "removexattr",
                                          __LINE__,
                                          {{"path", {path}}, {"name", {name}}});
}

#ifdef _WIN32
int FuseHighLevelOpsBase::static_getpath(const char* path,
                                         char* buf,
                                         size_t size,
                                         fuse_file_info* info)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call([=]()
                                          { return op->vgetpath(path, buf, size, info, ctx); },
                                          "getpath",
                                          __LINE__,
                                          {{"path", {path}},
                                           {"buf", {static_cast<const void*>(buf)}},
                                           {"size", {size}},
                                           {"info", {info}}});
}
#endif

int FuseHighLevelOpsBase::static_ioctl(const char* path,
                                       unsigned int cmd,
                                       void* arg,
                                       fuse_file_info* fi,
                                       unsigned int flags,
                                       void* data)
{
    auto ctx = fuse_get_context();
    auto op = static_cast<FuseHighLevelOpsBase*>(ctx->private_data);
    return trace::FuseTracer::traced_call(
        [=]() { return op->vioctl(path, cmd, arg, fi, flags, data, ctx); },
        "ioctl",
        __LINE__,
        {{"path", {path}},
         {"cmd", {cmd}},
         {"arg", {static_cast<const void*>(arg)}},
         {"fi", {fi}},
         {"flags", {flags}},
         {"data", {static_cast<const void*>(data)}}});
}

namespace
{
    void enable_if_capable(fuse_conn_info* info,
                           uint64_t cap,
                           absl::FunctionRef<void(uint64_t)> enable_cap)
    {
#if !defined(_WIN32) && defined(FUSE_MAKE_VERSION) && FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
        if ((info->capable_ext & cap) != 0 || (static_cast<uint64_t>(info->capable) & cap) != 0)
        {
            enable_cap(cap);
        }
#else
        if ((static_cast<uint64_t>(info->capable) & cap) != 0)
        {
            enable_cap(cap);
        }
#endif
    }
}    // namespace

#ifndef _WIN32
void FuseHighLevelOpsBase::configure_init(FuseHighLevelOpsBase* op,
                                          fuse_conn_info* conn,
                                          fuse_config* cfg,
                                          absl::FunctionRef<void(uint64_t)> enable_cap,
                                          absl::FunctionRef<void(uint64_t)> disable_cap)
{
    if (cfg != nullptr)
    {
        cfg->hard_remove = 1;
        // All FD-capable handlers (vgetattr, vtruncate, vchmod, vchown, vutimens, plus I/O
        // handlers) operate directly on open file and directory handles even when path == nullptr.
        cfg->nullpath_ok = 1;
        cfg->use_ino = op->use_ino() ? 1 : 0;
#if defined(FUSE_MAKE_VERSION) && FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
        // Read-only file descriptors never dirty encrypted state, so skip FLUSH on close.
        cfg->no_rofd_flush = 1;
#endif
        // Deliberately left disabled by default in fuse_config:
        // - kernel_cache / auto_cache: backing directories may be synced externally (Dropbox,
        //   Syncthing, rclone) without kernel invalidation notifications; users may opt in via
        //   --fuse-options.
        // - direct_io / parallel_direct_writes: direct_io disables the kernel page cache, and
        //   parallel_direct_writes yields no throughput gain because both Full and Lite serialize
        //   writes per file behind FileLockGuard / LockGuard<File>.
    }

#if defined(FUSE_MAKE_VERSION) && FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
    // securefs never inspects fuse_interrupted(), so avoid kernel FUSE_INTERRUPT tracking overhead.
    conn->no_interrupt = 1;
#endif

#ifdef FUSE_CAP_ASYNC_READ
    enable_if_capable(conn, FUSE_CAP_ASYNC_READ, enable_cap);
#endif
#ifdef FUSE_CAP_ATOMIC_O_TRUNC
    enable_if_capable(conn, FUSE_CAP_ATOMIC_O_TRUNC, enable_cap);
#endif
#ifdef FUSE_CAP_CACHE_SYMLINKS
    enable_if_capable(conn, FUSE_CAP_CACHE_SYMLINKS, enable_cap);
#endif
#ifdef FUSE_CAP_IOCTL_DIR
    enable_if_capable(conn, FUSE_CAP_IOCTL_DIR, enable_cap);
#endif
#ifdef FUSE_CAP_PARALLEL_DIROPS
    enable_if_capable(conn, FUSE_CAP_PARALLEL_DIROPS, enable_cap);
#endif
#ifdef __APPLE__
#ifdef FUSE_CAP_RENAME_EXCL
    enable_if_capable(conn, FUSE_CAP_RENAME_EXCL, enable_cap);
#endif
#ifdef FUSE_CAP_RENAME_SWAP
    enable_if_capable(conn, FUSE_CAP_RENAME_SWAP, enable_cap);
#endif
#endif
#ifdef FUSE_CAP_READDIRPLUS
    if (!op->supports_readdir_plus())
    {
        // libfuse3 enables FUSE_CAP_READDIRPLUS and FUSE_CAP_READDIRPLUS_AUTO by default whenever
        // readdir() is registered. Explicitly unset them for filesystems that do not populate
        // READDIRPLUS entries (Full format, padded Lite repos) so the kernel sends compact
        // FUSE_READDIR requests instead of FUSE_READDIRPLUS.
        disable_cap(FUSE_CAP_READDIRPLUS);
#ifdef FUSE_CAP_READDIRPLUS_AUTO
        disable_cap(FUSE_CAP_READDIRPLUS_AUTO);
#endif
    }
#endif

    // Deliberately declined FUSE 3 capabilities (do NOT enable by default):
    // - FUSE_CAP_WRITEBACK_CACHE: (1) requires exclusive ownership of backing storage,
    //   contradicting cloud-sync workflows; (2) causes hardlink data incoherence in high-level
    //   libfuse3 across independent lookups/remounts; (3) conflicts with Full store_time=true
    //   RegularFile::write() wall-clock mtime updates during async writeback; (4) defers write
    //   and read-modify-write verification errors (ENOSPC/EIO/LiteMessageVerificationException)
    //   out of write(2).
    // - FUSE_CAP_SPLICE_WRITE / FUSE_CAP_SPLICE_MOVE / FUSE_CAP_SPLICE_READ: all payload bytes
    //   must be AES-GCM encrypted/decrypted in userspace; zero-copy kernel pipe splicing cannot
    //   be used.
    // - FUSE_CAP_PASSTHROUGH: bypasses userspace encryption completely.
    // - FUSE_CAP_NO_OPEN_SUPPORT / FUSE_CAP_NO_OPENDIR_SUPPORT: both Full (FileTable refcounted
    //   handles) and Lite (File session-key streams and DirectoryImpl DIR*/SQLite) require
    //   stateful open/release lifecycles.
    // - FUSE_CAP_EXPLICIT_INVAL_DATA: external sync tools modify backing files without kernel
    //   invalidation notifications.
    // - FUSE_CAP_POSIX_LOCKS / FUSE_CAP_FLOCK_LOCKS: kernel VFS handles local locks directly;
    //   forwarding locks to backing files would conflict with internal FileStream::lock().
    // - FUSE_CAP_POSIX_ACL / FUSE_CAP_SECURITY_CTX / FUSE_CAP_ALLOW_IDMAP: ACLs and security
    //   contexts are not stored in Full .meta headers or Lite user.* xattrs.
    // - FUSE_CAP_HANDLE_KILLPRIV / FUSE_CAP_HANDLE_KILLPRIV_V2 / FUSE_CAP_DONT_MASK: unprivileged
    //   user filesystem; kernel-managed chmod/truncate privilege-bit clearing and umask are safer.
    // - FUSE_CAP_EXPORT_SUPPORT: high-level FUSE paths lack persistent inode->path reverse lookup
    //   (especially in Lite) required for NFS export.
    // - FUSE_CAP_DIRECT_IO_ALLOW_MMAP: direct_io is not enabled by default.
    // - FUSE_CAP_OVER_IO_URING / FUSE_CAP_IO_URING_BUFPOOL: experimental Linux 6.14+ / libfuse
    //   3.17+ transport; not unilaterally forced by filesystems and unavailable on macOS/FreeBSD.

    op->initialize(conn, enable_cap);
}
#else
void FuseHighLevelOpsBase::configure_init(FuseHighLevelOpsBase* op,
                                          fuse_conn_info* conn,
                                          absl::FunctionRef<void(uint64_t)> enable_cap)
{
#ifdef FUSE_CAP_ASYNC_READ
    enable_if_capable(conn, FUSE_CAP_ASYNC_READ, enable_cap);
#endif
#ifdef FUSE_CAP_ATOMIC_O_TRUNC
    enable_if_capable(conn, FUSE_CAP_ATOMIC_O_TRUNC, enable_cap);
#endif
#ifdef FUSE_CAP_BIG_WRITES
    enable_if_capable(conn, FUSE_CAP_BIG_WRITES, enable_cap);
#endif
#ifdef FUSE_CAP_CACHE_SYMLINKS
    enable_if_capable(conn, FUSE_CAP_CACHE_SYMLINKS, enable_cap);
#endif
#ifdef FUSE_CAP_IOCTL_DIR
    enable_if_capable(conn, FUSE_CAP_IOCTL_DIR, enable_cap);
#endif
    op->initialize(conn, enable_cap);
}
#endif

fuse_operations FuseHighLevelOpsBase::build_ops(const FuseHighLevelOpsBase* op)
{
    fuse_operations opt{};

#ifdef _WIN32
    opt.flag_nopath = true;
    opt.flag_nullpath_ok = true;

    opt.init = [](fuse_conn_info* info) -> void*
    {
        auto enable_cap = [info](uint64_t cap) { info->want |= static_cast<unsigned int>(cap); };
        auto op = static_cast<FuseHighLevelOpsBase*>(fuse_get_context()->private_data);
        try
        {
            configure_init(op, info, enable_cap);
            INFO_LOG("Fuse operations initialized");
            TRACE_LOG("Initalize with fuse op class %s", typeid(*op).name());
        }
        catch (const std::exception& e)
        {
            ERROR_LOG("Fuse init failed with exception: %s", e.what());
        }
        catch (...)
        {
            ERROR_LOG("Fuse init failed with unknown exception");
        }
        return op;
    };
#else
    opt.init = [](fuse_conn_info* info, fuse_config* cfg) -> void*
    {
        auto enable_cap = [info](uint64_t cap)
        {
#if defined(FUSE_MAKE_VERSION) && FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
            fuse_set_feature_flag(info, cap);
#else
            info->want |= static_cast<unsigned int>(cap);
#endif
        };
        auto disable_cap = [info](uint64_t cap)
        {
#if defined(FUSE_MAKE_VERSION) && FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
            fuse_unset_feature_flag(info, cap);
#else
            info->want &= ~static_cast<unsigned int>(cap);
#endif
        };
        auto op = static_cast<FuseHighLevelOpsBase*>(fuse_get_context()->private_data);
        try
        {
            configure_init(op, info, cfg, enable_cap, disable_cap);
            INFO_LOG("Fuse operations initialized");
            TRACE_LOG("Initalize with fuse op class %s", typeid(*op).name());
        }
        catch (const std::exception& e)
        {
            ERROR_LOG("Fuse init failed with exception: %s", e.what());
        }
        catch (...)
        {
            ERROR_LOG("Fuse init failed with unknown exception");
        }
        return op;
    };
#endif
    opt.destroy = [](void* data)
    {
        try
        {
            INFO_LOG("Fuse operations destroyed");
        }
        catch (...)
        {
        }
    };
    opt.statfs = op->has_statfs() ? &FuseHighLevelOpsBase::static_statfs : nullptr;
    opt.getattr = op->has_getattr() ? &FuseHighLevelOpsBase::static_getattr : nullptr;
#ifdef _WIN32
    opt.fgetattr = op->has_getattr() ? &FuseHighLevelOpsBase::static_fgetattr : nullptr;
#endif
    opt.opendir = op->has_opendir() ? &FuseHighLevelOpsBase::static_opendir : nullptr;
    opt.releasedir = op->has_releasedir() ? &FuseHighLevelOpsBase::static_releasedir : nullptr;
    opt.readdir = op->has_readdir() ? &FuseHighLevelOpsBase::static_readdir : nullptr;
    opt.create = op->has_create() ? &FuseHighLevelOpsBase::static_create : nullptr;
    opt.open = op->has_open() ? &FuseHighLevelOpsBase::static_open : nullptr;
    opt.release = op->has_release() ? &FuseHighLevelOpsBase::static_release : nullptr;
    opt.read = op->has_read() ? &FuseHighLevelOpsBase::static_read : nullptr;
    opt.write = op->has_write() ? &FuseHighLevelOpsBase::static_write : nullptr;
    opt.flush = op->has_flush() ? &FuseHighLevelOpsBase::static_flush : nullptr;
    opt.truncate = op->has_truncate() ? &FuseHighLevelOpsBase::static_truncate : nullptr;
#ifdef _WIN32
    opt.ftruncate = op->has_truncate() ? &FuseHighLevelOpsBase::static_ftruncate : nullptr;
#endif
    opt.unlink = op->has_unlink() ? &FuseHighLevelOpsBase::static_unlink : nullptr;
    opt.mkdir = op->has_mkdir() ? &FuseHighLevelOpsBase::static_mkdir : nullptr;
    opt.rmdir = op->has_rmdir() ? &FuseHighLevelOpsBase::static_rmdir : nullptr;
    opt.symlink = op->has_symlink() ? &FuseHighLevelOpsBase::static_symlink : nullptr;
    opt.readlink = op->has_readlink() ? &FuseHighLevelOpsBase::static_readlink : nullptr;
    opt.chmod = op->has_chmod() ? &FuseHighLevelOpsBase::static_chmod : nullptr;
    opt.chown = op->has_chown() ? &FuseHighLevelOpsBase::static_chown : nullptr;
    opt.link = op->has_link() ? &FuseHighLevelOpsBase::static_link : nullptr;
#ifdef _WIN32
    opt.getpath = op->has_getpath() ? &FuseHighLevelOpsBase::static_getpath : nullptr;
#endif
    opt.rename = op->has_rename() ? &FuseHighLevelOpsBase::static_rename : nullptr;
    opt.fsync = op->has_fsync() ? &FuseHighLevelOpsBase::static_fsync : nullptr;
    opt.fsyncdir = op->has_fsyncdir() ? &FuseHighLevelOpsBase::static_fsyncdir : nullptr;
    opt.utimens = op->has_utimens() ? &FuseHighLevelOpsBase::static_utimens : nullptr;
    opt.listxattr = op->has_listxattr() ? &FuseHighLevelOpsBase::static_listxattr : nullptr;
    opt.getxattr = op->has_getxattr()
        ? static_cast<decltype(opt.getxattr)>(&FuseHighLevelOpsBase::static_getxattr)
        : nullptr;
    opt.setxattr = op->has_setxattr()
        ? static_cast<decltype(opt.setxattr)>(&FuseHighLevelOpsBase::static_setxattr)
        : nullptr;
    opt.removexattr = op->has_removexattr() ? &FuseHighLevelOpsBase::static_removexattr : nullptr;
    opt.ioctl = op->has_ioctl()
        ? static_cast<decltype(opt.ioctl)>(&FuseHighLevelOpsBase::static_ioctl)
        : nullptr;

    // Deliberately unimplemented FUSE 3 callbacks (left nullptr):
    // - read_buf / write_buf: all payload data must be encrypted/decrypted in userspace; kernel
    //   pipe splicing cannot be used.
    // - lock / flock: kernel VFS handles local locks; forwarding would conflict with securefs's
    //   internal FileStream::lock().
    // - copy_file_range: per-file unique keys and per-block offset-bound IV/AAD prevent block-level
    //   ciphertext copy/reflink; kernel read+write fallback is equivalent.
    // - lseek (SEEK_HOLE/SEEK_DATA): headers, random padding, and per-block IV/MAC prevent direct
    //   backing-offset hole mapping; default data-only semantics are always safe.
    // - fallocate: raw backing-file preallocation/hole-punching would desynchronize ciphertext,
    //   padding, and .meta AEAD sizes.
    // - poll (pipes/sockets only), bmap / syncfs (fuseblk only), access (kernel handles via
    //   getattr), mknod (special devices unsupported), statx (getattr covers all tracked fields;
    //   Linux / libfuse >= 3.17 only).

    return opt;
}

// DelegateFuseHighLevelOps implementation
DelegateFuseHighLevelOps::DelegateFuseHighLevelOps(std::shared_ptr<FuseHighLevelOpsBase> delegate)
    : delegate_(std::move(delegate))
{
}

bool DelegateFuseHighLevelOps::allow_sensitive_logging() const
{
    return delegate_->allow_sensitive_logging();
}

bool DelegateFuseHighLevelOps::use_ino() const { return delegate_->use_ino(); }
bool DelegateFuseHighLevelOps::supports_readdir_plus() const
{
    return delegate_->supports_readdir_plus();
}

void DelegateFuseHighLevelOps::initialize(fuse_conn_info* info,
                                          absl::FunctionRef<void(uint64_t)> enable_cap)
{
    delegate_->initialize(info, enable_cap);
}

bool DelegateFuseHighLevelOps::has_statfs() const { return delegate_->has_statfs(); }
int DelegateFuseHighLevelOps::vstatfs(const char* path, fuse_statvfs* buf, const fuse_context* ctx)
{
    return delegate_->vstatfs(path, buf, ctx);
}

bool DelegateFuseHighLevelOps::has_getattr() const { return delegate_->has_getattr(); }
int DelegateFuseHighLevelOps::vgetattr(const char* path,
                                       fuse_stat* st,
                                       fuse_file_info* info,
                                       const fuse_context* ctx)
{
    return delegate_->vgetattr(path, st, info, ctx);
}

bool DelegateFuseHighLevelOps::has_opendir() const { return delegate_->has_opendir(); }
int DelegateFuseHighLevelOps::vopendir(const char* path,
                                       fuse_file_info* info,
                                       const fuse_context* ctx)
{
    return delegate_->vopendir(path, info, ctx);
}

bool DelegateFuseHighLevelOps::has_releasedir() const { return delegate_->has_releasedir(); }
int DelegateFuseHighLevelOps::vreleasedir(const char* path,
                                          fuse_file_info* info,
                                          const fuse_context* ctx)
{
    return delegate_->vreleasedir(path, info, ctx);
}

bool DelegateFuseHighLevelOps::has_readdir() const { return delegate_->has_readdir(); }
int DelegateFuseHighLevelOps::vreaddir(const char* path,
                                       DirFiller filler,
                                       fuse_off_t off,
                                       fuse_file_info* info,
                                       ReaddirFlags flags,
                                       const fuse_context* ctx)
{
    return delegate_->vreaddir(path, filler, off, info, flags, ctx);
}

bool DelegateFuseHighLevelOps::has_create() const { return delegate_->has_create(); }
int DelegateFuseHighLevelOps::vcreate(const char* path,
                                      fuse_mode_t mode,
                                      fuse_file_info* info,
                                      const fuse_context* ctx)
{
    return delegate_->vcreate(path, mode, info, ctx);
}

bool DelegateFuseHighLevelOps::has_open() const { return delegate_->has_open(); }
int DelegateFuseHighLevelOps::vopen(const char* path, fuse_file_info* info, const fuse_context* ctx)
{
    return delegate_->vopen(path, info, ctx);
}

bool DelegateFuseHighLevelOps::has_release() const { return delegate_->has_release(); }
int DelegateFuseHighLevelOps::vrelease(const char* path,
                                       fuse_file_info* info,
                                       const fuse_context* ctx)
{
    return delegate_->vrelease(path, info, ctx);
}

bool DelegateFuseHighLevelOps::has_read() const { return delegate_->has_read(); }
int DelegateFuseHighLevelOps::vread(const char* path,
                                    char* buf,
                                    size_t size,
                                    fuse_off_t offset,
                                    fuse_file_info* info,
                                    const fuse_context* ctx)
{
    return delegate_->vread(path, buf, size, offset, info, ctx);
}

bool DelegateFuseHighLevelOps::has_write() const { return delegate_->has_write(); }
int DelegateFuseHighLevelOps::vwrite(const char* path,
                                     const char* buf,
                                     size_t size,
                                     fuse_off_t offset,
                                     fuse_file_info* info,
                                     const fuse_context* ctx)
{
    return delegate_->vwrite(path, buf, size, offset, info, ctx);
}

bool DelegateFuseHighLevelOps::has_flush() const { return delegate_->has_flush(); }
int DelegateFuseHighLevelOps::vflush(const char* path,
                                     fuse_file_info* info,
                                     const fuse_context* ctx)
{
    return delegate_->vflush(path, info, ctx);
}

bool DelegateFuseHighLevelOps::has_unlink() const { return delegate_->has_unlink(); }
int DelegateFuseHighLevelOps::vunlink(const char* path, const fuse_context* ctx)
{
    return delegate_->vunlink(path, ctx);
}

bool DelegateFuseHighLevelOps::has_mkdir() const { return delegate_->has_mkdir(); }
int DelegateFuseHighLevelOps::vmkdir(const char* path, fuse_mode_t mode, const fuse_context* ctx)
{
    return delegate_->vmkdir(path, mode, ctx);
}

bool DelegateFuseHighLevelOps::has_rmdir() const { return delegate_->has_rmdir(); }
int DelegateFuseHighLevelOps::vrmdir(const char* path, const fuse_context* ctx)
{
    return delegate_->vrmdir(path, ctx);
}

bool DelegateFuseHighLevelOps::has_chmod() const { return delegate_->has_chmod(); }
int DelegateFuseHighLevelOps::vchmod(const char* path,
                                     fuse_mode_t mode,
                                     fuse_file_info* info,
                                     const fuse_context* ctx)
{
    return delegate_->vchmod(path, mode, info, ctx);
}

bool DelegateFuseHighLevelOps::has_chown() const { return delegate_->has_chown(); }
int DelegateFuseHighLevelOps::vchown(
    const char* path, fuse_uid_t uid, fuse_gid_t gid, fuse_file_info* info, const fuse_context* ctx)
{
    return delegate_->vchown(path, uid, gid, info, ctx);
}

bool DelegateFuseHighLevelOps::has_symlink() const { return delegate_->has_symlink(); }
int DelegateFuseHighLevelOps::vsymlink(const char* to, const char* from, const fuse_context* ctx)
{
    return delegate_->vsymlink(to, from, ctx);
}

bool DelegateFuseHighLevelOps::has_link() const { return delegate_->has_link(); }
int DelegateFuseHighLevelOps::vlink(const char* src, const char* dest, const fuse_context* ctx)
{
    return delegate_->vlink(src, dest, ctx);
}

bool DelegateFuseHighLevelOps::has_readlink() const { return delegate_->has_readlink(); }
int DelegateFuseHighLevelOps::vreadlink(const char* path,
                                        char* buf,
                                        size_t size,
                                        const fuse_context* ctx)
{
    return delegate_->vreadlink(path, buf, size, ctx);
}

bool DelegateFuseHighLevelOps::has_rename() const { return delegate_->has_rename(); }
int DelegateFuseHighLevelOps::vrename(const char* from,
                                      const char* to,
                                      RenameFlags flags,
                                      const fuse_context* ctx)
{
    return delegate_->vrename(from, to, flags, ctx);
}

bool DelegateFuseHighLevelOps::has_fsync() const { return delegate_->has_fsync(); }
int DelegateFuseHighLevelOps::vfsync(const char* path,
                                     int datasync,
                                     fuse_file_info* info,
                                     const fuse_context* ctx)
{
    return delegate_->vfsync(path, datasync, info, ctx);
}

bool DelegateFuseHighLevelOps::has_fsyncdir() const { return delegate_->has_fsyncdir(); }
int DelegateFuseHighLevelOps::vfsyncdir(const char* path,
                                        int datasync,
                                        fuse_file_info* info,
                                        const fuse_context* ctx)
{
    return delegate_->vfsyncdir(path, datasync, info, ctx);
}

bool DelegateFuseHighLevelOps::has_truncate() const { return delegate_->has_truncate(); }
int DelegateFuseHighLevelOps::vtruncate(const char* path,
                                        fuse_off_t len,
                                        fuse_file_info* info,
                                        const fuse_context* ctx)
{
    return delegate_->vtruncate(path, len, info, ctx);
}

bool DelegateFuseHighLevelOps::has_utimens() const { return delegate_->has_utimens(); }
int DelegateFuseHighLevelOps::vutimens(const char* path,
                                       const fuse_timespec* ts,
                                       fuse_file_info* info,
                                       const fuse_context* ctx)
{
    return delegate_->vutimens(path, ts, info, ctx);
}

bool DelegateFuseHighLevelOps::has_listxattr() const { return delegate_->has_listxattr(); }
int DelegateFuseHighLevelOps::vlistxattr(const char* path,
                                         char* list,
                                         size_t size,
                                         const fuse_context* ctx)
{
    return delegate_->vlistxattr(path, list, size, ctx);
}

bool DelegateFuseHighLevelOps::has_getxattr() const { return delegate_->has_getxattr(); }
int DelegateFuseHighLevelOps::vgetxattr(const char* path,
                                        const char* name,
                                        char* value,
                                        size_t size,
                                        uint32_t position,
                                        const fuse_context* ctx)
{
    return delegate_->vgetxattr(path, name, value, size, position, ctx);
}

bool DelegateFuseHighLevelOps::has_setxattr() const { return delegate_->has_setxattr(); }
int DelegateFuseHighLevelOps::vsetxattr(const char* path,
                                        const char* name,
                                        const char* value,
                                        size_t size,
                                        int flags,
                                        uint32_t position,
                                        const fuse_context* ctx)
{
    return delegate_->vsetxattr(path, name, value, size, flags, position, ctx);
}

bool DelegateFuseHighLevelOps::has_removexattr() const { return delegate_->has_removexattr(); }
int DelegateFuseHighLevelOps::vremovexattr(const char* path,
                                           const char* name,
                                           const fuse_context* ctx)
{
    return delegate_->vremovexattr(path, name, ctx);
}

bool DelegateFuseHighLevelOps::has_getpath() const { return delegate_->has_getpath(); }
int DelegateFuseHighLevelOps::vgetpath(
    const char* path, char* buf, size_t size, fuse_file_info* info, const fuse_context* ctx)
{
    return delegate_->vgetpath(path, buf, size, info, ctx);
}

bool DelegateFuseHighLevelOps::has_ioctl() const { return delegate_->has_ioctl(); }

int DelegateFuseHighLevelOps::vioctl(const char* path,
                                     unsigned int cmd,
                                     void* arg,
                                     struct fuse_file_info* fi,
                                     unsigned int flags,
                                     void* data,
                                     const fuse_context* ctx)
{
    return delegate_->vioctl(path, cmd, arg, fi, flags, data, ctx);
}

// AllowSensitiveLoggingFuseHighLevelOps implementation
AllowSensitiveLoggingFuseHighLevelOps::AllowSensitiveLoggingFuseHighLevelOps(
    std::shared_ptr<FuseHighLevelOpsBase> delegate)
    : DelegateFuseHighLevelOps(std::move(delegate))
{
}

bool AllowSensitiveLoggingFuseHighLevelOps::allow_sensitive_logging() const { return true; }

class SpecialIoctlFuseHighLevelOps : public DelegateFuseHighLevelOps
{
public:
    SpecialIoctlFuseHighLevelOps(std::shared_ptr<FuseHighLevelOpsBase> delegate,
                                 std::function<void()> on_shutdown)
        : DelegateFuseHighLevelOps(std::move(delegate)), on_shutdown_(std::move(on_shutdown))
    {
    }

    int vioctl(const char* path,
               unsigned int cmd,
               void* arg,
               struct fuse_file_info* fi,
               unsigned int flags,
               void* data,
               const fuse_context* ctx) override
    {
        if (cmd == OSService::get_cmd_for_query_ioctl())
        {
#ifdef _IOC_SIZE
            if (_IOC_SIZE(cmd) != sizeof(unsigned))
            {
                throw_runtime_error("Invalid coding for ioctl!!! A programming error!!!");
            }
#endif
            if (!data)
            {
                return -EFAULT;
            }
            const unsigned magic = OSService::get_magic_for_mounted_status();
            std::memcpy(data, &magic, sizeof(magic));
            TRACE_LOG("Received request for magic status");
            return 0;
        }
        else if (cmd == OSService::get_cmd_for_trigger_unmount_ioctl())
        {
            TRACE_LOG("Received request for clean exit");
            on_shutdown_();
            return 0;
        }
        int delegate_result
            = DelegateFuseHighLevelOps::vioctl(path, cmd, arg, fi, flags, data, ctx);
        return delegate_result == -ENOSYS ? -ENOTSUP : delegate_result;
    }

    bool has_ioctl() const override { return true; }

private:
    std::function<void()> on_shutdown_;
};

class SpecialFiledFuseHighLevelOps : public DelegateFuseHighLevelOps
{
public:
    // The special file name is 60 of U+100000.
    // It is longer than most file names, and it is a private use character. So no sane program
    // should use it.
    static constexpr std::string_view kSpecialFileName
        = "\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80"
          "\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80"
          "\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80"
          "\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80"
          "\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80"
          "\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80"
          "\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80"
          "\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80"
          "\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80"
          "\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80"
          "\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80\xf4\x80\x80\x80";

public:
    SpecialFiledFuseHighLevelOps(std::shared_ptr<FuseHighLevelOpsBase> delegate,
                                 std::function<void()> on_shutdown)
        : DelegateFuseHighLevelOps(std::move(delegate)), on_shutdown_(std::move(on_shutdown))
    {
    }

    int vgetattr(const char* path,
                 fuse_stat* st,
                 fuse_file_info* info,
                 const fuse_context* ctx) override;

    int vrmdir(const char* path, const fuse_context* ctx) override;

    bool has_getattr() const override { return true; }
    bool has_rmdir() const override { return true; }

private:
    std::function<void()> on_shutdown_;
};

int SpecialFiledFuseHighLevelOps::vgetattr(const char* path,
                                           fuse_stat* st,
                                           fuse_file_info* info,
                                           const fuse_context* ctx)
{
    if (info == nullptr && path && path[0] == '/' && path + 1 == kSpecialFileName)
    {
        memset(st, 0, sizeof(*st));
        st->st_mode = S_IFDIR | 0777;
        st->st_nlink = 2;
        st->st_uid = ctx->uid;
        st->st_gid = ctx->gid;
        return 0;
    }
    return DelegateFuseHighLevelOps::vgetattr(path, st, info, ctx);
}

int SpecialFiledFuseHighLevelOps::vrmdir(const char* path, const fuse_context* ctx)
{
    if (path && path[0] == '/' && path + 1 == kSpecialFileName)
    {
        on_shutdown_();
        return 0;
    }
    return DelegateFuseHighLevelOps::vrmdir(path, ctx);
}

std::shared_ptr<FuseHighLevelOpsBase>
wrap_as_unmountable_fuse(std::shared_ptr<FuseHighLevelOpsBase> ops,
                         std::optional<bool> use_fuse_t,
                         std::function<void()> on_shutdown)
{
    auto resolved_shutdown
        = on_shutdown ? std::move(on_shutdown) : std::function<void()>(clean_exit_fuse_from_worker);
    const bool resolved_fuse_t = use_fuse_t.has_value() ? *use_fuse_t : is_fuse_t();
    if (resolved_fuse_t)
    {
        return std::make_shared<SpecialFiledFuseHighLevelOps>(std::move(ops),
                                                              std::move(resolved_shutdown));
    }
    return std::make_shared<SpecialIoctlFuseHighLevelOps>(std::move(ops),
                                                          std::move(resolved_shutdown));
}

std::string_view special_unmount_file_name() noexcept
{
    return SpecialFiledFuseHighLevelOps::kSpecialFileName;
}

bool is_mounted_by_fuse(std::string_view path)
{
    try
    {
        if (is_fuse_t())
        {
            fuse_stat st{};
            OSService(std::string(path))
                .stat(std::string(SpecialFiledFuseHighLevelOps::kSpecialFileName), &st);
            return (st.st_mode & S_IFMT) == S_IFDIR;
        }
        return OSService(std::string(path)).query_if_mounted_by_ioctl();
    }
    catch (const ExceptionBase&)
    {
        return false;
    }
}
void trigger_unmount_by_fuse(std::string_view path)
{
    if (is_fuse_t())
    {
        OSService(std::string(path))
            .remove_directory_nothrow(std::string(SpecialFiledFuseHighLevelOps::kSpecialFileName));
    }
    else
    {
        OSService(std::string(path)).trigger_unmount_by_ioctl();
    }
}

}    // namespace securefs
