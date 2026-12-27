#include "full_format.h"
#include "exceptions.h"
#include "files.h"
#include "lock_guard.h"
#include "logger.h"
#include "myutils.h"
#include "platform.h"

#include <absl/container/inlined_vector.h>
#include <absl/strings/numbers.h>
#include <absl/strings/str_cat.h>
#include <absl/strings/str_split.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#if __has_include(<sys/xattr.h>)
#include <sys/xattr.h>
#endif

namespace securefs::full_format
{
void FuseHighLevelOps::initialize(struct fuse_conn_info* conn,
                                  absl::FunctionRef<void(uint64_t)> enable_cap)
{
    (void)conn;
    (void)enable_cap;
    // Full format deliberately does NOT enable FUSE_CAP_READDIRPLUS / FUSE_CAP_READDIRPLUS_AUTO:
    // directory B-tree entries only store (name, id, type), so populating full stat attributes
    // during readdir would require opening and decrypting N separate .meta headers upfront,
    // slowing down ls/find workloads that do not inspect every entry's metadata.
    if (!case_insensitive_)
    {
        return;
    }
#ifdef FUSE_CAP_CASE_INSENSITIVE
    if ((static_cast<uint64_t>(conn->capable) & FUSE_CAP_CASE_INSENSITIVE) != 0)
    {
        enable_cap(FUSE_CAP_CASE_INSENSITIVE);
    }
#endif
}
int FuseHighLevelOps::vstatfs(const char* path, fuse_statvfs* buf, const fuse_context* ctx)
{
    root_->statfs(buf);
    return 0;
};
int FuseHighLevelOps::vgetattr(const char* path,
                               fuse_stat* st,
                               fuse_file_info* info,
                               const fuse_context* ctx)
{
    if (info != nullptr)
    {
        auto fp = get_file(info);
        FileLockGuard lg(*fp);
        fp->stat(st);
        postprocess_stat(st);
        return 0;
    }
    if (!path)
    {
        return -EINVAL;
    }
    auto opened = open_all(path);
    if (!opened)
    {
        return -ENOENT;
    }
    FileLockGuard lg(**opened);
    (**opened).stat(st);
    postprocess_stat(st);
    return 0;
};
int FuseHighLevelOps::vopendir(const char* path, fuse_file_info* info, const fuse_context* ctx)
{
    auto opened = open_all(path, true);
    if (!opened)
    {
        return -ENOENT;
    }
    if ((**opened).type() != Directory::class_type())
    {
        return -ENOTDIR;
    }
    set_file(info, opened->release());
    return 0;
};
int FuseHighLevelOps::vreleasedir(const char* path, fuse_file_info* info, const fuse_context* ctx)
{
    auto fp = get_file(info);
    if (fp->type() != Directory::class_type())
    {
        return -ENOTDIR;
    }
    FilePtrHolder holder(fp, FileTableCloser(ft_.get()));
    // Let destructor does its job.
    return 0;
};
int FuseHighLevelOps::vreaddir(const char* path,
                               DirFiller filler,
                               fuse_off_t off,
                               fuse_file_info* info,
                               ReaddirFlags flags,
                               const fuse_context* ctx)
{
    // Full format does not enable READDIRPLUS (directory entries only hold (name, id, type)),
    // so every entry emits FillDirFlags::kNone and defers full metadata to vgetattr.
    (void)flags;
    auto fp = get_file(info);
    if (fp->type() != Directory::class_type())
    {
        return -ENOTDIR;
    }
    fuse_stat st{};
    FileLockGuard lg(*fp);

    st.st_ino = to_inode_number(fp->get_id());
    st.st_mode = S_IFDIR;
    filler(".", &st, 0, FillDirFlags::kNone);

    st.st_ino = to_inode_number(fp->get_parent_id());
    filler("..", &st, 0, FillDirFlags::kNone);

    fp->cast_as<Directory>()->iterate_over_entries(
        [&](const std::string& name, const id_type& id, int type)
        {
            st.st_mode = FileBase::mode_for_type(type);
            st.st_ino = to_inode_number(id);
            int rc = std::abs(filler(name.c_str(), &st, 0, FillDirFlags::kNone));
            if (rc != 0)
            {
                VERBOSE_LOG("Filling directory buffer failed: %s",
                            OSService::stringify_system_error(rc));
                throwVFSException(rc);
            }
        });
    return 0;
};
int FuseHighLevelOps::vcreate(const char* path,
                              fuse_mode_t mode,
                              fuse_file_info* info,
                              const fuse_context* ctx)
{
    auto holder = create(path, mode, RegularFile::class_type(), ctx->uid, ctx->gid);
    set_file(info, holder.release());
    return 0;
};
int FuseHighLevelOps::vopen(const char* path, fuse_file_info* info, const fuse_context* ctx)
{
    auto opened = open_all(path, true);
    if (!opened)
    {
        return -ENOENT;
    }
    if (info->flags & O_TRUNC)
    {
        FileLockGuard lg(**opened);
        (**opened).cast_as<RegularFile>()->truncate(0);
    }
    set_file(info, opened->release());
    return 0;
};
int FuseHighLevelOps::vrelease(const char* path, fuse_file_info* info, const fuse_context* ctx)
{
    auto fp = get_file(info);
    if (fp->type() != RegularFile::class_type())
    {
        return -EINVAL;
    }
    FilePtrHolder holder(fp, FileTableCloser(ft_.get()));
    // Let destructor does its job.
    return 0;
};
int FuseHighLevelOps::vread(const char* path,
                            char* buf,
                            size_t size,
                            fuse_off_t offset,
                            fuse_file_info* info,
                            const fuse_context* ctx)
{
    if (offset < 0)
    {
        return -EINVAL;
    }
    auto fp = get_file(info);
    FileLockGuard lg(*fp);
    return static_cast<int>(
        fp->cast_as<RegularFile>()->read(buf, static_cast<offset_type>(offset), size));
};
int FuseHighLevelOps::vwrite(const char* path,
                             const char* buf,
                             size_t size,
                             fuse_off_t offset,
                             fuse_file_info* info,
                             const fuse_context* ctx)
{
    if (offset < 0)
    {
        return -EINVAL;
    }
    auto fp = get_file(info);
    FileLockGuard lg(*fp);
    fp->cast_as<RegularFile>()->write(buf, static_cast<offset_type>(offset), size);
    return static_cast<int>(size);
};
int FuseHighLevelOps::vflush(const char* path, fuse_file_info* info, const fuse_context* ctx)
{
    auto fp = get_file(info);
    FileLockGuard lg(*fp);
    fp->flush();
    return 0;
};
int FuseHighLevelOps::vunlink(const char* path, const fuse_context* ctx)
{
    auto [dirholder, last_component] = open_base(path);
    id_type id;
    int type;

    {
        FileLockGuard lg(*dirholder);
        if (!dirholder->cast_as<Directory>()->get_entry(last_component, id, type))
        {
            return -ENOENT;
        }
        if (type == Directory::class_type())
        {
            return -EISDIR;
        }
        dirholder->cast_as<Directory>()->remove_entry(last_component, id, type);
    }

    auto fp = ft_->open_as(id, type);
    FileLockGuard lg(*fp);
    fp->unlink();
    return 0;
};
int FuseHighLevelOps::vmkdir(const char* path, fuse_mode_t mode, const fuse_context* ctx)
{
    create(path, mode, Directory::class_type(), ctx->uid, ctx->gid);
    return 0;
};
int FuseHighLevelOps::vrmdir(const char* path, const fuse_context* ctx)
{
    auto [dirholder, last_component] = open_base(path);
    id_type id;
    int type;

    {
        FileLockGuard lg(*dirholder);
        if (!dirholder->cast_as<Directory>()->get_entry(last_component, id, type))
        {
            return -ENOENT;
        }
        if (type != Directory::class_type())
        {
            return -ENOTDIR;
        }
    }

    // remove_entry() itself is atomic, but libfuse's high-level fuse_lib_rmdir does not pre-check
    // emptiness (preceding getattr calls are only kernel FUSE_LOOKUP). Removing the entry before
    // verifying type == Directory and fp->empty() would permanently orphan non-empty subtrees or
    // regular files on error. DoubleFileLockGuard locks both objects in canonical address order to
    // avoid deadlock while keeping the re-check, empty check, remove_entry, and unlink atomic.
    auto fp = ft_->open_as(id, type);
    DoubleFileLockGuard lg(*dirholder, *fp);
    id_type id2;
    int type2;
    if (!dirholder->cast_as<Directory>()->get_entry(last_component, id2, type2) || id2 != id
        || type2 != type)
    {
        return -ENOENT;
    }
    if (!fp->cast_as<Directory>()->empty())
    {
        return -ENOTEMPTY;
    }
    dirholder->cast_as<Directory>()->remove_entry(last_component, id, type);
    fp->unlink();
    return 0;
};
int FuseHighLevelOps::vchmod(const char* path,
                             fuse_mode_t mode,
                             fuse_file_info* info,
                             const fuse_context* ctx)
{
    auto apply_chmod = [mode](FileBase& file)
    {
        FileLockGuard fg(file);
        file.set_mode((file.get_mode() & ~0777u) | (mode & 0777u));
    };
    if (info != nullptr)
    {
        apply_chmod(*get_file(info));
        return 0;
    }
    if (!path)
    {
        return -EINVAL;
    }
    auto opened = open_all(path);
    if (!opened)
    {
        return -ENOENT;
    }
    apply_chmod(**opened);
    return 0;
};
int FuseHighLevelOps::vchown(
    const char* path, fuse_uid_t uid, fuse_gid_t gid, fuse_file_info* info, const fuse_context* ctx)
{
    auto apply_chown = [uid, gid](FileBase& file)
    {
        FileLockGuard fg(file);
        if (uid != static_cast<fuse_uid_t>(-1))
            file.set_uid(uid);
        if (gid != static_cast<fuse_gid_t>(-1))
            file.set_gid(gid);
    };
    if (info != nullptr)
    {
        apply_chown(*get_file(info));
        return 0;
    }
    if (!path)
    {
        return -EINVAL;
    }
    auto opened = open_all(path);
    if (!opened)
    {
        return -ENOENT;
    }
    apply_chown(**opened);
    return 0;
};
int FuseHighLevelOps::vsymlink(const char* to, const char* from, const fuse_context* ctx)
{
    if (is_windows() && to && to[0] == '/')
    {
        ERROR_LOG("Symlink target %s is absolute and therefore not supported", to);
        return -EINVAL;
    }
    auto holder = create(from, 0644, Symlink::class_type(), ctx->uid, ctx->gid);
    FileLockGuard fg(*holder);
    holder->cast_as<Symlink>()->set(to);
    return 0;
};
int FuseHighLevelOps::vlink(const char* src, const char* dest, const fuse_context* ctx)
{
    auto opened = open_all(src, true);
    if (!opened)
    {
        return -ENOENT;
    }
    auto [base_dir, last_component] = open_base(dest);
    DoubleFileLockGuard lg(*base_dir, **opened);
    if (base_dir->cast_as<Directory>()->add_entry(
            last_component, (**opened).get_id(), (**opened).get_real_type()))
    {
        (**opened).set_nlink((**opened).get_nlink() + 1);
        return 0;
    }
    return -EEXIST;
};
int FuseHighLevelOps::vreadlink(const char* path, char* buf, size_t size, const fuse_context* ctx)
{
    if (!buf || !size)
    {
        return -EFAULT;
    }
    if (path && strcmp(path, "/") == 0)
    {
        return -EISDIR;
    }
    auto opened = open_all(path);
    if (!opened)
    {
        return -ENOENT;
    }
    FileLockGuard fg(**opened);
    auto destination = (**opened).cast_as<Symlink>()->get();
    memset(buf, 0, size);
    memcpy(buf, destination.data(), std::min(destination.size(), size - 1));
    return 0;
};
int FuseHighLevelOps::vrename(const char* from,
                              const char* to,
                              RenameFlags flags,
                              const fuse_context* ctx)
{
    if (flags != RenameFlags::kNone && flags != RenameFlags::kNoReplace
        && flags != RenameFlags::kExchange)
    {
        return -EINVAL;
    }

    auto parent_dir_prefix = [](std::string_view path) noexcept -> std::string_view
    {
        while (path.size() > 1 && path.back() == '/')
        {
            path.remove_suffix(1);
        }
        const size_t slash = path.rfind('/');
        if (slash == std::string_view::npos)
        {
            return {};
        }
        return path.substr(0, slash);
    };

    // Serialize cross-directory renames before opening parent directories (strict lock order:
    // cross_dir_rename_mu_ -> FileTable shard mutexes -> FileBase::m_lock) so concurrent opposite
    // directory moves (e.g. "/a" -> "/b/x" vs "/b" -> "/a/y") cannot race ancestor checks and
    // create a disconnected directory cycle. Same-directory renames bypass this mutex.
    std::optional<LockGuard<absl::Mutex>> cross_dir_lock;
    if (parent_dir_prefix(from) != parent_dir_prefix(to))
    {
        cross_dir_lock.emplace(cross_dir_rename_mu_);
    }

    std::vector<id_type> ancestors_from;
    std::vector<id_type> ancestors_to;
    auto [base_from, last_from] = open_base(from, &ancestors_from);
    auto [base_to, last_to] = open_base(to, &ancestors_to);
    if (!cross_dir_lock.has_value() && base_from.get() != base_to.get())
    {
        // Parent prefixes matched textually (e.g. via symlinks or ".."), yet resolved to distinct
        // directories. Release handles before acquiring cross_dir_rename_mu_ to preserve lock
        // order, then re-open with fresh ancestor chains.
        base_from.reset();
        base_to.reset();
        cross_dir_lock.emplace(cross_dir_rename_mu_);
        auto res_from = open_base(from, &ancestors_from);
        auto res_to = open_base(to, &ancestors_to);
        base_from = std::move(res_from.file);
        last_from = res_from.last_component;
        base_to = std::move(res_to.file);
        last_to = res_to.last_component;
    }
    if (last_from.empty() || last_to.empty())
    {
        return -EBUSY;
    }
    if (last_from.size() > Directory::MAX_FILENAME_LENGTH
        || last_to.size() > Directory::MAX_FILENAME_LENGTH)
    {
        return -ENAMETOOLONG;
    }

    auto contains_id = [](const std::vector<id_type>& ids, const id_type& needle)
    { return std::find(ids.begin(), ids.end(), needle) != ids.end(); };

    auto update_dir_parent_id = [this](const id_type& dir_id, const id_type& new_parent_id)
    {
        try
        {
            auto dir = ft_->open_as(dir_id, Directory::class_type());
            dir->set_parent_id(new_parent_id);
        }
        catch (const ExceptionBase& e)
        {
            if (e.error_number() != ENOENT)
            {
                throw;
            }
        }
    };

    if (flags == RenameFlags::kNoReplace)
    {
        id_type from_id, to_id;
        int from_type, to_type;
        {
            DoubleFileLockGuard lg(*base_from, *base_to);
            auto from_stored
                = base_from->cast_as<Directory>()->get_entry(last_from, from_id, from_type);
            if (!from_stored.has_value())
            {
                return -ENOENT;
            }
            if (base_to->cast_as<Directory>()->get_entry(last_to, to_id, to_type).has_value())
            {
                return -EEXIST;
            }
            if (base_from.get() != base_to.get() && from_type == Directory::class_type()
                && contains_id(ancestors_to, from_id))
            {
                return -EINVAL;
            }
            base_from->cast_as<Directory>()->remove_entry(last_from, from_id, from_type);
            base_to->cast_as<Directory>()->add_entry(last_to, from_id, from_type);
        }
        if (base_from.get() != base_to.get() && from_type == Directory::class_type())
        {
            update_dir_parent_id(from_id, base_to->get_id());
        }
        return 0;
    }

    if (flags == RenameFlags::kExchange)
    {
        id_type from_id, to_id;
        int from_type, to_type;
        {
            DoubleFileLockGuard lg(*base_from, *base_to);
            auto from_stored
                = base_from->cast_as<Directory>()->get_entry(last_from, from_id, from_type);
            if (!from_stored.has_value())
            {
                return -ENOENT;
            }
            std::string from_name(*from_stored);
            auto to_stored = base_to->cast_as<Directory>()->get_entry(last_to, to_id, to_type);
            if (!to_stored.has_value())
            {
                return -ENOENT;
            }
            std::string to_name(*to_stored);
            if (from_id == to_id)
            {
                // Same entry (including case-insensitive "/Foo" <-> "/foo") or two hardlinks to
                // the same inode: atomic no-op preserving both entries intact.
                return 0;
            }
            if (base_from.get() != base_to.get())
            {
                if (from_type == Directory::class_type() && contains_id(ancestors_to, from_id))
                {
                    return -EINVAL;
                }
                if (to_type == Directory::class_type() && contains_id(ancestors_from, to_id))
                {
                    return -EINVAL;
                }
            }
            base_from->cast_as<Directory>()->remove_entry(from_name, from_id, from_type);
            base_to->cast_as<Directory>()->remove_entry(to_name, to_id, to_type);
            base_from->cast_as<Directory>()->add_entry(from_name, to_id, to_type);
            base_to->cast_as<Directory>()->add_entry(to_name, from_id, from_type);
        }
        if (base_from.get() != base_to.get())
        {
            if (from_type == Directory::class_type())
            {
                update_dir_parent_id(from_id, base_to->get_id());
            }
            if (to_type == Directory::class_type())
            {
                update_dir_parent_id(to_id, base_from->get_id());
            }
        }
        return 0;
    }

    for (;;)
    {
        id_type from_id, to_id;
        int from_type, to_type;
        bool need_open_target_dir = false;
        bool moved_without_overwrite = false;

        {
            DoubleFileLockGuard lg(*base_from, *base_to);

            auto from_stored
                = base_from->cast_as<Directory>()->get_entry(last_from, from_id, from_type);
            if (!from_stored.has_value())
            {
                return -ENOENT;
            }
            if (base_from.get() == base_to.get() && last_from == last_to)
            {
                return 0;
            }
            std::string from_name(*from_stored);
            auto to_stored = base_to->cast_as<Directory>()->get_entry(last_to, to_id, to_type);
            if (!to_stored.has_value())
            {
                if (base_from.get() != base_to.get() && from_type == Directory::class_type()
                    && contains_id(ancestors_to, from_id))
                {
                    return -EINVAL;
                }
                base_from->cast_as<Directory>()->remove_entry(last_from, from_id, from_type);
                base_to->cast_as<Directory>()->add_entry(last_to, from_id, from_type);
                moved_without_overwrite = true;
            }
            else if (from_id == to_id)
            {
                if (base_from.get() == base_to.get() && *to_stored == from_name)
                {
                    // Case-insensitive rename of the same entry (e.g. "Foo" -> "foo"): update the
                    // stored entry name without unlinking the underlying object.
                    if (*to_stored != last_to)
                    {
                        base_from->cast_as<Directory>()->remove_entry(
                            last_from, from_id, from_type);
                        base_to->cast_as<Directory>()->add_entry(last_to, from_id, from_type);
                    }
                    return 0;
                }
                // Two distinct hardlinks referring to the same file: POSIX rename(2) no-op.
                return 0;
            }
            else if (from_type == Directory::class_type() && to_type != Directory::class_type())
            {
                return -ENOTDIR;
            }
            else if (from_type != Directory::class_type() && to_type == Directory::class_type())
            {
                return -EISDIR;
            }
            else if (base_from.get() != base_to.get() && from_type == Directory::class_type()
                     && contains_id(ancestors_to, from_id))
            {
                return -EINVAL;
            }
            else if (to_type != Directory::class_type())
            {
                base_from->cast_as<Directory>()->remove_entry(last_from, from_id, from_type);
                base_to->cast_as<Directory>()->remove_entry(last_to, to_id, to_type);
                base_to->cast_as<Directory>()->add_entry(last_to, from_id, from_type);
            }
            else
            {
                need_open_target_dir = true;
            }
        }

        if (moved_without_overwrite)
        {
            if (base_from.get() != base_to.get() && from_type == Directory::class_type())
            {
                update_dir_parent_id(from_id, base_to->get_id());
            }
            return 0;
        }

        if (!need_open_target_dir)
        {
            auto holder = ft_->open_as(to_id, to_type);
            FileLockGuard lg(*holder);
            holder->unlink();
            return 0;
        }

        // Overwriting an existing directory: open it without holding directory locks to avoid
        // lock-order inversion with FileTable shard mutexes, then acquire all three locks in
        // canonical address order and re-verify before checking empty() and mutating.
        FilePtrHolder to_holder(nullptr, FileTableCloser(ft_.get()));
        try
        {
            to_holder = ft_->open_as(to_id, to_type);
        }
        catch (const ExceptionBase& e)
        {
            if (e.error_number() == ENOENT)
            {
                FileLockGuard lg(*base_to);
                id_type cur_id;
                int cur_type;
                auto cur_stored
                    = base_to->cast_as<Directory>()->get_entry(last_to, cur_id, cur_type);
                if (!cur_stored.has_value() || cur_id != to_id || cur_type != to_type)
                {
                    continue;
                }
            }
            throw;
        }

        {
            TripleFileLockGuard lg(*base_from, *base_to, *to_holder);
            id_type from_id2, to_id2;
            int from_type2, to_type2;
            auto from_stored2
                = base_from->cast_as<Directory>()->get_entry(last_from, from_id2, from_type2);
            if (!from_stored2.has_value())
            {
                return -ENOENT;
            }
            auto to_stored2 = base_to->cast_as<Directory>()->get_entry(last_to, to_id2, to_type2);
            if (!to_stored2.has_value() || to_id2 != to_id || to_type2 != to_type
                || from_id2 != from_id || from_type2 != from_type)
            {
                continue;
            }
            if (!to_holder->cast_as<Directory>()->empty())
            {
                return -ENOTEMPTY;
            }
            base_from->cast_as<Directory>()->remove_entry(last_from, from_id, from_type);
            base_to->cast_as<Directory>()->remove_entry(last_to, to_id, to_type);
            base_to->cast_as<Directory>()->add_entry(last_to, from_id, from_type);
            to_holder->unlink();
        }
        if (base_from.get() != base_to.get() && from_type == Directory::class_type())
        {
            update_dir_parent_id(from_id, base_to->get_id());
        }
        return 0;
    }
};
int FuseHighLevelOps::vfsync(const char* path,
                             int datasync,
                             fuse_file_info* info,
                             const fuse_context* ctx)
{
    auto fp = get_file(info);
    FileLockGuard lg(*fp);
    fp->fsync();
    return 0;
};
int FuseHighLevelOps::vfsyncdir(const char* path,
                                int datasync,
                                fuse_file_info* info,
                                const fuse_context* ctx)
{
    (void)path;
    (void)datasync;
    (void)ctx;
    auto fp = get_file(info);
    if (fp->type() != Directory::class_type())
    {
        return -ENOTDIR;
    }
    FileLockGuard lg(*fp);
    fp->flush();
    fp->fsync();
    return 0;
};
int FuseHighLevelOps::vtruncate(const char* path,
                                fuse_off_t len,
                                fuse_file_info* info,
                                const fuse_context* ctx)
{
    if (len < 0)
    {
        return -EINVAL;
    }
    if (info != nullptr)
    {
        auto fp = get_file(info);
        if (fp->type() == Directory::class_type())
        {
            return -EISDIR;
        }
        FileLockGuard lg(*fp);
        fp->cast_as<RegularFile>()->truncate(static_cast<length_type>(len));
        return 0;
    }
    if (!path)
    {
        return -EINVAL;
    }
    auto opened = open_all(path, true);
    if (!opened)
    {
        return -ENOENT;
    }
    if ((**opened).type() == Directory::class_type())
    {
        return -EISDIR;
    }
    FileLockGuard fg(**opened);
    (**opened).cast_as<RegularFile>()->truncate(static_cast<length_type>(len));
    return 0;
};
int FuseHighLevelOps::vutimens(const char* path,
                               const fuse_timespec* ts,
                               fuse_file_info* info,
                               const fuse_context* ctx)
{
    if (info != nullptr)
    {
        auto fp = get_file(info);
        FileLockGuard fg(*fp);
        fp->utimens(ts);
        return 0;
    }
    if (!path)
    {
        return -EINVAL;
    }
    auto opened = open_all(path);
    if (!opened)
    {
        return -ENOENT;
    }
    FileLockGuard fg(**opened);
    (**opened).utimens(ts);
    return 0;
};
int FuseHighLevelOps::vlistxattr(const char* path, char* list, size_t size, const fuse_context* ctx)
{
    auto opened = open_all(path);
    if (!opened)
    {
        return -ENOENT;
    }
    int rc;
    {
        FileLockGuard fg(**opened);
        rc = (**opened).listxattr(list, size);
    }
    return rc;
};
int FuseHighLevelOps::vgetxattr(const char* path,
                                const char* name,
                                char* value,
                                size_t size,
                                uint32_t position,
                                const fuse_context* ctx)
{
    if (position != 0)
        return -EINVAL;
    auto opened = open_all(path);
    if (!opened)
    {
        return -ENOENT;
    }
    FileLockGuard fg(**opened);
    return (**opened).getxattr(name, value, size);
};
int FuseHighLevelOps::vsetxattr(const char* path,
                                const char* name,
                                const char* value,
                                size_t size,
                                int flags,
                                uint32_t position,
                                const fuse_context* ctx)
{
    if (position != 0)
        return -EINVAL;

#if __has_include(<sys/xattr.h>)
    flags &= XATTR_CREATE | XATTR_REPLACE;
#endif

    auto opened = open_all(path);
    if (!opened)
    {
        return -ENOENT;
    }
    FileLockGuard fg(**opened);
    (**opened).setxattr(name, value, size, flags);
    return 0;
};
int FuseHighLevelOps::vremovexattr(const char* path, const char* name, const fuse_context* ctx)
{
    auto opened = open_all(path);
    if (!opened)
    {
        return -ENOENT;
    }
    FileLockGuard fg(**opened);
    (**opened).removexattr(name);
    return 0;
}
bool FuseHighLevelOps::has_getpath() const { return case_insensitive_; }

int FuseHighLevelOps::vgetpath(
    const char* path, char* buf, size_t size, fuse_file_info* info, const fuse_context* ctx)
{
    auto copy_and_return = [=](std::string_view result)
    {
        if (result.size() >= size)
        {
            return -ENAMETOOLONG;
        }
        std::fill(buf, buf + size, 0);
        std::copy(result.begin(), result.end(), buf);
        return 0;
    };

    if (path[0] == 0 || strcmp(path, "/") == 0)
    {
        return copy_and_return(path);
    }
    absl::InlinedVector<std::string_view, 7> splits = absl::StrSplit(path, '/', absl::SkipEmpty());
    auto parent_id = kRootId;
    FilePtrHolder holder = ft_->open_as(kRootId, Directory::class_type());
    std::string result;
    result.reserve(strlen(path) + 31);
    for (auto split : splits)
    {
        id_type id;
        int type;
        {
            FileLockGuard lg(*holder);
            auto get_result = holder->cast_as<Directory>()->get_entry(split, id, type);
            if (!get_result.has_value())
            {
                return -ENOENT;
            }
            result.push_back('/');
            result.append(get_result->data(), get_result->size());
        }
        holder = ft_->open_as(id, type);
        holder->set_parent_id(parent_id);
        parent_id = holder->get_id();
    }
    if (result.empty())
    {
        result.push_back('/');
    }
    return copy_and_return(result);
};

// Shared by generic_open() and open_all() to handle two absl::StrSplit(..., SkipEmpty) edge cases:
// empty symlink targets (which would otherwise resolve to `parent` instead of ENOENT) and
// leading-'/' absolute targets (which SkipEmpty strips and must restart from kRootId).
std::optional<FilePtrHolder>
FuseHighLevelOps::resolve_symlink(id_type parent_id,
                                  FilePtrHolder parent,
                                  std::string_view target,
                                  int recursion_depth,
                                  std::vector<id_type>* visited_ancestors)
{
    if (target.empty())
    {
        return {};
    }
    absl::InlinedVector<std::string_view, 7> new_splits
        = absl::StrSplit(target, '/', absl::SkipEmpty());
    if (target[0] == '/')
    {
        if (visited_ancestors != nullptr)
        {
            visited_ancestors->clear();
            visited_ancestors->push_back(kRootId);
        }
        return generic_open(kRootId,
                            ft_->open_as(kRootId, Directory::class_type()),
                            new_splits,
                            recursion_depth,
                            visited_ancestors);
    }
    return generic_open(
        parent_id, std::move(parent), new_splits, recursion_depth, visited_ancestors);
}

std::optional<FilePtrHolder>
FuseHighLevelOps::generic_open(id_type parent_id,
                               FilePtrHolder parent,
                               absl::Span<const std::string_view> splits,
                               int recursion_depth,
                               std::vector<id_type>* visited_ancestors)
{
    if (recursion_depth >= 16)
    {
        throwVFSException(ELOOP);
    }
    for (size_t i = 0; i < splits.size(); ++i)
    {
        if (splits[i] == ".")
        {
            continue;
        }
        if (splits[i] == "..")
        {
            parent_id = parent->get_parent_id();
            parent = ft_->open_as(parent_id, Directory::class_type());
            if (visited_ancestors != nullptr && visited_ancestors->size() > 1)
            {
                visited_ancestors->pop_back();
            }
            continue;
        }
        id_type id;
        int type;
        {
            FileLockGuard lg(*parent);
            if (!parent->cast_as<Directory>()->get_entry(splits[i], id, type))
            {
                return {};
            }
        }
        auto child = ft_->open_as(id, type);
        child->set_parent_id(parent_id);

        if (type == Symlink::class_type())
        {
            std::string target;
            {
                FileLockGuard lg(*child);
                target = child->cast_as<Symlink>()->get();
            }
            auto resolved = resolve_symlink(
                parent_id, std::move(parent), target, recursion_depth + 1, visited_ancestors);
            if (!resolved)
            {
                return {};
            }
            child = std::move(*resolved);
        }
        else if (visited_ancestors != nullptr)
        {
            visited_ancestors->push_back(child->get_id());
        }
        parent_id = child->get_id();
        parent = std::move(child);
    }
    return parent;
}

FuseHighLevelOps::OpenBaseResult
FuseHighLevelOps::open_base(absl::string_view path, std::vector<id_type>* visited_ancestors)
{
    if (visited_ancestors != nullptr)
    {
        visited_ancestors->clear();
        visited_ancestors->push_back(kRootId);
    }
    absl::InlinedVector<std::string_view, 7> splits = absl::StrSplit(path, '/', absl::SkipEmpty());
    auto root = ft_->open_as(kRootId, Directory::class_type());
    if (splits.empty())
    {
        return {std::move(root), std::string_view()};
    }
    if (splits.size() == 1)
    {
        return {std::move(root), splits[0]};
    }
    auto generic_open_result = generic_open(kRootId,
                                            std::move(root),
                                            absl::MakeConstSpan(splits.data(), splits.size() - 1),
                                            0,
                                            visited_ancestors);
    if (!generic_open_result)
    {
        throwVFSException(ENOENT);
    }
    return {std::move(*generic_open_result), splits.back()};
}
FilePtrHolder
FuseHighLevelOps::create(absl::string_view path, unsigned mode, int type, int uid, int gid)
{
    auto [base_dir, last_component] = open_base(path);
    auto holder = ft_->create_as(type);
    {
        FileLockGuard lg(*holder);
        holder->initialize_empty((mode & 0777) | FileBase::mode_for_type(type), uid, gid);
    }
    bool success = false;
    {
        FileLockGuard lg(*base_dir);
        success = base_dir->cast_as<Directory>()->add_entry(last_component, holder->get_id(), type);
    }
    if (!success)
    {
        FileLockGuard lg(*holder);
        holder->unlink();
        throwVFSException(EEXIST);
    }
    holder->set_parent_id(base_dir->get_id());
    return holder;
}
std::optional<FilePtrHolder> FuseHighLevelOps::open_all(absl::string_view path,
                                                        bool resolve_last_symlink)
{
    if (path.empty() || path == "/")
    {
        return ft_->open_as(kRootId, Directory::class_type());
    }
    auto [base_dir, last_component] = open_base(path);
    bool success = false;
    id_type id;
    int type;

    {
        FileLockGuard lg(*base_dir);
        success = base_dir->cast_as<Directory>()->get_entry(last_component, id, type).has_value();
    }
    if (!success)
    {
        return {};
    }
    auto holder = ft_->open_as(id, type);
    holder->set_parent_id(base_dir->get_id());
    if (resolve_last_symlink && holder->type() == Symlink::class_type())
    {
        std::string target;
        {
            FileLockGuard lock_guard(*holder);
            target = holder->cast_as<Symlink>()->get();
        }
        auto current_parent_id = base_dir->get_id();    // Evaluate get_id() first and store the ID
        auto resolved = resolve_symlink(current_parent_id, std::move(base_dir), target);
        if (!resolved)
        {
            return {};
        }
        holder = std::move(*resolved);
    }
    return holder;
}

void FuseHighLevelOps::postprocess_stat(fuse_stat* st)
{
    if (owner_override_.uid_override.has_value())
    {
        st->st_uid = *owner_override_.uid_override;
    }
    if (owner_override_.gid_override.has_value())
    {
        st->st_gid = *owner_override_.gid_override;
    }
}

void RepoLocker::check_lock_file()
{
    lock_stream_ = open_lock_stream_checked();
    auto pid = absl::StrCat(probe_.current_pid());
    lock_stream_->resize(0);
    lock_stream_->write(pid.data(), 0, pid.size());
}

std::shared_ptr<FileStream> RepoLocker::open_lock_stream_checked()
{
    try
    {
        return root_->open_file_stream(kLockFileName, O_RDWR | O_CREAT | O_EXCL, 0644);
    }
    catch (const ExceptionBase& e)
    {
        if (e.error_number() != EEXIST)
        {
            throw;
        }

        auto result = root_->open_file_stream(kLockFileName, O_RDWR, 0644);
        pid_t pid{};
        if (absl::SimpleAtoi(result->as_string(), &pid) && probe_.is_running(pid))
        {
            ERROR_LOG("Failed to acquire lock file %s. Process %d is holding "
                      "the lock.",
                      root_->norm_path_narrowed(kLockFileName),
                      pid);
            throw;
        }
        else
        {
            WARN_LOG("Lock file %s exists but the process holding it has exited. The previous "
                     "securefs probably exited abnormally.",
                     root_->norm_path_narrowed(kLockFileName));
            return result;
        }
    }
}

}    // namespace securefs::full_format
