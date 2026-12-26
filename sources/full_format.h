#pragma once
#include "file_table_v2.h"
#include "files.h"
#include "fuse_high_level_ops_base.h"
#include "myutils.h"
#include "platform.h"
#include "tags.h"

#include <absl/strings/string_view.h>

#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

namespace securefs::full_format
{
struct ProcessProbe
{
    std::function<pid_t()> current_pid = OSService::get_current_process_id;
    std::function<bool(pid_t)> is_running = OSService::is_process_running;
};

class RepoLocker
{
public:
    static inline constexpr const char* kLockFileName = ".securefs.lock";

    RepoLocker(std::shared_ptr<OSService> root,
               StrongType<bool, tReadOnly> readonly,
               ProcessProbe probe = {})
        : root_(std::move(root)), probe_(normalize_probe(std::move(probe)))
    {
        if (readonly.get())
        {
            return;
        }
        check_lock_file();
    }

    ~RepoLocker()
    {
        if (!lock_stream_)
        {
            return;
        }
        lock_stream_.reset();
        root_->remove_file_nothrow(kLockFileName);
    }

private:
    DISABLE_COPY_MOVE(RepoLocker)

    static ProcessProbe normalize_probe(ProcessProbe probe)
    {
        if (!probe.current_pid)
        {
            probe.current_pid = OSService::get_current_process_id;
        }
        if (!probe.is_running)
        {
            probe.is_running = OSService::is_process_running;
        }
        return probe;
    }

    void check_lock_file();
    std::shared_ptr<FileStream> open_lock_stream_checked();

    std::shared_ptr<OSService> root_;
    const ProcessProbe probe_;
    std::shared_ptr<FileStream> lock_stream_;
};
class FuseHighLevelOps : public ::securefs::FuseHighLevelOpsBase
{
public:
    FuseHighLevelOps(std::shared_ptr<OSService> root,
                     std::shared_ptr<FileTable> ft,
                     std::shared_ptr<RepoLocker> locker,
                     const OwnerOverride& owner_override,
                     StrongType<bool, tCaseInsensitive> case_insensitive,
                     StrongType<bool, tEnableXattr> enable_xattr,
                     StrongType<bool, tUseIno> use_ino = StrongType<bool, tUseIno>(false))
        : root_(std::move(root))
        , ft_(std::move(ft))
        , locker_(std::move(locker))
        , owner_override_(owner_override)
        , case_insensitive_(case_insensitive.get())
        , enable_xattr_(enable_xattr.get())
        , use_ino_(use_ino.get())
    {
    }

    bool use_ino() const override { return use_ino_; }

    void initialize(fuse_conn_info* info, absl::FunctionRef<void(uint64_t)> enable_cap) override;
    int vstatfs(const char* path, fuse_statvfs* buf, const fuse_context* ctx) override;
    int vgetattr(const char* path,
                 fuse_stat* st,
                 fuse_file_info* info,
                 const fuse_context* ctx) override;
    int vopendir(const char* path, fuse_file_info* info, const fuse_context* ctx) override;
    int vreleasedir(const char* path, fuse_file_info* info, const fuse_context* ctx) override;
    int vreaddir(const char* path,
                 DirFiller filler,
                 fuse_off_t off,
                 fuse_file_info* info,
                 ReaddirFlags flags,
                 const fuse_context* ctx) override;
    int vcreate(const char* path,
                fuse_mode_t mode,
                fuse_file_info* info,
                const fuse_context* ctx) override;
    int vopen(const char* path, fuse_file_info* info, const fuse_context* ctx) override;
    int vrelease(const char* path, fuse_file_info* info, const fuse_context* ctx) override;
    int vread(const char* path,
              char* buf,
              size_t size,
              fuse_off_t offset,
              fuse_file_info* info,
              const fuse_context* ctx) override;
    int vwrite(const char* path,
               const char* buf,
               size_t size,
               fuse_off_t offset,
               fuse_file_info* info,
               const fuse_context* ctx) override;
    int vflush(const char* path, fuse_file_info* info, const fuse_context* ctx) override;
    int vunlink(const char* path, const fuse_context* ctx) override;
    int vmkdir(const char* path, fuse_mode_t mode, const fuse_context* ctx) override;
    int vrmdir(const char* path, const fuse_context* ctx) override;
    int vchmod(const char* path,
               fuse_mode_t mode,
               fuse_file_info* info,
               const fuse_context* ctx) override;
    int vchown(const char* path,
               fuse_uid_t uid,
               fuse_gid_t gid,
               fuse_file_info* info,
               const fuse_context* ctx) override;
    int vsymlink(const char* to, const char* from, const fuse_context* ctx) override;
    int vlink(const char* src, const char* dest, const fuse_context* ctx) override;
    int vreadlink(const char* path, char* buf, size_t size, const fuse_context* ctx) override;
    int
    vrename(const char* from, const char* to, RenameFlags flags, const fuse_context* ctx) override;
    int
    vfsync(const char* path, int datasync, fuse_file_info* info, const fuse_context* ctx) override;
    int vfsyncdir(const char* path,
                  int datasync,
                  fuse_file_info* info,
                  const fuse_context* ctx) override;
    int vtruncate(const char* path,
                  fuse_off_t len,
                  fuse_file_info* info,
                  const fuse_context* ctx) override;
    int vutimens(const char* path,
                 const fuse_timespec* ts,
                 fuse_file_info* info,
                 const fuse_context* ctx) override;
    int vlistxattr(const char* path, char* list, size_t size, const fuse_context* ctx) override;
    int vgetxattr(const char* path,
                  const char* name,
                  char* value,
                  size_t size,
                  uint32_t position,
                  const fuse_context* ctx) override;
    int vsetxattr(const char* path,
                  const char* name,
                  const char* value,
                  size_t size,
                  int flags,
                  uint32_t position,
                  const fuse_context* ctx) override;
    int vremovexattr(const char* path, const char* name, const fuse_context* ctx) override;
    bool has_getpath() const override;
    int vgetpath(const char* path,
                 char* buf,
                 size_t size,
                 fuse_file_info* info,
                 const fuse_context* ctx) override;

    bool has_listxattr() const override { return enable_xattr_; }
    bool has_getxattr() const override { return enable_xattr_; }
    bool has_setxattr() const override { return enable_xattr_; }
    bool has_removexattr() const override { return enable_xattr_; }

private:
    std::shared_ptr<OSService> root_;
    std::shared_ptr<FileTable> ft_;
    [[maybe_unused]] std::shared_ptr<RepoLocker>
        locker_;    // We only needs this to construct and destruct.
    OwnerOverride owner_override_;
    bool case_insensitive_;
    bool enable_xattr_;
    bool use_ino_;
    // Serializes cross-directory renames so ancestor-cycle checks and directory-tree updates
    // remain atomic. Strict lock order: cross_dir_rename_mu_ -> FileTable shard mutexes ->
    // FileBase::m_lock.
    absl::Mutex cross_dir_rename_mu_;

private:
    struct OpenBaseResult
    {
        FilePtrHolder file;
        std::string_view last_component;
    };

    std::optional<FilePtrHolder> generic_open(id_type parent_id,
                                              FilePtrHolder holder,
                                              absl::Span<const std::string_view> path,
                                              int recursion_depth = 0,
                                              std::vector<id_type>* visited_ancestors = nullptr);
    std::optional<FilePtrHolder> resolve_symlink(id_type parent_id,
                                                 FilePtrHolder parent,
                                                 std::string_view target,
                                                 int recursion_depth = 0,
                                                 std::vector<id_type>* visited_ancestors = nullptr);

    OpenBaseResult open_base(absl::string_view path,
                             std::vector<id_type>* visited_ancestors = nullptr);
    FilePtrHolder create(absl::string_view path, unsigned mode, int type, int uid, int gid);
    std::optional<FilePtrHolder> open_all(absl::string_view path,
                                          bool resolve_last_symlink = false);

    FileBase* get_file(fuse_file_info* info)
    {
        return reinterpret_cast<FileBase*>(static_cast<uintptr_t>(info->fh));
    }

    void set_file(fuse_file_info* info, FileBase* fb)
    {
        info->fh = reinterpret_cast<uintptr_t>(fb);
    }

    void postprocess_stat(fuse_stat* st);
};
}    // namespace securefs::full_format
