import re
from pathlib import Path

A = chr(38)
R = chr(62)


def patch_file(path, target, insert, before=True):
    source = Path(path).read_text()
    if insert.strip() in source:
        print(f"Already patched: {path}")
        return

    matches = source.count(target)
    if matches != 1:
        raise RuntimeError(
            f"{path}: expected one hook anchor, found {matches}: {target!r}"
        )

    replacement = insert + target if before else target + insert
    Path(path).write_text(source.replace(target, replacement, 1))
    print(f"Patched: {path}")


def replace_file_text(path, target, replacement):
    source = Path(path).read_text()
    if target not in source:
        if replacement in source:
            print(f"Already patched: {path}")
            return
        raise RuntimeError(f"{path}: expected compatibility target not found")

    if source.count(target) != 1:
        raise RuntimeError(f"{path}: expected one compatibility target")

    Path(path).write_text(source.replace(target, replacement, 1))
    print(f"Patched: {path}")


def patch_legacy_headers(root):
    legacy_header_map = {"linux/compiler_types.h": "linux/compiler.h"}
    include_pattern = re.compile(
        r'(?m)^([ \t]*#[ \t]*include[ \t]*[<"])(linux/(?:sched/[^>"]+|compiler_types\.h))([>"])'
    )
    for path in root.rglob("*"):
        if path.suffix not in {".c", ".h"}:
            continue

        source = path.read_text()

        def replace_missing_header(match):
            header = match.group(2)
            if (Path("include") / header).is_file():
                return match.group(0)

            fallback = (
                "linux/sched.h"
                if header.startswith("linux/sched/")
                else legacy_header_map.get(header)
            )
            if fallback is None:
                return match.group(0)
            if not (Path("include") / fallback).is_file():
                raise RuntimeError(f"Required compatibility header is missing: include/{fallback}")
            return f"{match.group(1)}{fallback}{match.group(3)}"

        updated = include_pattern.sub(replace_missing_header, source)
        if updated != source:
            path.write_text(updated)
            print(f"Patched legacy kernel headers for Linux 4.4: {path}")


patch_legacy_headers(Path("drivers/kernelsu"))

apk_sign_compat = (
    "#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 12, 0)\n"
    "#include <linux/vmalloc.h>\n"
    "#define kvmalloc(size, flags) vmalloc(size)\n"
    "#define kvfree(address) vfree(address)\n"
    "#endif\n"
)
patch_file(
    "drivers/kernelsu/manager/apk_sign.c",
    "#include <linux/slab.h>\n",
    apk_sign_compat,
    before=False,
)

replace_file_text(
    "drivers/kernelsu/manager/throne_tracker.c",
    "unsigned int hash = full_name_hash(NULL, dirpath, strlen(dirpath));",
    "unsigned int hash = full_name_hash((const unsigned char *)dirpath, strlen(dirpath));",
)
replace_file_text(
    "drivers/kernelsu/policy/allowlist.c",
    "strscpy_pad(domain, KSU_DEFAULT_SELINUX_DOMAIN, domain_len);",
    "__strscpy_pad(domain, KSU_DEFAULT_SELINUX_DOMAIN, domain_len);",
)
replace_file_text(
    "drivers/kernelsu/policy/app_profile.c",
    "    current->seccomp.mode = 0;\n    current->seccomp.filter = NULL;",
    "#ifdef CONFIG_SECCOMP\n"
    "    current->seccomp.mode = 0;\n"
    "    current->seccomp.filter = NULL;\n"
    "#endif",
)
replace_file_text(
    "drivers/kernelsu/sulog/event.c",
    "in_compat_syscall()",
    "is_compat_task()",
)
patch_file(
    "drivers/kernelsu/feature/selinux_hide.c",
    "#include <linux/version.h>\n",
    "#ifndef __nocfi\n"
    "#define __nocfi\n"
    "#endif\n",
    before=False,
)
patch_file(
    "drivers/kernelsu/feature/kernel_umount.c",
    "#ifndef KSU_HAS_PATH_UMOUNT\n",
    "#include <linux/version.h>\n"
    "#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0)\n"
    "#undef KSU_HAS_PATH_UMOUNT\n"
    "#endif\n",
)
patch_file(
    "drivers/kernelsu/feature/adb_root.c",
    "#include <linux/printk.h>\n",
    "#include <linux/kernel.h>\n",
    before=False,
)
replace_file_text(
    "drivers/kernelsu/feature/adb_root.c",
    "ALIGN_DOWN(stackp - sizeof(kLdPreload), 8)",
    "round_down(stackp - sizeof(kLdPreload), 8)",
)
replace_file_text(
    "drivers/kernelsu/feature/adb_root.c",
    "ALIGN_DOWN(stackp - sizeof(kLdLibraryPath), 8)",
    "round_down(stackp - sizeof(kLdLibraryPath), 8)",
)

namespace_umount_compat = (
    "static int can_umount(const struct path *path, int flags)\n"
    "{\n"
    "\tstruct mount *mnt = real_mount(path->mnt);\n"
    "\tif (flags & ~(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW))\n"
    "\t\treturn -EINVAL;\n"
    "\tif (!may_mount())\n"
    "\t\treturn -EPERM;\n"
    "\tif (path->dentry != path->mnt->mnt_root)\n"
    "\t\treturn -EINVAL;\n"
    "\tif (!check_mnt(mnt))\n"
    "\t\treturn -EINVAL;\n"
    "\tif (mnt->mnt.mnt_flags & MNT_LOCKED)\n"
    "\t\treturn -EINVAL;\n"
    "\tif (flags & MNT_FORCE && !capable(CAP_SYS_ADMIN))\n"
    "\t\treturn -EPERM;\n"
    "\treturn 0;\n"
    "}\n\n"
    "int path_umount(struct path *path, int flags)\n"
    "{\n"
    "\tstruct mount *mnt = real_mount(path->mnt);\n"
    "\tint ret;\n"
    "\tret = can_umount(path, flags);\n"
    "\tif (!ret)\n"
    "\t\tret = do_umount(mnt, flags);\n"
    "\tdput(path->dentry);\n"
    "\tmntput_no_expire(mnt);\n"
    "\treturn ret;\n"
    "}\n\n"
)
patch_file("fs/namespace.c", "static bool is_mnt_ns_file", namespace_umount_compat)
patch_file(
    "fs/internal.h",
    "extern void __init mnt_init(void);\n",
    "int path_umount(struct path *path, int flags);\n",
    before=False,
)

patch_file(
    "fs/exec.c",
    "static int do_execveat_common(",
    "#ifdef CONFIG_KSU\n"
    "extern bool ksu_execveat_hook __read_mostly;\n"
    "extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr, "
    "void *argv, void *envp, int *flags);\n"
    "extern int ksu_handle_execveat_sucompat(int *fd, struct filename **filename_ptr, "
    "void *argv, void *envp, int *flags);\n"
    "#endif\n",
)
patch_file(
    "fs/exec.c",
    "if (IS_ERR(filename))\n\t\treturn PTR_ERR(filename);\n",
    "\n#ifdef CONFIG_KSU\n"
    "\tif (unlikely(ksu_execveat_hook))\n"
    "\t\tksu_handle_execveat("
    + A + "fd, " + A + "filename, " + A + "argv, " + A + "envp, " + A + "flags);\n"
    "\telse\n"
    "\t\tksu_handle_execveat_sucompat("
    + A + "fd, " + A + "filename, " + A + "argv, " + A + "envp, " + A + "flags);\n"
    "#endif\n",
    before=False,
)

patch_file(
    "fs/open.c",
    "SYSCALL_DEFINE3(faccessat,",
    "#ifdef CONFIG_KSU\n"
    "extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user, "
    "int *mode, int *flags);\n"
    "#endif\n",
)
patch_file(
    "fs/open.c",
    "if (mode " + A + " ~S_IRWXO)",
    "#ifdef CONFIG_KSU\n"
    "\tksu_handle_faccessat("
    + A + "dfd, " + A + "filename, " + A + "mode, NULL);\n"
    "#endif\n\t",
)

patch_file(
    "fs/read_write.c",
    "ssize_t vfs_read(",
    "#ifdef CONFIG_KSU\n"
    "extern bool ksu_vfs_read_hook __read_mostly;\n"
    "extern int ksu_handle_vfs_read(struct file **file_ptr, char __user **buf_ptr, "
    "size_t *count_ptr, loff_t **pos);\n"
    "#endif\n",
)
patch_file(
    "fs/read_write.c",
    "ssize_t ret;\n\n\tif (!(file->f_mode " + A + " FMODE_READ))",
    "#ifdef CONFIG_KSU\n"
    "\tif (unlikely(ksu_vfs_read_hook))\n"
    "\t\tksu_handle_vfs_read("
    + A + "file, " + A + "buf, " + A + "count, " + A + "pos);\n"
    "#endif\n\t",
)

patch_file(
    "drivers/input/input.c",
    "static void input_handle_event(",
    "#ifdef CONFIG_KSU\n"
    "extern bool ksu_input_hook __read_mostly;\n"
    "extern int ksu_handle_input_handle_event(unsigned int *type, "
    "unsigned int *code, int *value);\n"
    "#endif\n",
)
patch_file(
    "drivers/input/input.c",
    "disposition = input_get_disposition(dev, type, code, " + A + "value);",
    "#ifdef CONFIG_KSU\n"
    "\tif (unlikely(ksu_input_hook))\n"
    "\t\tksu_handle_input_handle_event("
    + A + "type, " + A + "code, " + A + "value);\n"
    "#endif\n\t",
)

patch_file(
    "kernel/reboot.c",
    "SYSCALL_DEFINE4(reboot,",
    "#ifdef CONFIG_KSU\n"
    "extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, "
    "void __user **arg);\n"
    "#endif\n",
)
patch_file(
    "kernel/reboot.c",
    "\tstruct pid_namespace *pid_ns = task_active_pid_ns(current);",
    "#ifdef CONFIG_KSU\n"
    "\tksu_handle_sys_reboot(magic1, magic2, cmd, " + A + "arg);\n"
    "#endif\n",
)
