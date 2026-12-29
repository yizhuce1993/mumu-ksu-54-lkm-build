import pathlib
import sys

kroot = pathlib.Path(sys.argv[1])

# 1. Patch core/init.c: remove X86_FEATURE_INDIRECT_SAFE hard requirement and avoid forcing SELinux enforcing on 5.4
init_p = kroot / "core" / "init.c"
init = init_p.read_text(encoding="utf-8")

indirect_start = "#if defined(__x86_64__) && !defined(CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER)\n"
indirect_end = "#endif\n"
if indirect_start in init:
    s = init.index(indirect_start)
    e = init.index(indirect_end, s) + len(indirect_end)
    init = init[:s] + "/* INDIRECT_SAFE check skipped for MuMu 5.4 LKM */\n" + init[e:]
    print("patched init.c: skipped INDIRECT_SAFE check")
else:
    raise SystemExit("ERROR: INDIRECT_SAFE block not found in init.c")

if "setenforce(true);" not in init:
    raise SystemExit("ERROR: setenforce(true); not found in init.c")
init = init.replace("setenforce(true);", "pr_info(\"keep permissive SELinux for MuMu late-load (setenforce skipped)\\n\");")
print("patched init.c: keep permissive")
init_p.write_text(init, encoding="utf-8")

# 2. Patch feature/sucompat.c: 5.4 safe execve path replacing filename instead of O_PATH execveat
su_p = kroot / "feature" / "sucompat.c"
su = su_p.read_text(encoding="utf-8")

anchor = "    pr_info(\"sys_execve su found\\n\");\n"
end_marker = "\ndo_orig_execve:\n    return ksu_syscall_table[orig_nr](regs);"
if anchor not in su or end_marker not in su:
    raise SystemExit("ERROR: sucompat anchors not found")

a = su.index(anchor) + len(anchor)
b = su.index(end_marker, a)
original_body = su[a:b]

ksu54_body = """
#ifdef KSU_54
    (void)tmp_fd;
    (void)ksud_file;
    (void)old_cred;
    (void)orig_regs;

    pending_sucompat = ksu_sulog_capture_sucompat(*filename_user, argv_user, GFP_KERNEL);
    ret = escape_with_root_profile();
    if (ret) {
        pr_err("escape_with_root_profile failed: %ld\\n", ret);
    }
    ksu_sulog_emit_pending(pending_sucompat, ret, GFP_KERNEL);

    *filename_user = ksud_user_path();
    ret = ksu_syscall_table[orig_nr](regs);
    if (ret < 0) {
        pr_info("sucompat 5.4: orig_nr(%d) ksud failed ret=%ld\\n", orig_nr, ret);
    } else {
        su_fd = ksu_install_su_fd();
        if (su_fd < 0) {
            pr_warn("install su session fd failed: %d\\n", su_fd);
        }
    }
    return ret;
#else
""" + original_body + "#endif\n"

su = su[:a] + ksu54_body + su[b:]
su_p.write_text(su, encoding="utf-8")
print("patched sucompat.c with KSU_54 execve fix")
