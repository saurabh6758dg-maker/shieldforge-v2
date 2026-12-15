use std::env;

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;

// Minimal x86_64 syscall allowlist for sf-core's post-init Unix socket + WAL loop.
// Explicitly excludes execve, openat, socket, connect, fork, clone, ptrace, chmod, etc.
#[cfg(target_arch = "x86_64")]
const ALLOWED_SYSCALLS: &[u32] = &[
    0,   // read
    1,   // write
    3,   // close
    9,   // mmap
    11,  // munmap
    12,  // brk
    15,  // rt_sigreturn
    28,  // madvise
    39,  // getpid
    43,  // accept
    44,  // sendto
    45,  // recvfrom
    54,  // setsockopt
    60,  // exit
    74,  // fsync
    75,  // fdatasync
    202, // futex
    228, // clock_gettime
    231, // exit_group
    288, // accept4
];

fn build_seccomp_filter() -> Vec<SockFilter> {
    let mut f = Vec::with_capacity(ALLOWED_SYSCALLS.len() + 6);

    // 1. Verify architecture == x86_64 (defeats 32-bit int 0x80 / x32 syscall confusion)
    f.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: OFFSET_ARCH,
    });
    f.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH_X86_64,
    });
    f.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });

    // 2. Load syscall number
    f.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: OFFSET_NR,
    });

    // 3. Match against strict allowlist
    let total = ALLOWED_SYSCALLS.len();
    for (idx, &nr) in ALLOWED_SYSCALLS.iter().enumerate() {
        let jump_to_allow = u8::try_from(total - idx)
            .expect("ALLOWED_SYSCALLS exceeds BPF single-instruction jump range");
        f.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: jump_to_allow,
            jf: 0,
            k: nr,
        });
    }

    // 4. Default deny: kill process immediately
    f.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });

    // 5. Allow target
    f.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    f
}

/// Drop root privileges (including supplementary groups) if SF_DROP_GID / SF_DROP_UID are set.
pub fn drop_privileges_if_configured() {
    let has_gid = env::var("SF_DROP_GID").is_ok();
    let has_uid = env::var("SF_DROP_UID").is_ok();

    if has_gid || has_uid {
        #[cfg(target_os = "linux")]
        unsafe {
            let rc_groups = libc::setgroups(0, std::ptr::null());
            assert_eq!(rc_groups, 0, "setgroups(0, NULL) failed (fail-closed)");
        }
    }

    if let Ok(gid_str) = env::var("SF_DROP_GID") {
        let gid: libc::gid_t = gid_str.parse().expect("SF_DROP_GID must be a valid integer");
        env::remove_var("SF_DROP_GID");
        let rc = unsafe { libc::setgid(gid) };
        assert_eq!(rc, 0, "setgid({}) failed (fail-closed)", gid);
    }
    if let Ok(uid_str) = env::var("SF_DROP_UID") {
        let uid: libc::uid_t = uid_str.parse().expect("SF_DROP_UID must be a valid integer");
        env::remove_var("SF_DROP_UID");
        let rc = unsafe { libc::setuid(uid) };
        assert_eq!(rc, 0, "setuid({}) failed (fail-closed)", uid);
        assert_ne!(
            unsafe { libc::geteuid() },
            0,
            "refusing to continue as root after SF_DROP_UID"
        );
    }
}

/// Lock process with PR_SET_NO_NEW_PRIVS + strict seccomp-bpf syscall allowlist.
pub fn install_seccomp_sandbox() {
    let rc_nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    assert_eq!(rc_nnp, 0, "PR_SET_NO_NEW_PRIVS failed (fail-closed)");

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let filter = build_seccomp_filter();
        let prog = SockFprog {
            len: filter.len() as u16,
            filter: filter.as_ptr(),
        };
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &prog as *const SockFprog,
            )
        };
        assert_eq!(rc, 0, "seccomp-bpf installation failed (fail-closed)");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seccomp_filter_program_valid_and_blocks_execve() {
        let f = build_seccomp_filter();
        assert_eq!(f.len(), ALLOWED_SYSCALLS.len() + 6);
        // execve (59) and openat (257) and socket (41) must NEVER be in the allowlist
        assert!(!ALLOWED_SYSCALLS.contains(&59));
        assert!(!ALLOWED_SYSCALLS.contains(&257));
        assert!(!ALLOWED_SYSCALLS.contains(&41));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn seccomp_kernel_enforces_sigsys_on_blocked_syscall() {
        let filter = build_seccomp_filter();
        let prog = SockFprog {
            len: filter.len() as u16,
            filter: filter.as_ptr(),
        };
        let path = b"/etc/passwd\0";

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");

        if pid == 0 {
            let rc1 = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            if rc1 != 0 {
                unsafe { libc::_exit(10) };
            }
            let rc2 = unsafe {
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &prog as *const SockFprog,
                )
            };
            if rc2 != 0 {
                unsafe { libc::_exit(11) };
            }
            // Allowed syscall must succeed
            let _ = unsafe { libc::getpid() };
            // Blocked syscall (openat / open) MUST trigger SIGSYS from kernel
            let _ = unsafe { libc::open(path.as_ptr() as *const libc::c_char, libc::O_RDONLY) };
            unsafe { libc::_exit(0) };
        } else {
            let mut status: libc::c_int = 0;
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            assert_eq!(waited, pid);
            assert!(
                libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS,
                "expected kernel SIGSYS (31), got raw wait status={}",
                status
            );
        }
    }
}
