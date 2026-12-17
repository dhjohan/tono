/**
 * Wrapper-built seccomp filter for the Linux Tier 2 sandbox
 * (`docs/tier2-os-sandbox-spec.md` §4.1, ADR 0005 §2).
 *
 * Pure byte construction: a default-deny BPF program for x86-64 that returns
 * `SECCOMP_RET_ERRNO`/`EPERM` for every syscall outside the allowlist and
 * `SECCOMP_RET_ALLOW` only for the listed numbers. The filter is passed to
 * bubblewrap on an inherited fd (`--seccomp`); this module spawns nothing and
 * applies nothing by itself. An architecture other than x86-64 is denied by
 * the program itself, and callers must still refuse non-x86-64 hosts before
 * launch — the filter is a second line of defense, not the platform check.
 */

import { Buffer } from 'node:buffer';

/** Linux x86-64 `AUDIT_ARCH_X86_64`. */
export const AUDIT_ARCH_X86_64 = 0xc000003e;

/** `SECCOMP_RET_ALLOW`. */
export const SECCOMP_RET_ALLOW = 0x7fff0000;

/** `SECCOMP_RET_ERRNO | EPERM` — the default-deny disposition. */
export const SECCOMP_RET_ERRNO_EPERM = 0x00050001;

/** `SECCOMP_RET_ERRNO | ENOSYS` — force libc fallback to filtered clone. */
export const SECCOMP_RET_ERRNO_ENOSYS = 0x00050026;

/**
 * x86-64 syscall numbers the pinned runtime entry may use: process/thread
 * lifecycle, memory, fd and filesystem reads, stdio, time, and signals.
 * The whole socket family (41–55) is deliberately absent: creating any
 * socket is denied with EPERM — the slice-1 network boundary alongside the
 * unshared network namespace (see `linux-bwrap.mjs` for the measured
 * AppArmor constraint on the retained CI kernel). Namespace creation (`unshare`,
 * `setns`), mount, module, download, and key-management syscalls are
 * likewise absent.
 */
export const LINUX_X86_64_SYSCALL_ALLOWLIST = Object.freeze([
  0, // read
  1, // write
  2, // open
  3, // close
  4, // stat
  5, // fstat
  6, // lstat
  7, // poll
  8, // lseek
  9, // mmap
  10, // mprotect
  11, // munmap
  12, // brk
  13, // rt_sigaction
  14, // rt_sigprocmask
  15, // rt_sigreturn
  16, // ioctl
  17, // pread64
  18, // pwrite64
  19, // readv
  20, // writev
  21, // access
  22, // pipe
  23, // select
  24, // sched_yield
  28, // madvise
  32, // dup
  33, // dup2
  34, // pause
  35, // nanosleep
  39, // getpid
  // 41-55 (socket .. getsockopt) deliberately ABSENT: creating any socket —
  // TCP, UDP, unix, or abstract-namespace — is denied with EPERM, on top of
  // the unshared network namespace (see linux-bwrap.mjs).
  56, // clone
  57, // fork
  58, // vfork
  59, // execve
  60, // exit
  61, // wait4
  62, // kill
  63, // uname
  72, // fcntl
  73, // flock
  74, // fsync
  75, // fdatasync
  78, // getdents
  79, // getcwd
  80, // chdir
  89, // readlink
  95, // umask
  96, // gettimeofday
  97, // getrlimit
  98, // getrusage
  99, // sysinfo
  100, // times
  102, // getuid
  104, // getgid
  106, // geteuid
  107, // getegid
  108, // getppid
  110, // getpgrp
  115, // getgroups
  116, // setgroups
  117, // getresuid
  118, // setresuid
  119, // getresgid
  120, // setresgid
  126, // capget
  127, // rt_sigpending
  128, // rt_sigtimedwait
  129, // rt_sigqueueinfo
  130, // rt_sigsuspend
  131, // sigaltstack
  135, // personality
  154, // setpgid
  157, // prctl
  158, // arch_prctl
  186, // gettid
  200, // tkill
  202, // futex
  204, // sched_getaffinity
  205, // sched_setaffinity
  217, // getdents64 (glibc readdir; omitting it breaks all directory reads)
  218, // set_tid_address
  219, // restart_syscall
  228, // clock_gettime
  229, // clock_getres
  230, // clock_nanosleep
  231, // exit_group
  232, // epoll_wait
  233, // epoll_ctl
  234, // tgkill
  257, // openat
  258, // mkdirat
  262, // newfstatat
  265, // utimensat
  267, // readlinkat
  269, // faccessat
  270, // pselect6
  271, // ppoll
  273, // set_robust_list
  274, // get_robust_list
  281, // epoll_pwait
  282, // signalfd4
  283, // timerfd_create
  284, // timerfd_settime
  285, // timerfd_gettime
  290, // eventfd2 (libuv loop wakeup)
  291, // epoll_create1 (libuv loop initialization)
  292, // dup3 (libuv descriptor setup)
  293, // pipe2 (libuv nonblocking wakeup pipes)
  294, // inotify_init1
  302, // prlimit64
  309, // getcpu
  318, // getrandom
  322, // execveat
  324, // membarrier (glibc rseq registration probe)
  329, // pkey_mprotect (glibc malloc protection-key probe)
  332, // statx
  334, // rseq
  434, // pidfd_open
  // 435 = clone3 deliberately ABSENT: classic BPF cannot inspect its flags pointer
  436, // close_range
  437, // openat2
  439, // faccessat2 (glibc access fallback chain)
]);

const BPF_LD = 0x00;
const BPF_W = 0x00;
const BPF_ABS = 0x20;
const BPF_JMP = 0x05;
const BPF_JEQ = 0x10;
const BPF_K = 0x00;
const BPF_RET = 0x06;
const BPF_ALU = 0x04;
const BPF_AND = 0x50;

const LOAD_ARCH = BPF_LD | BPF_W | BPF_ABS;
const LOAD_NR = BPF_LD | BPF_W | BPF_ABS;
const LOAD_ARG0_LOW = BPF_LD | BPF_W | BPF_ABS;
const JUMP_IF_EQ = BPF_JMP | BPF_JEQ | BPF_K;
const AND_WITH = BPF_ALU | BPF_AND | BPF_K;
const RETURN = BPF_RET | BPF_K;

/** Offset of `nr` in `struct seccomp_data`. */
const SECCOMP_DATA_NR_OFFSET = 0;
/** Offset of `arch` in `struct seccomp_data`. */
const SECCOMP_DATA_ARCH_OFFSET = 4;
/** Offset of the low 32 bits of argument zero in `struct seccomp_data`. */
const SECCOMP_DATA_ARG0_LOW_OFFSET = 16;
/** Every namespace-creation bit accepted by `clone`; any one denies the call. */
const CLONE_NAMESPACE_FLAGS = 0x7e020000;
const CLONE_SYSCALL = 56;
const CLONE3_SYSCALL = 435;

/**
 * One classic-BPF instruction (`struct sock_filter`, 8 bytes little-endian).
 *
 * @typedef {Object} BpfInstruction
 * @property {number} code
 * @property {number} jt
 * @property {number} jf
 * @property {number} k
 */

/**
 * @param {number} code
 * @param {number} jt
 * @param {number} jf
 * @param {number} k
 * @returns {BpfInstruction}
 */
function instruction(code, jt, jf, k) {
  return { code, jt, jf, k };
}

/**
 * Build the default-deny seccomp program for `syscalls` (deduplicated and
 * sorted ascending). Layout:
 *
 * ```text
 * 0:  LD arch
 * 1:  JEQ AUDIT_ARCH_X86_64 jt=0 jf=<deny>   (wrong arch -> deny)
 * 2:  LD nr
 * 3..: JEQ <nr> jt=<allow> jf=0  per allowlisted number
 * then: RET ERRNO/EPERM                      (default deny)
 * then: RET ALLOW
 * ```
 *
 * Jump offsets are u8; with the pinned allowlist the longest jump is the
 * architecture check over the chain, well under 255.
 *
 * @param {readonly number[]} [syscalls]
 * @returns {Buffer}
 */
export function buildLinuxSeccompFilter(syscalls = LINUX_X86_64_SYSCALL_ALLOWLIST) {
  const unique = [...new Set(syscalls)].sort((a, b) => a - b);
  for (const nr of unique) {
    if (!Number.isInteger(nr) || nr < 0 || nr > 4096) {
      throw new Error(`invalid syscall number for seccomp allowlist: ${nr}`);
    }
    if (nr === CLONE3_SYSCALL) {
      throw new Error('clone3 cannot be allowlisted because classic BPF cannot inspect its flags');
    }
  }
  const generic = unique.filter((nr) => nr !== CLONE_SYSCALL);
  const cloneAllowed = unique.includes(CLONE_SYSCALL);
  const specialLength = (cloneAllowed ? 4 : 0) + 1;
  const denyIndex = 3 + generic.length + specialLength;
  const allowIndex = denyIndex + 2;
  const archJump = denyIndex - 2;
  if (archJump > 255 || generic.length > 255) {
    throw new Error('seccomp allowlist too large for u8 jump offsets');
  }

  /** @type {BpfInstruction[]} */
  const program = [
    instruction(LOAD_ARCH, 0, 0, SECCOMP_DATA_ARCH_OFFSET),
    instruction(JUMP_IF_EQ, 0, archJump, AUDIT_ARCH_X86_64),
    instruction(LOAD_NR, 0, 0, SECCOMP_DATA_NR_OFFSET),
  ];
  generic.forEach((nr, index) => {
    const position = 3 + index;
    const jumpToAllow = allowIndex - (position + 1);
    program.push(instruction(JUMP_IF_EQ, jumpToAllow, 0, nr));
  });
  if (cloneAllowed) {
    const position = 3 + generic.length;
    // `clone` is allowed only when no namespace-creation flag is set. Other
    // thread/process flags remain available to the pinned runtime.
    program.push(instruction(JUMP_IF_EQ, 0, 3, CLONE_SYSCALL));
    program.push(instruction(LOAD_ARG0_LOW, 0, 0, SECCOMP_DATA_ARG0_LOW_OFFSET));
    program.push(instruction(AND_WITH, 0, 0, CLONE_NAMESPACE_FLAGS));
    program.push(instruction(JUMP_IF_EQ, allowIndex - (position + 4), 0, 0));
  }
  // clone3 always reports ENOSYS so glibc falls back to the filtered clone
  // path; its pointer-based flags are never admitted directly.
  program.push(instruction(JUMP_IF_EQ, 1, 0, CLONE3_SYSCALL));
  program.push(instruction(RETURN, 0, 0, SECCOMP_RET_ERRNO_EPERM));
  program.push(instruction(RETURN, 0, 0, SECCOMP_RET_ERRNO_ENOSYS));
  program.push(instruction(RETURN, 0, 0, SECCOMP_RET_ALLOW));

  const bytes = Buffer.alloc(program.length * 8);
  program.forEach((insn, index) => {
    const offset = index * 8;
    bytes.writeUInt16LE(insn.code, offset);
    bytes.writeUInt8(insn.jt, offset + 2);
    bytes.writeUInt8(insn.jf, offset + 3);
    bytes.writeUInt32LE(insn.k >>> 0, offset + 4);
  });
  return bytes;
}
