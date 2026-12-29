/* Syscall / Mach bridge: Panther PPC kernel ABI (big-endian, 32-bit) -> host POSIX.
 *
 * Guest calls arrive as `sc` with r0 = number (BSD > 0, Mach < 0, fast traps 0x7FFx)
 * and arguments in r3..r10. BSD success returns 1 (resume at pc+8), errors put errno
 * in r3 and return 0 (resume at pc+4). Mach traps always resume at pc+4.
 */
#include "rt.h"
#include "rt_internal.h"
#include "sysnames.h"

#ifdef TINYLIBC
#include "tiny_all.h"
#else
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/mount.h>
#include <poll.h>
#endif

#define A(i) (C.r[3 + (i)])
#define GSTR(g) ((char *)HP(g))
#define OFF64(hi, lo) ((int64_t)(((uint64_t)(hi) << 32) | (uint32_t)(lo)))

#define rv0 C.rv0     /* return registers r3, r4 (per thread) */
#define rv1 C.rv1

/* ------------------------------------------------------------------ helpers */
/* What a program writes to stderr (CoreFoundation prints the reason for an assertion there just before it
 * aborts) also goes into cheetah-rt.log: GUI apps' stderr goes nowhere otherwise. Capped per process. */
static void log_stderr(const void *p, uint32_t len)
{
    static int lines;
    if (!p || !len || lines >= 400) return;
    const uint8_t *s = (const uint8_t *)p;
    char buf[480];
    uint32_t i = 0;
    while (i < len && lines < 400) {
        int k = 0;
        while (i < len && s[i] != '\n' && k < (int)sizeof buf - 1) { uint8_t c = s[i++]; buf[k++] = (c >= 32 && c < 127) || c == '\t' ? (char)c : '?'; }
        if (i < len && s[i] == '\n') i++;
        if (!k) continue;
        buf[k] = 0;
        rt_log("[stderr] %s\n", buf);
        lines++;
        static int heap;		/* the system's malloc found damage: who called it (first 4 per process) */
        if (heap < 4 && strstr(buf, "malloc[") && ++heap) {
            rt_log("[heap] frames:");
            uint32_t sp = C.r[1];
            for (int i = 0; i < 24 && sp && sp < 0xC0000000u && !(sp & 3); i++) { rt_log(" %08x", L32(sp + 8)); sp = L32(sp); }
            rt_log("\n");
        }
    }
}

static void put_timeval(uint32_t g, const struct timeval *tv) { S32(g, (uint32_t)tv->tv_sec); S32(g + 4, (uint32_t)tv->tv_usec); }
static void get_timeval(uint32_t g, struct timeval *tv) { tv->tv_sec = (int32_t)L32(g); tv->tv_usec = (int32_t)L32(g + 4); }

/* Panther struct stat (96 bytes, big-endian) */
static void put_stat(uint32_t g, const struct stat *st) {
    memset(HP(g), 0, 96);
    S32(g + 0, (uint32_t)st->st_dev);
    S32(g + 4, (uint32_t)st->st_ino);
    S16(g + 8, st->st_mode);
    S16(g + 10, st->st_nlink);
    S32(g + 12, st->st_uid);
    S32(g + 16, st->st_gid);
    S32(g + 20, (uint32_t)st->st_rdev);
    S32(g + 24, (uint32_t)st->st_atimespec.tv_sec); S32(g + 28, (uint32_t)st->st_atimespec.tv_nsec);
    S32(g + 32, (uint32_t)st->st_mtimespec.tv_sec); S32(g + 36, (uint32_t)st->st_mtimespec.tv_nsec);
    S32(g + 40, (uint32_t)st->st_ctimespec.tv_sec); S32(g + 44, (uint32_t)st->st_ctimespec.tv_nsec);
    S64(g + 48, (uint64_t)st->st_size);
    S64(g + 56, (uint64_t)st->st_blocks);
    S32(g + 64, (uint32_t)st->st_blksize);
    S32(g + 68, st->st_flags);
    S32(g + 72, st->st_gen);
}

/* Panther termios: 4 x u32 flags, cc[20], 2 x u32 speeds = 44 bytes */
static void put_termios(uint32_t g, const struct termios *t) {
    S32(g, (uint32_t)t->c_iflag); S32(g + 4, (uint32_t)t->c_oflag);
    S32(g + 8, (uint32_t)t->c_cflag); S32(g + 12, (uint32_t)t->c_lflag);
    memcpy(HP(g + 16), t->c_cc, 20);
    S32(g + 36, (uint32_t)t->c_ispeed); S32(g + 40, (uint32_t)t->c_ospeed);
}
static void get_termios(uint32_t g, struct termios *t) {
    t->c_iflag = L32(g); t->c_oflag = L32(g + 4); t->c_cflag = L32(g + 8); t->c_lflag = L32(g + 12);
    memcpy(t->c_cc, HP(g + 16), 20);
    t->c_ispeed = L32(g + 36); t->c_ospeed = L32(g + 40);
}

static void swap_fdset(uint32_t g, int nfds) {
    if (!g) return;
    for (int i = 0; i < (nfds + 31) / 32; i++) {
        uint32_t *p = (uint32_t *)HP(g + 4 * i);
        *p = __builtin_bswap32(*p);
    }
}

static void put_rusage(uint32_t g, const struct rusage *ru) {
    memset(HP(g), 0, 72);
    put_timeval(g, &ru->ru_utime);
    put_timeval(g + 8, &ru->ru_stime);
    const long *f = &ru->ru_maxrss;
    for (int i = 0; i < 14; i++) S32(g + 16 + 4 * i, (uint32_t)f[i]);
}

/* Panther struct statfs (272 bytes): MFSNAMELEN 15, MNAMELEN 90 */
static uint32_t clamp32(uint64_t v) { return v > 0x7FFFFFFFu ? 0x7FFFFFFFu : (uint32_t)v; }
static void put_statfs(uint32_t g, const struct statfs *f) {
    memset(HP(g), 0, 272);
    /* scale block counts so they fit in 32 bits */
    uint64_t bsize = f->f_bsize, blocks = f->f_blocks, bfree = f->f_bfree, bavail = f->f_bavail;
    while (blocks > 0x7FFFFFFFu) { bsize <<= 1; blocks >>= 1; bfree >>= 1; bavail >>= 1; }
    S16(g + 0, f->f_type);
    S16(g + 2, (uint16_t)f->f_flags);
    S32(g + 4, (uint32_t)bsize);
    S32(g + 8, (uint32_t)f->f_iosize);
    S32(g + 12, (uint32_t)blocks); S32(g + 16, (uint32_t)bfree); S32(g + 20, (uint32_t)bavail);
    S32(g + 24, clamp32(f->f_files)); S32(g + 28, clamp32(f->f_ffree));
    S32(g + 32, (uint32_t)f->f_fsid.val[0]); S32(g + 36, (uint32_t)f->f_fsid.val[1]);
    S32(g + 40, f->f_owner);
    S16(g + 46, (uint16_t)f->f_type);
    S32(g + 48, f->f_flags);
    strncpy((char *)HP(g + 60), f->f_fstypename, 14);
    strncpy((char *)HP(g + 75), f->f_mntonname, 89);
    strncpy((char *)HP(g + 165), f->f_mntfromname, 89);
}

/* ------------------------------------------------------------------ path redirection */
#ifndef TINYLIBC
#include <pwd.h>
#endif
/* Modern macOS keeps users in Open Directory, not /etc; give Panther's libc flat files. */
/* Cheetah-on-Mac (host test harness): absolute guest paths live under $CHEETAH_ROOT (a folder whose System,
 * Library, usr, Applications link to the 10.0 sysroot, with its own private/, tmp and Users). /dev passes through.
 * On the real i386 system this is the identity. */
#ifndef DARWIN1_KERNEL
static const char *HPATH(const char *gp) {
    static char bufs[4][2048]; static int k;
    const char *root = getenv("CHEETAH_ROOT");
    if (!gp || !root || !*root || gp[0] != '/' || !strncmp(gp, "/dev/", 5) || !strcmp(gp, "/dev")) return gp;
    if (!strncmp(gp, root, strlen(root))) return gp;	/* already mapped (e.g. a cwd-relative result) */
    char *b = bufs[k++ & 3];
    snprintf(b, 2048, "%s%s", root, gp);
    return b;
}
/* a symlink in the root that leads outside it (System -> the 10.0 sysroot) is a mount point: lstat follows it,
 * readlink says "not a link", so realpath()/getcwd() in the guest never see host paths */
static int host_mountpoint(const char *hp) {
    const char *root = getenv("CHEETAH_ROOT"); char t[2048];
    if (!root || !*root) return 0;
    ssize_t n = readlink(hp, t, sizeof t - 1);
    if (n <= 0) return 0;
    t[n] = 0;
    return t[0] == '/' && strncmp(t, root, strlen(root)) != 0;
}
#else
#define HPATH(p) (p)
#define host_mountpoint(p) 0
#endif
static const char *redirect_path(const char *p) {
#ifdef DARWIN1_KERNEL
    return p;		/* Cheetah's own files (Dec 23: create_nidb read the made-up file below, so NetInfo had no www, daemon, unknown -> no Web Sharing) */
#endif
#ifdef TINYLIBC
    /* Tiger/Lion keep users in NetInfo/Directory Services; synthesize flat files */
    static char tpath[256];
    if (strcmp(p, "/etc/master.passwd") && strcmp(p, "/etc/passwd")) return p;
    if (!tpath[0]) {
        snprintf(tpath, sizeof tpath, "/tmp/cheetah-passwd.%u", getuid());
        FILE *f = fopen(tpath, "w");
        if (f) {
            fprintf(f, "root:*:0:0::0:0:System Administrator:/var/root:/bin/sh\n");
            fprintf(f, "nobody:*:-2:-2::0:0:Unprivileged User:/dev/null:/usr/bin/false\n");
            const char *u = getenv("USER"), *h = getenv("HOME");
            if (!u) u = getlogin();
            if (u && getuid())
                fprintf(f, "%s:*:%u:%u::0:0:%s:%s:/bin/bash\n", u, getuid(), getgid(), u, h ? h : "/");
            fclose(f);
        }
    }
    return tpath;
#endif
    static char master[1024];
    if (strcmp(p, "/etc/master.passwd") && strcmp(p, "/etc/passwd")) return p;
    if (!master[0]) {
        snprintf(master, sizeof master, "%s/cheetah-passwd.%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", (int)getuid());
        FILE *f = fopen(master, "w");
        if (f) {
            fprintf(f, "root:*:0:0::0:0:System Administrator:/var/root:/bin/sh\n");
            fprintf(f, "nobody:*:-2:-2::0:0:Unprivileged User:/dev/null:/usr/bin/false\n");
            struct passwd *pw = getpwuid(getuid());
            if (pw && pw->pw_uid)
                fprintf(f, "%s:*:%u:%u::0:0:%s:%s:/bin/bash\n", pw->pw_name, pw->pw_uid, pw->pw_gid,
                        pw->pw_gecos ? pw->pw_gecos : "", pw->pw_dir);
            fclose(f);
        }
    }
    return master;
}

/* ------------------------------------------------------------------ directories */
struct dirstate { DIR *d; struct dirent *pending; long pos; int eof; };	/* eof: /.vol starts over when it is read past its end (endless ls, System Profiler: Dec 22) */
static struct dirstate *dirs[1024];

static int do_getdirentries(int fd, uint32_t buf, uint32_t nbytes, uint32_t basep) {
    if (fd < 0 || fd >= 1024) return EBADF;
    if (!dirs[fd]) {
        int nfd = dup(fd);
        if (nfd < 0) return errno;
        DIR *d = fdopendir(nfd);
        if (!d) { close(nfd); return errno; }
        dirs[fd] = calloc(1, sizeof *dirs[fd]);
        dirs[fd]->d = d;
    }
    struct dirstate *ds = dirs[fd];
    uint32_t used = 0;
    if (basep) S32(basep, (uint32_t)ds->pos);
    while (!ds->eof) {
        struct dirent *e = ds->pending ? ds->pending : readdir(ds->d);
        ds->pending = 0;
        if (!e) { ds->eof = 1; break; }
        uint32_t namlen = e->d_namlen > 255 ? 255 : e->d_namlen;
        uint32_t reclen = (8 + namlen + 1 + 3) & ~3u;
        if (used + reclen > nbytes) { ds->pending = e; break; }
        uint32_t g = buf + used;
        S32(g, (uint32_t)e->d_ino ? (uint32_t)e->d_ino : 1);
        S16(g + 4, reclen);
        S8(g + 6, e->d_type);
        S8(g + 7, namlen);
        memset(HP(g + 8), 0, reclen - 8);
        memcpy(HP(g + 8), e->d_name, namlen);
        used += reclen;
        ds->pos++;
    }
    rv0 = used;
    return 0;
}

/* BPF descriptors (/dev/bpfN): ipconfigd sends and receives DHCP and ARP through them. The kernel
 * fills reads with little-endian struct bpf_hdr records, which the PowerPC guest reads big-endian. */
static uint8_t bpf_fds[1024];
static uint8_t kmem_fds[1024], kmem_opened;	/* /dev/mem, /dev/kmem: see kmem_open */
static void ip_swap(uint8_t *h) { uint8_t x = h[2]; h[2] = h[3]; h[3] = x; x = h[6]; h[6] = h[7]; h[7] = x; }
static uint8_t raw_fds[1024];	/* Dec 23: raw internet sockets; 2: IP_HDRINCL (traceroute). The kernel wants, and hands out, ip_len and ip_off in host order */
static uint8_t route_fds[1024];	/* PF_ROUTE sockets: configd/ipconfigd add the default route through them */
static void bpf_swap_read(uint8_t *b, long n) {
    for (long off = 0; off + 18 <= n; ) {
        uint32_t cap, hdr16; uint16_t hl;
        __builtin_memcpy(&cap, b + off + 8, 4); __builtin_memcpy(&hl, b + off + 16, 2); hdr16 = hl;
        for (int i = 0; i < 16; i += 4) { uint32_t v; __builtin_memcpy(&v, b + off + i, 4); v = __builtin_bswap32(v); __builtin_memcpy(b + off + i, &v, 4); }
        hl = __builtin_bswap16(hl); __builtin_memcpy(b + off + 16, &hl, 2);
        if (!hdr16) break;
        off += (hdr16 + cap + 3) & ~3L;
    }
}
/* PF_SYSTEM kernel-event sockets: configd's KernelEventMonitor learns link up/down and address changes from
 * them (and publishes State:/Network/Interface/<if>/Link + IPv4, which ipconfigd and IPMonitor wait on). The
 * kernel writes struct kern_event_msg in its own byte order: six u_long header words, then event data that
 * starts with struct net_event_data {u_long if_family, if_unit; char if_name[16]} for the network class;
 * KEV_INET_SUBCLASS adds kev_in_data's host-order u_longs ia_net..ia_subnetmask (in_addrs stay as they are). */
static uint8_t kev_fds[1024];
static void kev_swap_read(uint8_t *b, long n) {
    for (long off = 0; off + 24 <= n; ) {
        uint8_t *m = b + off;
        uint32_t w[6];
        __builtin_memcpy(w, m, 24);
        uint32_t total = w[0], cls = w[2], sub = w[3];
        for (int i = 0; i < 6; i++) { uint32_t v = __builtin_bswap32(w[i]); __builtin_memcpy(m + 4 * i, &v, 4); }
        #define KSW(o) do { if ((long)(o) + 4 <= (long)total && off + (long)(o) + 4 <= n) { uint32_t v_; __builtin_memcpy(&v_, m + (o), 4); v_ = __builtin_bswap32(v_); __builtin_memcpy(m + (o), &v_, 4); } } while (0)
        if (cls == 1 && (sub == 1 || sub == 2)) {	/* KEV_NETWORK_CLASS: INET / DL */
            KSW(24); KSW(28);
            if (sub == 1) { KSW(28 + 24); KSW(32 + 24); KSW(36 + 24); KSW(40 + 24); }	/* ia_net..ia_subnetmask */
        }
        #undef KSW
        static int kl; if (++kl <= 40) rt_log("[kev] class %u subclass %u code %u (%u bytes)\n", cls, sub, w[5], total);
        if (total < 24) break;
        off += total;
    }
}
#ifdef DARWIN1_KERNEL
static void ev_forget(int fd);
#else
static void ev_forget(int fd) { (void)fd; }	/* the kernel-event watcher exists only on Cheetah (DARWIN1_KERNEL) */
#endif
static void forget_fd(int fd) {
    ev_forget(fd);
    if (fd >= 0 && fd < 1024) bpf_fds[fd] = route_fds[fd] = kev_fds[fd] = kmem_fds[fd] = raw_fds[fd] = 0;
    if (fd >= 0 && fd < 1024 && dirs[fd]) { closedir(dirs[fd]->d); free(dirs[fd]); dirs[fd] = 0; }
}

/* ------------------------------------------------------------------ signals */
struct gsig { uint32_t handler, tramp, mask, flags; };
#ifndef SA_RESTART
#define SA_RESTART 0x0002	/* BSD; same value in the Darwin 1.x guest */
#endif
static struct gsig gsigs[32];
static volatile sig_atomic_t pending_sigs[32];
static volatile sig_atomic_t any_pending;
int rt_signal_pending(void) { return any_pending != 0; }	/* mach_darwin1.c: end long receives */

/* C.probe_jmp: a fault while probing memory (rt_cfm.c probe32, rt_core.c's stale-stack scan) goes on there. One per thread: it was one for
 * the whole program until Dec 22, and two threads probing at once sent one of them onto the other's stack (Internet Explorer quit at Print) */
/* crash reports must reach the disk: on the Mac the user powers off after "unexpectedly quit" and the buffer
 * cache (the report's last blocks) is lost */
static void crash_sync(void) {
#ifdef DARWIN1_KERNEL
    extern long long tiny_sc(long n, ...);
    tiny_sc(36L);
#else
    sync();
#endif
}
/* the background translator (rt_xlat.c) reads code the app may have unloaded meanwhile (IE's code fragments): a fault on its
 * thread drops the piece it was working on, never the app (Dec 21: this was "Internet Explorer has unexpectedly quit") */
jmp_buf rt_worker_jb;
volatile uintptr_t rt_worker_sp;	/* an address on that thread's stack; 0: no translator thread */
volatile uint32_t rt_worker_fault[2];	/* signal, host eip */
static void host_handler(int sig, int code, void *scp) {	/* BSD form: code = fault address (Cheetah kernel) */
    /* an access above 0xc0000000 is a protection fault here, which this kernel sends as SIGILL (code = EXC_I386_GPFLT);
     * the code cannot be trusted: kernels before power54 always gave 0, a SIGILL counted as an ordinary signal and the same
     * read faulted again without end (Dec 22: the translator thread of Internet Explorer, 20,000-75,000 faults a second,
     * until another thread faulted while SIGILL was blocked and the kernel ended the program). It is always a fault. */
    int fault = sig == SIGSEGV || sig == SIGBUS || sig == SIGILL;
    if (fault && C.probe_jmp) {
        jmp_buf *j = C.probe_jmp; C.probe_jmp = 0;
        sigset_t u; sigemptyset(&u); sigaddset(&u, sig); sigprocmask(SIG_UNBLOCK, &u, 0);
        _longjmp(*j, 1);
    }
    if (fault && rt_worker_sp && (((uintptr_t)&fault ^ rt_worker_sp) & ~(uintptr_t)(RT_STACK_ALIGN - 1)) == 0) {
        rt_worker_fault[0] = (uint32_t)sig; rt_worker_fault[1] = scp ? ((const uint32_t *)scp)[12] : 0;
        sigset_t u; sigemptyset(&u); sigaddset(&u, sig); sigprocmask(SIG_UNBLOCK, &u, 0);
        _longjmp(rt_worker_jb, 1);
    }
    if (fault) {	/* a fault inside translated code: report it, don't loop */
        static volatile int in_report;
        if (in_report++) { crash_sync(); _exit(128 + sig); }	/* faulted while reporting: just go */
        extern const char *rt_exec_path;
        {	/* Dec 21: Internet Explorer on the new launcher (LaunchCFMApp.ie): count its crashes; after two the
             * dispatcher (cheetah/cfmlaunch) goes back to the Dec 19 launcher. */
            extern int rt_ie_process;
            if (rt_ie_process) { int f = open("/Library/TenLives/ie-crashes", O_WRONLY | O_CREAT | O_APPEND, 0666); if (f >= 0) { write(f, "x", 1); close(f); } }
        }
        rt_log("[cheetah-rt] %s: %s in guest code: lr %08x ctr %08x cr %08x\n", rt_exec_path,
               sig == SIGSEGV ? "SIGSEGV" : sig == SIGBUS ? "SIGBUS" : "SIGILL", C.lr, C.ctr, C.cr);
        /* struct sigcontext (xnu-124 i386 sendsig): onstack, mask, eax, ebx, ecx, edx, edi, esi, ebp, esp, ss, eflags, eip */
        rt_log("[cheetah-rt] fault address %08x, host eip %08x\n", (uint32_t)code,
               scp ? ((const uint32_t *)scp)[12] : 0);
        crash_sync();
        for (int i = 0; i < 32; i += 4)
            rt_log("  r%-2d %08x %08x %08x %08x\n", i, C.r[i], C.r[i + 1], C.r[i + 2], C.r[i + 3]);
        for (int i = 0; i < 32; i += 2)
            rt_log("  f%-2d %08x%08x %08x%08x\n", i, (uint32_t)(C.f[i].u >> 32), (uint32_t)C.f[i].u,
                   (uint32_t)(C.f[i + 1].u >> 32), (uint32_t)C.f[i + 1].u);
        rt_log("[cheetah-rt] guest frames:");
        uint32_t sp = C.r[1];		/* user stack only: i386 user space ends at 0xc0000000 */
        for (int i = 0; i < 48 && sp && sp < 0xC0000000u && !(sp & 3); i++) { rt_log(" %08x", L32(sp + 8)); sp = L32(sp); }
        rt_log("\n");
        /* memory around the pointers in r3 / r8 / r11, and the stack-frame chain that would start 8 bytes below r3:
         * IE's Open Transport queue head is overwritten by a saved LR (a frame was pushed with r1 = queue - 8 by some
         * other thread); its back chain leads to that thread's real frames (boots 41-45). A fault while reading ends
         * the report (SIGSEGV unblocked: in_report -> _exit). */
        { sigset_t u; sigemptyset(&u); sigaddset(&u, SIGSEGV); sigaddset(&u, SIGBUS); sigprocmask(SIG_UNBLOCK, &u, 0); }
        uint32_t ptrs[3] = {C.r[3], C.r[8], C.r[11]};
        for (int k = 0; k < 3; k++) {
            uint32_t b = (ptrs[k] & ~3u) - 0x40;
            if (ptrs[k] < 0x2000 || ptrs[k] >= 0xBFFF0000u) continue;
            rt_log("[cheetah-rt] memory at %08x (r%d - 0x40):", b, k == 0 ? 3 : k == 1 ? 8 : 11);
            for (int i = 0; i < 48; i++) { if (!(i & 7)) rt_log("\n   %08x:", b + 4 * i); rt_log(" %08x", L32(b + 4 * i)); }
            rt_log("\n");
        }
        if (C.r[3] >= 0x2000 && C.r[3] < 0xBFFF0000u) {
            uint32_t fp = (C.r[3] & ~3u) - 8;
            rt_log("[cheetah-rt] stray frame chain from %08x:", fp);
            for (int i = 0; i < 32 && fp >= 0x2000 && fp < 0xBFFF0000u && !(fp & 3); i++) {
                uint32_t next = L32(fp), lr = L32(fp + 8);
                rt_log(" [%08x lr %08x]", fp, lr);
                if (next <= fp) break;
                fp = next;
            }
            rt_log("\n");
        }
        crash_sync();
        _exit(128 + sig);
    }
    pending_sigs[sig] = 1; any_pending = 1;
}

static jmp_buf *sigret_jmp;   /* active signal delivery, for sigreturn */

static int delivering;   /* a guest handler is running: hold further signals until it returns */
static void *deliver_cpu; static uint32_t deliver_sp;	/* on which thread, and where its stack stood */

/* Dec 23: a longjmp out of a guest handler (tcsh, sh, ftp... on Ctrl-C) never comes back to deliver_pending: `delivering` stayed set and no signal
 * was handled ever again (tcsh waited for a SIGCHLD that had come). sp: the stack pointer longjmp goes to. */
void rt_longjmp_signals(uint32_t sp) {
    if (!delivering || deliver_cpu != (void *)&C || sp < deliver_sp) return;
    sigret_jmp = 0;
    for (int s = 1; s < 32; s++) if (pending_sigs[s]) any_pending = 1;
    delivering = 0;
}

static void deliver_pending(void) {
    if (!any_pending || delivering) return;
    delivering = 1;
    any_pending = 0;
    for (int s = 1; s < 32; s++) {
        if (!pending_sigs[s]) continue;
        pending_sigs[s] = 0;
        uint32_t h = gsigs[s].handler;
        if (h <= 1) continue;
        cpu_t saved = C;
        deliver_cpu = (void *)&C; deliver_sp = C.r[1];
        C.r[1] = (C.r[1] - 224 - 256) & ~15u;   /* skip the ABI red zone */
        uint32_t args[3] = {(uint32_t)s, 0, 0};
        if (gsigs[s].flags & SA_SIGINFO) {
            uint32_t si = C.r[1] - 128;
            memset(HP(si), 0, 128);
            S32(si, (uint32_t)s);
            C.r[1] = si - 64;
            args[1] = si;
        }
        /* Darwin 1.x libc (Mac OS X 10.0) registers its own __sigtramp(sig, code, scp) with the
         * kernel; it calls the user handler and then sigreturn(scp) (syscall 103), which never
         * returns. Give it a zeroed sigcontext and unwind back here when sigreturn arrives. */
        uint32_t scp = (C.r[1] - 256) & ~15u;
        memset(HP(scp), 0, 256);
        C.r[1] = scp - 64;
        if (!(gsigs[s].flags & SA_SIGINFO)) args[2] = scp;
        if (rt_trace == 1) rt_log("[sig] deliver %d -> %08x\n", s, h);
        jmp_buf *outer = sigret_jmp, here;
        sigret_jmp = &here;
        if (_setjmp(here) == 0)
            rt_guest_call(h, 3, args);
        sigret_jmp = outer;
        C = saved;
    }
    delivering = 0;
    if (any_pending) deliver_pending();   /* signals that arrived while a handler ran */
}

void rt_raise_guest_signal(int sig) {
    if (sig > 0 && sig < 32 && gsigs[sig].handler > 1) {
        pending_sigs[sig] = 1; any_pending = 1;
        deliver_pending();
        return;
    }
    rt_fatal("guest signal %d with no handler", sig);
}

static int do_sigaction(int sig, uint32_t nsa, uint32_t osa) {
    if (sig <= 0 || sig >= 32) return EINVAL;
    struct gsig old = gsigs[sig];
    if (nsa) {
#ifdef GUEST_DARWIN1	/* Mac OS X 10.0: {handler (= libc __sigtramp), mask, flags} */
        struct gsig g = {L32(nsa), 0, L32(nsa + 4), L32(nsa + 8)};
#else
        struct gsig g = {L32(nsa), L32(nsa + 4), L32(nsa + 8), L32(nsa + 12)};
#endif
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        /* never let the kernel restart calls itself: a restarted wait4/read would never come back to
         * the runtime, so the guest handler would never run (configd's parent waited forever for the
         * SIGTERM its child sent). The runtime restarts the call after the handler instead. */
        sa.sa_flags = (int)(g.flags & ~(SA_SIGINFO | SA_RESTART));
        sigemptyset(&sa.sa_mask);
        for (int k = 1; k < 32; k++) if (g.mask & (1u << (k - 1))) sigaddset(&sa.sa_mask, k);
        sa.sa_handler = g.handler == 0 ? SIG_DFL : g.handler == 1 ? SIG_IGN : (void (*)(int))host_handler;
        if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL) sa.sa_handler = (void (*)(int))host_handler;	/* faults stay reportable */
        if (sig != SIGKILL && sig != SIGSTOP && sigaction(sig, &sa, 0) < 0) return errno;
        gsigs[sig] = g;
    }
    if (osa) {
        S32(osa, old.handler);
        S32(osa + 4, old.mask);
        S32(osa + 8, old.flags);
    }
    return 0;
}

/* ------------------------------------------------------------------ sysctl */
static int put_sysctl_int(uint32_t oldp, uint32_t oldlenp, int64_t v, int size) {
    if (oldlenp) {
        if (oldp && L32(oldlenp) < (uint32_t)size) return ENOMEM;
        if (oldp) { if (size == 8) S64(oldp, (uint64_t)v); else S32(oldp, (uint32_t)v); }
        S32(oldlenp, (uint32_t)size);
    }
    return 0;
}
static int put_sysctl_str(uint32_t oldp, uint32_t oldlenp, const char *s) {
    uint32_t n = (uint32_t)strlen(s) + 1;
    if (oldlenp) {
        if (oldp) {
            uint32_t cap = L32(oldlenp);
            if (cap < n) return ENOMEM;
            memcpy(HP(oldp), s, n);
        }
        S32(oldlenp, n);
    }
    return 0;
}


/* sysctl CTL_NET.PF_ROUTE (NET_RT_DUMP / NET_RT_IFLIST): the host kernel returns routing messages in its own
 * (little-endian) byte order; the translated code (Open Transport's interface list, IE boot 41) reads them
 * big-endian, got nonsense lengths, failed to bring networking up and crashed tearing it down. Convert in place:
 * header fields per message type (xnu-124 layouts), then sockaddr_dl's sdl_index; sockaddr_in is already in
 * network order. */
static void swap_route_msgs2(uint8_t *b, size_t len, int from_guest);
static void swap_route_msgs(uint8_t *b, size_t len) { swap_route_msgs2(b, len, 0); }
static void swap_route_msgs2(uint8_t *b, size_t len, int from_guest)
{
    size_t off = 0;
    while (off + 4 <= len) {
        uint8_t *m = b + off;
        uint16_t ml = from_guest ? (uint16_t)((m[0] << 8) | m[1]) : (uint16_t)(m[0] | (m[1] << 8));
        if (ml < 4 || off + ml > len) break;
        uint8_t type = m[3];
        size_t hl; uint32_t addrs;
#define SW16(o) do { uint8_t t_ = m[o]; m[o] = m[(o) + 1]; m[(o) + 1] = t_; } while (0)
#define SW32(o) do { uint32_t v_; memcpy(&v_, m + (o), 4); v_ = __builtin_bswap32(v_); memcpy(m + (o), &v_, 4); } while (0)
        if (type == 0xe) {				/* RTM_IFINFO: if_msghdr, 112 bytes */
            hl = 112; memcpy(&addrs, m + 4, 4);
            SW32(4); SW32(8); SW16(12);
            for (size_t o = 24; o < hl && o + 4 <= ml; o += 4) SW32(o);	/* if_data after its 7 u_chars */
        } else if (type == 0xc || type == 0xd) {	/* RTM_NEWADDR / RTM_DELADDR: ifa_msghdr, 20 bytes */
            hl = 20; memcpy(&addrs, m + 4, 4);
            SW32(4); SW32(8); SW16(12); SW32(16);
        } else if (type == 0xf || type == 0x10) {	/* RTM_NEWMADDR / RTM_DELMADDR: ifma_msghdr, 16 bytes */
            hl = 16; memcpy(&addrs, m + 4, 4);
            SW32(4); SW32(8); SW16(12);
        } else {					/* rt_msghdr, 92 bytes */
            hl = 92; memcpy(&addrs, m + 12, 4);
            SW16(4);
            for (size_t o = 8; o < hl && o + 4 <= ml; o += 4) SW32(o);
        }
        SW16(0);					/* msglen */
        if (from_guest) memcpy(&addrs, m + (hl == 92 ? 12 : 4), 4);	/* now host order */
        for (size_t o = hl; o + 2 <= ml && addrs; ) {	/* the sockaddrs, one per bit in addrs */
            uint8_t sl = m[o], fam = m[o + 1];
            if (fam == 18 && sl >= 4 && o + 4 <= ml) SW16(o + 2);	/* AF_LINK: sdl_index */
            o += sl ? ((sl + 3) & ~3u) : 4;
            addrs &= addrs - 1;
        }
#undef SW16
#undef SW32
        off += ml;
    }
}

/* what kind of Mac this really is: "MacBookPro8,1" (the kernel has it from the firmware, since power52), else a 2001 name */
const char *rt_hw_model(void) {
    static char id[64];
    if (!id[0]) {
        int m[2] = {CTL_HW, 2}; size_t l = sizeof id - 1;
        int ok = sysctl(m, 2, id, &l, 0, 0) >= 0, comma = 0;
        for (int i = 0; ok && i < (int)sizeof id && id[i]; i++) comma |= id[i] == ',';	/* a real model name, not "i386" */
        if (!comma) memcpy(id, "PowerMac3,6", 12);
    }
    return id;
}

/* kern.proc (ps, w, top, Process Viewer, killall ...): struct kinfo_proc has 488 bytes in our kernel and 492 on a PowerPC, whose lock at
 * offset 204 has one word more; everything behind it is 4 bytes further on. Dec 23: until then the entries went through as they were and every
 * program that lists processes showed nonsense. */
enum { KP_HOST = 488, KP_GUEST = 492 };
static void put_kinfo_proc(uint32_t to, const uint8_t *k) {
    memset(HP(to), 0, KP_GUEST);
    for (int o = 0; o < KP_HOST; ) {
        int g = o < 240 ? o : o + 4;
        if (o == 104 || o == 112 || o == 120) { uint64_t v; memcpy(&v, k + o, 8); S64(to + g, v); o += 8; }		/* p_uticks, p_sticks, p_iticks */
        else if (o == 20 || (o >= 160 && o < 180) || (o >= 436 && o < 444) || (o >= 460 && o < 472)) { memcpy(HP(to + g), k + o, 4); o += 4; }	/* p_stat; p_priority ... p_comm; e_wmesg; e_login */
        else if (o == 188 || o == 252 || o == 304 || o == 420 || o == 448 || o == 452) {				/* pairs of shorts */
            uint16_t v[2]; memcpy(v, k + o, 4); S16(to + g, v[0]); S16(to + g + 2, v[1]); o += 4; }
        else { uint32_t v; memcpy(&v, k + o, 4); S32(to + g, v); o += 4; }
    }
}
static int sysctl_procs(int *mib, int namelen, uint32_t oldp, uint32_t oldlenp) {
    uint32_t room = oldlenp && oldp ? L32(oldlenp) / KP_GUEST : 0; size_t hl = (size_t)room * KP_HOST;
    if (!oldp || !room) { hl = 0; if (sysctl(mib, namelen, 0, &hl, 0, 0) < 0) return errno; if (oldlenp) S32(oldlenp, (uint32_t)(hl / KP_HOST * KP_GUEST)); return oldp ? ENOMEM : 0; }
    size_t sz = (hl + 4095) & ~(size_t)4095; uint8_t *b = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0); if (b == MAP_FAILED) return ENOMEM;
    int e = sysctl(mib, namelen, b, &hl, 0, 0) < 0 ? errno : 0;
    if (!e || e == ENOMEM) { uint32_t n = (uint32_t)(hl / KP_HOST); if (n > room) n = room; for (uint32_t i = 0; i < n; i++) put_kinfo_proc(oldp + i * KP_GUEST, b + i * KP_HOST); S32(oldlenp, n * KP_GUEST); }
    munmap(b, sz); return e;
}
/* structures of a few words that the generic code below leaves alone (more than 8 bytes): 1 = every word is to be turned round, 2 = with exceptions */
static int sysctl_struct(const int *mib, int namelen, size_t n) {
    if (mib[0] == 1 && namelen == 2 && mib[1] == 12 && n == 20) return 1;				/* kern.clockrate */
    if (mib[0] == 2 && namelen == 2 && (mib[1] == 2 || mib[1] == 4) && n == 16) return 1;	/* vm.loadavg, vm.machfactor */
    if (mib[0] == 2 && namelen == 2 && mib[1] == 1 && n == 48) return 2;				/* vm.vmmeter: five shorts, then words */
    if (mib[0] == 3 && namelen >= 3 && mib[1] == 0 && mib[2] == 2 && n == 40) return 3;		/* vfs.conf: a name in the second to fifth word */
    return 0;
}
static int do_sysctl(uint32_t namep, uint32_t namelen, uint32_t oldp, uint32_t oldlenp, uint32_t newp, uint32_t newlen) {
    int mib[CTL_MAXNAME];
    if (namelen > CTL_MAXNAME || namelen < 1) return EINVAL;
    for (uint32_t i = 0; i < namelen; i++) mib[i] = (int)L32(namep + 4 * i);
    if (rt_trace) rt_log("[sysctl] %d.%d.%d\n", mib[0], namelen > 1 ? mib[1] : -1, namelen > 2 ? mib[2] : -1);
    if (mib[0] == CTL_HW && namelen == 2) {
        switch (mib[1]) {
        case 1: return put_sysctl_str(oldp, oldlenp, "Power Macintosh");          /* HW_MACHINE */
        case 2: return put_sysctl_str(oldp, oldlenp, rt_hw_model());              /* HW_MODEL */
        case 3: case 25: return put_sysctl_int(oldp, oldlenp, 1, 4);              /* HW_NCPU, HW_AVAILCPU */
        case 4: return put_sysctl_int(oldp, oldlenp, 4321, 4);                    /* HW_BYTEORDER */
#ifdef TL_PENTIUM3
        case 5: case 6: case 24: {
            /* XNU 124 exports physical and non-wired memory as 32-bit values. */
            int query[2] = {CTL_HW, mib[1] == 24 ? 5 : mib[1]};
            uint32_t bytes = 0;
            size_t size = sizeof bytes;
            if (sysctl(query, 2, &bytes, &size, 0, 0) < 0) return errno;
            return put_sysctl_int(oldp, oldlenp, bytes, mib[1] == 24 ? 8 : 4);
        }
#else
        case 5: case 6: return put_sysctl_int(oldp, oldlenp, 0x40000000, 4);      /* HW_PHYSMEM, HW_USERMEM */
        case 24: return put_sysctl_int(oldp, oldlenp, 0x40000000, 8);             /* HW_MEMSIZE */
#endif
        case 7: return put_sysctl_int(oldp, oldlenp, 4096, 4);                    /* HW_PAGESIZE */
        case 13: return put_sysctl_int(oldp, oldlenp, 0, 4);                      /* HW_VECTORUNIT: no AltiVec */
        case 15: return put_sysctl_int(oldp, oldlenp, 1000000000, 4);             /* HW_CPU_FREQ */
        case 16: return put_sysctl_int(oldp, oldlenp, 133000000, 4);              /* HW_BUS_FREQ */
        case 17: return put_sysctl_int(oldp, oldlenp, 32, 4);                     /* HW_CACHELINE */
        case 23: return put_sysctl_int(oldp, oldlenp, (int64_t)GUEST_TB_FREQ, 4); /* HW_TB_FREQ */
        }
    }
    if (mib[0] == CTL_KERN && namelen == 2) {
        switch (mib[1]) {
        case KERN_OSTYPE: return put_sysctl_str(oldp, oldlenp, "Darwin");
        case KERN_OSRELEASE: return put_sysctl_str(oldp, oldlenp, "1.3.2");	/* Cheetah (10.0.x) = Darwin 1.3 */
        case KERN_VERSION: return put_sysctl_str(oldp, oldlenp,
            "Darwin Kernel Version 1.3.2: Cheetah x86; root:xnu/xnu-124.7.RELEASE_I386");
        case KERN_OSREV: return put_sysctl_int(oldp, oldlenp, 199506, 4);
        case KERN_USRSTACK: return put_sysctl_int(oldp, oldlenp, 0xC0000000u, 4);
        case KERN_BOOTTIME: {
            struct timeval tv; size_t l = sizeof tv; int m[2] = {CTL_KERN, KERN_BOOTTIME};
            sysctl(m, 2, &tv, &l, 0, 0);
            if (oldp) put_timeval(oldp, &tv);
            if (oldlenp) S32(oldlenp, 8);
            return 0;
        }
        }
    }
    if (mib[0] == CTL_KERN && namelen >= 3 && mib[1] == 14 /* KERN_PROC */ && !newp) return sysctl_procs(mib, (int)namelen, oldp, oldlenp);
    /* generic forward: name2oid / strings / ints */
    size_t hlen = oldlenp ? L32(oldlenp) : 0;
    void *hold = oldp ? HP(oldp) : 0;
    void *hnew = newp ? HP(newp) : 0;
    char tmpname[256];
    if (mib[0] == 0 && namelen >= 2 && mib[1] == 3 && newp) { /* sysctlbyname name2oid */
        size_t n = newlen < 255 ? newlen : 255;
        memcpy(tmpname, HP(newp), n); tmpname[n] = 0;
        hnew = tmpname;
    }
    /* integer values being set (kern.securelevel, kern.maxfiles, ...) arrive big-endian: swap them, as the
     * values read back are. Strings (hostname, domain names) stay as they are. */
    uint64_t newint;
    if (newp && mib[0] != 0 && (newlen == 4 || newlen == 8) &&
        !(mib[0] == CTL_KERN && namelen == 2 && (mib[1] == 10 /* KERN_HOSTNAME */ || mib[1] == 22 /* KERN_DOMAINNAME */))) {
        if (newlen == 4) { uint32_t v = __builtin_bswap32(*(uint32_t *)HP(newp)); memcpy(&newint, &v, 4); }
        else newint = __builtin_bswap64(*(uint64_t *)HP(newp));
        hnew = &newint;
    }
    if (sysctl(mib, namelen, hold, oldlenp ? &hlen : 0, hnew, newlen) < 0) return errno;
    if (oldlenp) S32(oldlenp, (uint32_t)hlen);
    if (mib[0] == 4 && namelen >= 2 && mib[1] == 17) {	/* CTL_NET.PF_ROUTE: routing messages */
        if (hold && hlen) swap_route_msgs((uint8_t *)hold, hlen);
        return 0;
    }
    { int k = oldp ? sysctl_struct(mib, namelen, hlen) : 0;
      if (k) { for (uint32_t o = 0; o < hlen; o += 4) { uint32_t v; memcpy(&v, HP(oldp + o), 4); if (k == 3 && o >= 4 && o < 20) continue;
                   if (k == 2 && o < 12) { S16(oldp + o, (uint16_t)v); S16(oldp + o + 2, (uint16_t)(v >> 16)); } else S32(oldp + o, v); }
               return 0; } }
    if (oldp && hlen && (hlen % 4) == 0 && (mib[0] == 0 || hlen <= 8)) {
        if (hlen == 8 && mib[0] != 0) S64(oldp, *(uint64_t *)hold);
        else for (size_t i = 0; i < hlen; i += 4) { uint32_t *p = (uint32_t *)HP(oldp + i); *p = __builtin_bswap32(*p); }
    }
    return 0;
}

/* ------------------------------------------------------------------ ioctl */
static int do_ioctl(int fd, uint32_t req, uint32_t arg) {
    switch (req) {
    case 0x402c7413: { struct termios t; if (tcgetattr(fd, &t) < 0) return errno; put_termios(arg, &t); return 0; }
    case 0x802c7414: case 0x802c7415: case 0x802c7416: {
        struct termios t; get_termios(arg, &t);
        int how = req == 0x802c7414 ? TCSANOW : req == 0x802c7415 ? TCSADRAIN : TCSAFLUSH;
        return tcsetattr(fd, how, &t) < 0 ? errno : 0;
    }
    case 0x40087468: { struct winsize w; if (ioctl(fd, TIOCGWINSZ, &w) < 0) return errno;
        S16(arg, w.ws_row); S16(arg + 2, w.ws_col); S16(arg + 4, w.ws_xpixel); S16(arg + 6, w.ws_ypixel); return 0; }
    case 0x80087467: { struct winsize w = {L16(arg), L16(arg + 2), L16(arg + 4), L16(arg + 6)};
        return ioctl(fd, TIOCSWINSZ, &w) < 0 ? errno : 0; }
    case 0x40047477: { pid_t p = tcgetpgrp(fd); if (p < 0) return errno; S32(arg, (uint32_t)p); return 0; }
    case 0x80047476: return tcsetpgrp(fd, (pid_t)L32(arg)) < 0 ? errno : 0;
    case 0x4004667f: { int n; if (ioctl(fd, FIONREAD, &n) < 0) return errno; S32(arg, (uint32_t)n); return 0; }
    case 0x8004667e: { int n = (int)L32(arg); return ioctl(fd, FIONBIO, &n) < 0 ? errno : 0; }
    case 0x20006601: return ioctl(fd, FIOCLEX) < 0 ? errno : 0;
    case 0x20006602: return ioctl(fd, FIONCLEX) < 0 ? errno : 0;
    case 0x20007461: return ioctl(fd, TIOCSCTTY) < 0 ? errno : 0;
    case 0x4004741a: { int d; if (ioctl(fd, 0x4004741a, &d) < 0) return errno; S32(arg, (uint32_t)d); return 0; }	/* TIOCGETD */
    case 0x8004741b: { int d = (int)L32(arg); return ioctl(fd, 0x8004741b, &d) < 0 ? errno : 0; }		/* TIOCSETD */
    }
    if (((req >> 8) & 0xff) == 'e' && (req & 0xff) >= 1 && (req & 0xff) <= 3) {	/* SIOCGKEVID / SIOCSKEVFILT / SIOCGKEVFILT */
        uint32_t len = (req >> 16) & 0x1fff, w[4] = {0, 0, 0, 0};
        if (len > sizeof w || (len & 3)) return ENOTTY;
        if (req & 0x80000000) for (uint32_t i = 0; i < len / 4; i++) w[i] = L32(arg + 4 * i);
        if (ioctl(fd, req, w) < 0) { rt_log("[kev] fd %d ioctl %08x -> errno %d\n", fd, req, errno); return errno; }
        if (req & 0x40000000) for (uint32_t i = 0; i < len / 4; i++) S32(arg + 4 * i, w[i]);
        if ((req & 0xff) == 2) rt_log("[kev] fd %d filter vendor %u class %u subclass %u\n", fd, w[0], w[1], w[2]);
        if (fd >= 0 && fd < 1024) kev_fds[fd] = 1;
        return 0;
    }
    if (((req >> 8) & 0xff) == 'B') {	/* BPF: words are host-endian in the kernel */
        uint32_t cmd = req & 0xff, len = (req >> 16) & 0x1fff;
        if (cmd == 103) {	/* BIOCSETF {u_int bf_len; struct bpf_insn *bf_insns} */
            static struct { uint16_t code; uint8_t jt, jf; uint32_t k; } ins[512];
            struct { uint32_t len; void *p; } prog;
            uint32_t cnt = L32(arg), gp = L32(arg + 4);
            if (cnt > 512) return EINVAL;
            for (uint32_t i = 0; i < cnt; i++) {
                uint32_t g = gp + 8 * i;
                ins[i].code = L16(g); ins[i].jt = *(uint8_t *)HP(g + 2); ins[i].jf = *(uint8_t *)HP(g + 3); ins[i].k = L32(g + 4);
            }
            prog.len = cnt; prog.p = gp ? ins : 0;
            rt_log("[bpf] fd %d BIOCSETF %u insns\n", fd, cnt);
            return ioctl(fd, req, &prog) < 0 ? errno : 0;
        }
        uint8_t b[64];
        if (len > sizeof b) return ENOTTY;
        if (req & 0x80000000) __builtin_memcpy(b, HP(arg), len);
        int words = cmd != 107 && cmd != 108 && cmd != 113;	/* ifreq: name only; version: two shorts */
        #define BSWAPALL() do { if (words) for (uint32_t i = 0; i + 4 <= len; i += 4) { uint32_t v; __builtin_memcpy(&v, b + i, 4); v = __builtin_bswap32(v); __builtin_memcpy(b + i, &v, 4); } } while (0)
        if (req & 0x80000000) BSWAPALL();
        if (ioctl(fd, req, len ? (void *)b : 0) < 0) { rt_log("[bpf] fd %d ioctl %08x -> errno %d\n", fd, req, errno); return errno; }
        if (cmd == 108) bpf_fds[fd & 1023] = 1;
        if (req & 0x40000000) {
            BSWAPALL();
            if (cmd == 113) for (int i = 0; i < 4; i += 2) { uint16_t v; __builtin_memcpy(&v, b + i, 2); v = __builtin_bswap16(v); __builtin_memcpy(b + i, &v, 2); }
            __builtin_memcpy(HP(arg), b, len);
        }
        return 0;
    }
#ifdef DARWIN1_KERNEL
    if (((req >> 8) & 0xff) == 'd') {	/* disk ioctls (bsd/dev/disk.h): DKIOCEJECT, DKIOCGETBLOCKSIZE / COUNT,
                                         * DKIOCISFORMATTED / ISWRITABLE, DKIOCGETLOCATION ... -- int arguments are
                                         * host-endian in the kernel. Without them hfs.util, newfs_hfs, fsck_hfs and
                                         * MediaKit (Disk Utility, Installer) could not size a disk: hfs.util probes
                                         * failed (FSUR_IO_FAIL), Partition wrote zeros and no map, autodiskmount's
                                         * eject got ENOTTY. */
        uint32_t len = (req >> 16) & 0x1fff;
        uint8_t b[256];
        if (len > sizeof b) return ENOTTY;
        if (len && (req & 0x80000000)) __builtin_memcpy(b, HP(arg), len);
        if (len == 4 && (req & 0x80000000)) { uint32_t v; __builtin_memcpy(&v, b, 4); v = __builtin_bswap32(v); __builtin_memcpy(b, &v, 4); }
        if (len == 8 && (req & 0x80000000)) { uint64_t v; __builtin_memcpy(&v, b, 8); v = __builtin_bswap64(v); __builtin_memcpy(b, &v, 8); }
        if (ioctl(fd, req, len ? (void *)b : 0) < 0) { int e = errno; rt_log("[ioctl] disk fd %d %08x -> errno %d\n", fd, req, e); return e; }
        if (len && (req & 0x40000000)) {
            if (len == 4) { uint32_t v; __builtin_memcpy(&v, b, 4); v = __builtin_bswap32(v); __builtin_memcpy(b, &v, 4); }
            if (len == 8) { uint64_t v; __builtin_memcpy(&v, b, 8); v = __builtin_bswap64(v); __builtin_memcpy(b, &v, 8); }
            __builtin_memcpy(HP(arg), b, len);
        }
        return 0;
    }
    if (((req >> 8) & 0xff) == 'i') {	/* network interface ioctls: struct ifreq / ifaliasreq / ifconf */
        uint8_t b[128];
        uint32_t len = (req >> 16) & 0x1fff;
        if (len > sizeof b) return ENOTTY;
        __builtin_memcpy(b, HP(arg), len);
        uint32_t cmd = req & 0xff;
        #define SW16(o) do { uint16_t v; __builtin_memcpy(&v, b + (o), 2); v = __builtin_bswap16(v); __builtin_memcpy(b + (o), &v, 2); } while (0)
        #define SW32(o) do { uint32_t v; __builtin_memcpy(&v, b + (o), 4); v = __builtin_bswap32(v); __builtin_memcpy(b + (o), &v, 4); } while (0)
        int flags16 = cmd == 0x10 || cmd == 0x11;			/* S/GIFFLAGS: short ifr_flags */
        if (cmd == 0x38) {						/* SIOCGIFMEDIA: struct ifmediareq, 5 ints + int *ulist */
            uint32_t gl = L32(arg + 36), cnt = L32(arg + 32);
            static int ul[64];
            if (cnt > 64) cnt = 64;
            for (int o = 16; o < 36; o += 4) SW32(o);
            uint32_t hp = gl ? (uint32_t)(uintptr_t)ul : 0;
            __builtin_memcpy(b + 32, &cnt, 4); __builtin_memcpy(b + 36, &hp, 4);
            if (ioctl(fd, req, b) < 0) return errno;
            uint32_t rc; __builtin_memcpy(&rc, b + 32, 4);
            for (int o = 16; o < 36; o += 4) SW32(o);
            __builtin_memcpy(b + 36, &gl, 4);
            if (gl) { uint32_t m = rc < cnt ? rc : cnt; for (uint32_t i = 0; i < m; i++) S32(gl + 4 * i, (uint32_t)ul[i]); }
            __builtin_memcpy(HP(arg), b, 40);
            static int ml; uint32_t st; __builtin_memcpy(&st, b + 24, 4);
            if (++ml <= 20) rt_log("[ioctl] SIOCGIFMEDIA %s -> status %08x count %u\n", (char *)b, __builtin_bswap32(st), rc);
            return 0;
        }
        int int32 = cmd == 0x17 || cmd == 0x18 || cmd == 0x33 || cmd == 0x34 || cmd == 0x35 || cmd == 0x36 || cmd == 0x37;	/* metric, mtu, phys, media */
        int conf = cmd == 0x24;						/* SIOCGIFCONF: {int len; char *buf} */
        if (flags16) SW16(16); if (int32) SW32(16); if (conf) { SW32(0); SW32(4); }
        if (ioctl(fd, req, b) < 0) return errno;
        if (flags16) SW16(16); if (int32) SW32(16); if (conf) { SW32(0); SW32(4); }
        if (req & 0x40000000) __builtin_memcpy(HP(arg), b, len);
        return 0;
    }
#endif
    if (rt_trace) rt_log("[ioctl] unhandled fd=%d req=%08x\n", fd, req);
    return ENOTTY;
}

/* ------------------------------------------------------------------ mmap */
static int do_mmap(uint32_t addr, uint32_t len, int prot, int flags, int fd, int64_t pos) {
#ifdef DARWIN1_KERNEL
    /* real kernel, identity-mapped guest: map exactly what the guest asked for, so MAP_SHARED files and
     * POSIX shared memory (WindowServer <-> clients) are genuinely shared */
    {
        /* PPC user space reaches 0xffffffff, i386 user space ends at 0xc0000000: a fixed mapping up there
         * (pbs puts the pasteboard at 0xff001000) goes wherever the kernel finds room */
        if (addr >= 0xc0000000u) addr -= RT_HIGH_SHIFT;	/* pbs: 0xff001000 -> 0x9f001000 (see rt.h) */
        else if ((flags & MAP_FIXED) && (uint64_t)addr + len > 0xc0000000u) { flags &= ~MAP_FIXED; addr = 0; }
        void *p = mmap((void *)(uintptr_t)addr, len, prot, flags, fd, pos);
        if (p == MAP_FAILED) return errno;
        rv0 = (uint32_t)(uintptr_t)p;
        return 0;
    }
#endif
    int err;
    int fixed = flags & MAP_FIXED;
    uint32_t g = rt_guest_vm_allocate(len, addr, !fixed, &err);
    if (err) return ENOMEM;
    if (!(flags & MAP_ANON) && fd >= 0) {
        ssize_t n = pread(fd, HP(g), len, pos);
        if (n < 0) { rt_guest_vm_deallocate(g, len); return errno; }
    }
    (void)prot;
    rv0 = g;
    return 0;
}

/* ------------------------------------------------------------------ BSD dispatch */

#ifndef DARWIN1_KERNEL
static int fs_trace(void) { return 0; }	/* host test harness: no /.cheetah_trace */
#endif
#ifdef DARWIN1_KERNEL
/* Darwin 1.x (Mac OS X 10.0) calls passed straight to xnu-124. Socket addresses need no swapping:
 * sa_len/sa_family are bytes and port/address fields are already network (big-endian) order. */
extern long long tiny_sc(long n, ...);
extern int tiny_err;
#define RAW(...) do { long long _r = tiny_sc(__VA_ARGS__); if (tiny_err) return tiny_err; rv0 = (uint32_t)_r; rv1 = (uint32_t)((uint64_t)_r >> 32); return 0; } while (0)

static int hfs_mount_data(uint32_t g, uint8_t *out) {   /* struct hfs_mount_args, 132 bytes */
    __builtin_memcpy(out, HP(g), 132);
    for (int o = 0; o < 132; o += 4) {
        if (o == 20 || o == 112) {      /* ex_anon.cr_ngroups (short), hfs_mask (mode_t = u_int16) */
            uint16_t v; __builtin_memcpy(&v, out + o, 2); v = __builtin_bswap16(v); __builtin_memcpy(out + o, &v, 2);
            continue;
        }
        uint32_t v; __builtin_memcpy(&v, out + o, 4); v = __builtin_bswap32(v); __builtin_memcpy(out + o, &v, 4);
    }
    return 0;
}


/* getattrlist / setattrlist (Darwin 1.x 220/221). The attribute buffer is packed in bit order per
 * group (common, volume, directory, file, fork); every attribute gets its own conversion.
 * Kinds: 'w' 32-bit, 'q' 64-bit, 'p' two 32-bit words (fsid, objid, timespec, attrreference),
 * 'r' raw bytes (Finder info is stored big-endian on disk and passed through), 'n' N 32-bit words. */
struct attrdesc { uint32_t bit; char kind; uint8_t size; };
static const struct attrdesc attr_cmn[] = {
    {0x1,'p',8},{0x2,'w',4},{0x4,'p',8},{0x8,'w',4},{0x10,'w',4},{0x20,'p',8},{0x40,'p',8},{0x80,'p',8},
    {0x100,'w',4},{0x200,'p',8},{0x400,'p',8},{0x800,'p',8},{0x1000,'p',8},{0x2000,'p',8},{0x4000,'r',32},
    {0x8000,'w',4},{0x10000,'w',4},{0x20000,'w',4},{0x40000,'w',4},{0x80000,'w',4},{0x100000,'p',8},{0x200000,'w',4},{0,0,0}};
static const struct attrdesc attr_vol[] = {
    {0x1,'w',4},{0x2,'w',4},{0x4,'q',8},{0x8,'q',8},{0x10,'q',8},{0x20,'q',8},{0x40,'q',8},{0x80,'w',4},
    {0x100,'w',4},{0x200,'w',4},{0x400,'w',4},{0x800,'w',4},{0x1000,'p',8},{0x2000,'p',8},{0x4000,'w',4},
    {0x8000,'p',8},{0x10000,'q',8},{0x20000,'n',32},{0x40000000,'n',40},{0,0,0}};
static const struct attrdesc attr_dir[] = {{0x1,'w',4},{0x2,'w',4},{0x4,'w',4},{0,0,0}};
static const struct attrdesc attr_file[] = {
    {0x1,'w',4},{0x2,'q',8},{0x4,'q',8},{0x8,'w',4},{0x10,'w',4},{0x20,'w',4},{0x40,'w',4},{0x80,'w',4},
    {0x100,'p',8},{0x200,'q',8},{0x400,'q',8},{0x800,'n',64},{0x1000,'q',8},{0x2000,'q',8},{0x4000,'n',64},{0,0,0}};
static const struct attrdesc attr_fork[] = {{0x1,'q',8},{0x2,'q',8},{0,0,0}};

static uint32_t attr_group_size(const struct attrdesc *t, uint32_t mask) {
    uint32_t n = 0;
    for (; t->bit; t++) if (mask & t->bit) n += t->size;
    return n;
}
static uint32_t attr_group_swap(const struct attrdesc *t, uint32_t mask, uint32_t p) {
    for (; t->bit; t++) {
        if (!(mask & t->bit)) continue;
        switch (t->kind) {
        case 'w': S32(p, *(uint32_t *)HP(p)); break;
        case 'p': S32(p, *(uint32_t *)HP(p)); S32(p + 4, *(uint32_t *)HP(p + 4)); break;
        case 'q': { uint64_t v; __builtin_memcpy(&v, HP(p), 8); v = __builtin_bswap64(v); __builtin_memcpy(HP(p), &v, 8); break; }
        case 'n': for (uint32_t i = 0; i < t->size; i += 4) S32(p + i, *(uint32_t *)HP(p + i)); break;
        default: break;
        }
        p += t->size;
    }
    return p;
}
/* native attribute buffer at buf -> big-endian, using the requested masks (al = native attrlist) */
static void attrbuf_to_guest(uint32_t buf, const uint32_t m[5]) {
    uint32_t len = *(uint32_t *)HP(buf);
    S32(buf, len);
    uint32_t fixed_file = 4 + attr_group_size(attr_cmn, m[0]) + attr_group_size(attr_vol, m[1]) + attr_group_size(attr_file, m[3]) + attr_group_size(attr_fork, m[4]);
    uint32_t fixed_dir = 4 + attr_group_size(attr_cmn, m[0]) + attr_group_size(attr_vol, m[1]) + attr_group_size(attr_dir, m[2]);
    /* HFS packs directory attributes only for directories and file/fork attributes only for files */
    int is_dir = m[2] && !m[3] ? 1 : (m[3] && !m[2] ? 0 : (len >= fixed_dir && len < fixed_file));
    if (m[0] & 0x8) {	/* ATTR_CMN_OBJTYPE known: use it (VDIR == 2) */
        uint32_t off = 4;
        for (const struct attrdesc *t = attr_cmn; t->bit && t->bit < 0x8; t++) if (m[0] & t->bit) off += t->size;
        is_dir = *(uint32_t *)HP(buf + off) == 2;
    }
    (void)fixed_file;
    uint32_t p = buf + 4;
    p = attr_group_swap(attr_cmn, m[0], p);
    p = attr_group_swap(attr_vol, m[1], p);
    if (is_dir) p = attr_group_swap(attr_dir, m[2], p);
    else { p = attr_group_swap(attr_file, m[3], p); attr_group_swap(attr_fork, m[4], p); }
}
static void attrlist_from_guest(uint32_t g, uint32_t al[6]) {	/* {count|reserved, 5 masks} native */
    al[0] = (uint32_t)L16(g) | ((uint32_t)L16(g + 2) << 16);
    for (int i = 0; i < 5; i++) al[1 + i] = L32(g + 4 + 4 * i);
}


/* TenLives diagnostics: file-system queries made by the Installer go to the console */
extern const char *rt_exec_path;
static int fs_trace(void) {
    return 0;	/* diagnostics off (found: the kernel zeroed 64-bit OSNumbers) */
    static int v = -1;
    if (v < 0) { const char *p = rt_exec_path; v = 0; for (; p && *p; p++) if (p[0] == 'I' && p[1] == 'n' && p[2] == 's' && p[3] == 't' && p[4] == 'a') v = 1; }
    return v;
}
/* ---- OT socket events (see case 231) */
#ifndef FD_SET
#define FD_ZERO(s) memset((s), 0, sizeof *(s))
#define FD_SET(fd, s) ((s)->fds_bits[(fd) / 32] |= (int32_t)(1u << ((fd) % 32)))
#define FD_ISSET(fd, s) (((s)->fds_bits[(fd) / 32] >> ((fd) % 32)) & 1)
#endif
#ifndef FIONREAD
#define FIONREAD 0x4004667f
#endif
#define EVW_MAX 256
static struct { int fd, mask, conn, used; uint32_t data; } evw[EVW_MAX];
static volatile int evw_lock;
static void evw_acq(void) { RT_LOCK(evw_lock); }
static void evw_rel(void) { __sync_lock_release(&evw_lock); }
static void ev_forget(int fd) { evw_acq(); for (int i = 0; i < EVW_MAX; i++) if (evw[i].used && evw[i].fd == fd) evw[i].used = 0; evw_rel(); }
static int ev_connected(int fd) { uint8_t sa[128]; uint32_t l = sizeof sa; tiny_sc(31L, fd, (uint32_t)(uintptr_t)sa, (uint32_t)(uintptr_t)&l); return !tiny_err; }
static int ev_watch(uint32_t num, uint32_t req, uint32_t mask) {
    uint32_t type = L32(req), fd = L32(req + 4), data = L32(req + 8);
    if (type != 1) return EINVAL;
    if ((int)fd < 0 || fd >= 1024) return EBADF;
    int e = 0;
    evw_acq();
    int k = -1;
    for (int i = 0; i < EVW_MAX; i++) if (evw[i].used && evw[i].fd == (int)fd) { k = i; break; }
    if (num == 231) {
        if (k >= 0) e = EINVAL;
        else {
            for (int i = 0; i < EVW_MAX; i++) if (!evw[i].used) { k = i; break; }
            if (k < 0) e = ENOMEM;
            else { evw[k].used = 1; evw[k].fd = (int)fd; evw[k].data = data; evw[k].mask = (int)(mask & 0xf); evw[k].conn = -1; }
        }
    } else {
        if (k < 0) e = EINVAL;
        else if (mask == 8) evw[k].used = 0;				/* EV_RM */
        else { evw[k].mask = (int)(mask & 0xf); evw[k].data = data ? data : evw[k].data; }
    }
    evw_rel();
    static int el; if (++el <= 30 || e) rt_log("[ev] %s fd %u mask %x -> %d\n", num == 231 ? "watchevent" : "modwatch", fd, mask, e);
    return e;
}
/* Dec 23: thread_abort (AppleFileServer stops its waiting threads that way) ends waitevent with EINTR. The kernel drops an abort that
 * comes while this loop is between two selects, so the runtime also notes the aborted threads (mach_darwin1.c). */
volatile uint32_t rt_aborts, rt_abort_ports[16];
static int ev_aborted(uint32_t *seen) {
    extern long tiny_mach(long n, ...);
    if (*seen == rt_aborts) return 0;
    *seen = rt_aborts;
    uint32_t me = (uint32_t)tiny_mach(-27);		/* mach_thread_self */
    for (int i = 0; i < 16; i++) if (me && __sync_bool_compare_and_swap(&rt_abort_ports[i], me, 0)) return 1;
    return 0;
}
static int ev_wait(uint32_t req, uint32_t tvp) {
    uint32_t seen = rt_aborts;
    long long left_us = -1;
    if (tvp) left_us = (long long)L32(tvp) * 1000000 + L32(tvp + 4);
    for (;;) {
        fd_set rs, ws, xs; FD_ZERO(&rs); FD_ZERO(&ws); FD_ZERO(&xs); int nfd = 0, any = 0;
        evw_acq();
        for (int i = 0; i < EVW_MAX; i++) if (evw[i].used && evw[i].mask) {
            int fd = evw[i].fd; any = 1;
            if (evw[i].mask & 1) FD_SET(fd, &rs);
            if (evw[i].mask & 2) FD_SET(fd, &ws);
            if (evw[i].mask & 4) FD_SET(fd, &xs);
            if (fd + 1 > nfd) nfd = fd + 1;
        }
        evw_rel();
        long long slice = left_us < 0 || left_us > 20000 ? 20000 : left_us;
        struct timeval tv; tv.tv_sec = 0; tv.tv_usec = (int)slice;
        int r = select(any ? nfd : 0, any ? &rs : 0, any ? &ws : 0, any ? &xs : 0, &tv);	/* no watches: just a 20 ms sleep */
        if (ev_aborted(&seen)) return EINTR;
        if (r < 0 && tiny_err == EINTR) return EINTR;	/* a signal, or thread_abort (Dec 23: AppleFileServer stops its threads that way and waited forever) */
        if (r > 0) {
            evw_acq();
            for (int i = 0; i < EVW_MAX; i++) {
                if (!evw[i].used || !evw[i].mask) continue;
                int fd = evw[i].fd, m = evw[i].mask, bits = 0; uint32_t rc = 0, wc = 0;
                int so_err = 0; uint32_t l = 4; tiny_sc(118L, fd, 0xffff, 0x1007, (uint32_t)(uintptr_t)&so_err, (uint32_t)(uintptr_t)&l);
                int acc = 0; l = 4; tiny_sc(118L, fd, 0xffff, 0x0002, (uint32_t)(uintptr_t)&acc, (uint32_t)(uintptr_t)&l);
                if ((m & 1) && FD_ISSET(fd, &rs)) {
                    if (acc) { bits |= 1 | 0x800; rc = 1; }			/* EV_RE|EV_RCONN */
                    else {
                        int n = 0; ioctl(fd, FIONREAD, &n);
                        if (so_err == 61 || so_err == 54) bits |= 1 | 0x10000;	/* refused/reset: EV_RESET */
                        else if (n > 0) { bits |= 1; rc = (uint32_t)n; }
                        else bits |= 1 | 0x8000;					/* EV_FIN */
                    }
                }
                if ((m & 2) && FD_ISSET(fd, &ws)) {
                    if (so_err == 61 || so_err == 54) bits |= 2 | 0x10000;
                    else {
                        bits |= 2; wc = 32768;
                        int c = ev_connected(fd);
                        if (c && evw[i].conn != 1) bits |= 0x2000;			/* EV_WCONN: the connect completed */
                        evw[i].conn = c;
                    }
                }
                if ((m & 4) && FD_ISSET(fd, &xs)) bits |= 4 | 0x4000;
                if (!bits) continue;
                evw[i].mask = 0;							/* delivered: disarmed until modwatch */
                uint32_t d = evw[i].data;
                evw_rel();
                S32(req, 1); S32(req + 4, (uint32_t)fd); S32(req + 8, d); S32(req + 12, rc); S32(req + 16, wc); S32(req + 20, 0); S32(req + 24, (uint32_t)bits);
                static int dl; if (++dl <= 40) rt_log("[ev] event fd %d bits %x r %u\n", fd, bits, rc);
                rv0 = 0; return 0;
            }
            evw_rel();
        }
        if (left_us >= 0) { left_us -= slice; if (left_us <= 0) { rv0 = 1; return 0; } }	/* timed out / poll: 1 */
    }
}
/* Dec 23: top, iostat, pstat look up names in /mach_kernel and read the kernel's variables from /dev/kmem. Both are little-endian here. A program that
 * has opened /dev/mem or /dev/kmem gets the symbol table of /mach_kernel as a PowerPC file would have it (header, LC_SYMTAB, symbols, names: all
 * nlist() reads), and what it reads from /dev/kmem in whole words comes back big-endian. */
static int kernel_symbols_fd(const char *path) {
    static uint8_t b[12 * 1024];
    uint32_t *w = (uint32_t *)b, n, left, pos, symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
    char tmp[64];
    int in = open(path, 0, 0), out;
    if (in < 0) return -1;
    if (read(in, b, 28 + 4096) < 28 || w[0] != 0xfeedface || w[5] > 4096) { lseek(in, 0, 0); return in; }
    n = w[4];
    for (uint32_t i = 0, o = 7; i < n && o < 1024 && w[o + 1] >= 8; o += w[o + 1] / 4, i++)
        if (w[o] == 2) { symoff = w[o + 2]; nsyms = w[o + 3]; stroff = w[o + 4]; strsize = w[o + 5]; }
    if (!nsyms) { lseek(in, 0, 0); return in; }
    snprintf(tmp, sizeof tmp, "/private/var/run/kernel.nl.%d", (int)getpid());
    unlink(tmp);
    out = open(tmp, 0xa02 /* O_RDWR|O_CREAT|O_EXCL */, 0600);
    if (out < 0) { rt_log("[kmem] no %s (errno %d)\n", tmp, errno); lseek(in, 0, 0); return in; }
    unlink(tmp);
    { static const uint32_t h[13] = {0xfeedface, 18, 0, 2, 1, 24, 1, 2, 24}; uint32_t o[13];
      for (int i = 0; i < 9; i++) o[i] = __builtin_bswap32(h[i]);
      o[9] = __builtin_bswap32(52); o[10] = __builtin_bswap32(nsyms); o[11] = __builtin_bswap32(52 + 12 * nsyms); o[12] = __builtin_bswap32(strsize);
      write(out, o, 52); }
    lseek(in, symoff, 0);
    for (left = nsyms; left; left -= n) {
        n = left < 1024 ? left : 1024;
        if (read(in, b, n * 12) != (ssize_t)(n * 12)) break;
        for (uint32_t i = 0; i < n; i++) {
            w[3 * i] = __builtin_bswap32(w[3 * i]); w[3 * i + 2] = __builtin_bswap32(w[3 * i + 2]);
            uint8_t c = b[12 * i + 6]; b[12 * i + 6] = b[12 * i + 7]; b[12 * i + 7] = c;
        }
        write(out, b, n * 12);
    }
    lseek(in, stroff, 0);
    for (pos = strsize; pos; pos -= n) { n = pos < sizeof b ? pos : sizeof b; if (read(in, b, n) != (ssize_t)n) break; write(out, b, n); }
    close(in); lseek(out, 0, 0);
    rt_log("[kmem] symbols of %s: %u, handed out big-endian\n", path, nsyms);
    return out;
}

static int kmem_open(const char *path, int flags, int mode) {
    if (kmem_opened && !(flags & 3) && (!strcmp(path, "/mach_kernel") || !strcmp(path, "/mach"))) return kernel_symbols_fd(path);
    int fd = open(path, flags, mode);
    if (fd >= 0 && fd < 1024 && (!strcmp(path, "/dev/kmem") || !strcmp(path, "/dev/mem"))) { kmem_opened = 1; kmem_fds[fd] = path[5] == 'k'; }
    return fd;
}

static int bsd_darwin1(uint32_t num, const uint32_t *a, int *handled) {
    *handled = 1;
    switch (num) {
    case 97: {	/* socket: remember PF_ROUTE sockets (their messages are byte-swapped on read/write) */
        long long r = (int32_t)tiny_sc(97L, a[0], a[1], a[2], 0, 0, 0);	/* low word only: edx is garbage (boot 63: fd -4611691997021863930) */
        if (tiny_err) return tiny_err;
        if (a[0] == 17 && r >= 0 && r < 1024) route_fds[r] = 1;
        if (a[0] == 2 && a[1] == 3 && r >= 0 && r < 1024) raw_fds[r] = 1;
        if (a[0] == 32 && r >= 0 && r < 1024) { kev_fds[r] = 1; rt_log("[kev] socket(%u, %u, %u) -> fd %lld\n", a[0], a[1], a[2], r); }
        if (a[0] == 17) rt_log("[route] socket(%u, %u, %u) -> fd %lld\n", a[0], a[1], a[2], r);
        rv0 = (uint32_t)r; return 0; }
    case 98: {	/* connect: Internet Explorer's web connections go to WebBridge (127.0.0.1:8080) -- see rt_ie_process */
        extern int rt_ie_process;
        uint8_t sa[16];
        if (rt_ie_process && a[1] && a[2] >= 16 && a[2] <= 128) {
            for (int i = 0; i < 16; i++) sa[i] = *(uint8_t *)HP(a[1] + i);
            /* BSD sockaddr_in: len, family 2, port (network order), address */
            if (sa[1] == 2 && sa[2] == 0 && sa[3] == 80) {	/* any port-80 address, loopback too (http://webbridge/) */
                static int said;
                if (said++ < 20) rt_log("[iewb] connect %u.%u.%u.%u:80 -> WebBridge 127.0.0.1:8080\n", sa[4], sa[5], sa[6], sa[7]);
                sa[2] = 8080 >> 8; sa[3] = 8080 & 0xff; sa[4] = 127; sa[5] = 0; sa[6] = 0; sa[7] = 1;
                RAW(98L, a[0], (uint32_t)(uintptr_t)sa, 16, 0, 0, 0);
            }
        }
        RAW(98L, a[0], a[1], a[2], 0, 0, 0); }
    case 26: case 36: case 56: case 96: case 100: case 104: case 106: case 133: case 134: case 159:
    case 266: case 267: case 268: case 269: case 270: case 271: case 272: case 273:	/* POSIX shm / semaphores */
    case 14: case 34: case 35: case 57:	/* mknod chflags fchflags symlink: the Installer's pax restores links/devices/flags */
    case 132: case 55: case 61: case 51:	/* Dec 23: mkfifo (File Sharing's Start button), reboot, chroot, acct */
    case 131:	/* flock: cron, LaunchServices database locking */
        if (num == 133 && a[0] < 1024 && raw_fds[a[0]] == 2 && a[2] >= 20 && a[2] <= 65535) {
            uint8_t *b = malloc(a[2]); if (!b) return 55 /* ENOBUFS */;
            __builtin_memcpy(b, HP(a[1]), a[2]); ip_swap(b);
            long long r = (int32_t)tiny_sc(133L, a[0], (uint32_t)(uintptr_t)b, a[2], a[3], a[4], a[5]); int e = tiny_err;
            free(b); if (e) return e; rv0 = (uint32_t)r; return 0;
        }
        RAW((long)num, a[0], a[1], a[2], a[3], a[4], a[5]);
    case 74: return 0;	/* mprotect: recompiled images must stay writable */
    case 73: case 75: case 65: case 78: case 250: {	/* munmap madvise msync mincore minherit: real mappings (do_mmap passes through) */
        uint32_t va = a[0] >= 0xc0000000u ? a[0] - RT_HIGH_SHIFT : a[0];
        RAW((long)num, va, a[1], a[2], 0, 0, 0); }
    case 27: case 28: {	/* recvmsg / sendmsg(s, msghdr *, flags): Carbon Open Transport's TCP send/receive (IE, Dec 19).
         * Guest msghdr = 7 big-endian words {name, namelen, iov, iovlen, control, controllen, flags}; iovecs are
         * {base, len} pairs. The host (i386 Darwin 1) has the same layout with host-order words and host pointers.
         * Socket addresses are already in network order; cmsghdr {len, level, type} words are swapped both ways. */
        uint32_t g = a[1], m[7], iov[2 * 64], cnt = L32(g + 12);
        if (!g || cnt > 64) return EINVAL;
        uint32_t gname = L32(g), gctl = L32(g + 16), ctllen = L32(g + 20);
        for (uint32_t i = 0; i < cnt; i++) {
            uint32_t gi = L32(g + 8) + 8 * i;
            iov[2 * i] = (uint32_t)(uintptr_t)HP(L32(gi)); iov[2 * i + 1] = L32(gi + 4);
        }
        m[0] = gname ? (uint32_t)(uintptr_t)HP(gname) : 0; m[1] = L32(g + 4);
        m[2] = (uint32_t)(uintptr_t)iov; m[3] = cnt;
        m[4] = gctl ? (uint32_t)(uintptr_t)HP(gctl) : 0; m[5] = ctllen; m[6] = L32(g + 24);
        if (num == 28 && gctl && ctllen >= 12) {	/* outgoing control: guest -> host order */
            for (uint32_t o = 0; o + 12 <= ctllen; ) { uint32_t l = L32(gctl + o);
                uint32_t *h = (uint32_t *)HP(gctl + o); h[0] = l; h[1] = L32(gctl + o + 4); h[2] = L32(gctl + o + 8);
                if (l < 12) break; o += (l + 3) & ~3u; }
        }
        long long r = (int32_t)tiny_sc((long)num, a[0], (uint32_t)(uintptr_t)m, a[2], 0, 0, 0);
        if (tiny_err) return tiny_err;
        if (num == 27) {	/* the kernel updated namelen, controllen, flags; control came back in host order */
            S32(g + 4, m[1]); S32(g + 20, m[5]); S32(g + 24, m[6]);
            if (gctl && m[5] >= 12)
                for (uint32_t o = 0; o + 12 <= m[5]; ) { uint32_t *h = (uint32_t *)HP(gctl + o), l = h[0], lv = h[1], ty = h[2];
                    S32(gctl + o, l); S32(gctl + o + 4, lv); S32(gctl + o + 8, ty);
                    if (l < 12) break; o += (l + 3) & ~3u; }
        }
        static int said; if (said++ < 6) rt_log("[msg] %s fd %u iov %u -> %lld\n", num == 28 ? "sendmsg" : "recvmsg", a[0], cnt, r);
        rv0 = (uint32_t)r; return 0; }
    case 29: case 30: case 31: case 32: {	/* recvfrom accept getpeername getsockname: socklen_t * */
        int li = num == 29 ? 5 : 2;
        uint32_t len = a[li] ? L32(a[li]) : 0, b[6] = {a[0], a[1], a[2], a[3], a[4], a[5]};
        if (a[li]) b[li] = (uint32_t)(uintptr_t)&len;
        long long r = (int32_t)tiny_sc((long)num, b[0], b[1], b[2], b[3], b[4], b[5]);
        if (tiny_err) return tiny_err;
        if (a[li]) S32(a[li], len);
        if (num == 29 && r > 0 && a[0] < 1024) {	/* recv on event / routing / bpf descriptors: kernel byte order */
            if (kev_fds[a[0]]) kev_swap_read((uint8_t *)HP(a[1]), (long)r);
            else if (route_fds[a[0]]) swap_route_msgs((uint8_t *)HP(a[1]), (size_t)r);
            else if (bpf_fds[a[0]]) bpf_swap_read((uint8_t *)HP(a[1]), (long)r);
            else if (raw_fds[a[0]] && r >= 20) ip_swap((uint8_t *)HP(a[1]));
        }
        rv0 = (uint32_t)r; return 0; }
    /* watchevent / waitevent / modwatch (231-233): Carbon Open Transport's socket event loop (its select/lib thread
     * waits in waitevent). Unimplemented, that thread quit at once and no OT connection completed (boot 65). Passing
     * them to the kernel hung IE at launch (boot 66: the i386 port's waitevent sleeps at splhigh), so they are
     * emulated here with select(), with the kernel's semantics (xnu-124 sys_generic.c): one watch per socket, an
     * event is delivered once and disarms the watch until modwatch re-arms it (EV_RM removes it). */
    case 231: case 233: return ev_watch(num, a[0], a[1]);
    case 232: return ev_wait(a[0], a[1]);
    case 135: {	/* socketpair(domain, type, proto, int sv[2]): ipconfigd's wakeup socket */
        int sv[2] = {-1, -1};
        tiny_sc(135L, a[0], a[1], a[2], (uint32_t)(uintptr_t)sv, 0, 0);
        if (tiny_err) return tiny_err;
        S32(a[3], (uint32_t)sv[0]); S32(a[3] + 4, (uint32_t)sv[1]);
        rv0 = 0; return 0; }
    case 105: {	/* setsockopt(s, level, name, val, len): values are words (int, linger, timeval) */
        /* Dec 23: internet addresses are in network order already (IP_OPTIONS, IP_MULTICAST_IF, IP_ADD/DROP_MEMBERSHIP), and
         * IP_MULTICAST_TTL / LOOP are one byte, which was lost (slpd could not join its group) */
        if (a[1] == 0 && (a[2] == 1 || a[2] == 9 || a[2] == 12 || a[2] == 13))
            RAW(105L, a[0], a[1], a[2], a[3] ? (uint32_t)(uintptr_t)HP(a[3]) : 0, a[4]);
        if (a[1] == 0 && a[2] == 2 && a[0] < 1024 && raw_fds[a[0]] && a[3] && a[4] >= 4) raw_fds[a[0]] = L32(a[3]) ? 2 : 1;	/* IP_HDRINCL */
        uint32_t v[16] = {0}, n = a[4] / 4;
        for (uint32_t i = 0; i < n && i < 16; i++) v[i] = L32(a[3] + 4 * i);
        if (a[3] && a[4] < 4) __builtin_memcpy(v, HP(a[3]), a[4]);
        RAW(105L, a[0], a[1], a[2], a[3] ? (uint32_t)(uintptr_t)v : 0, a[4]); }
    case 118: {	/* getsockopt(s, level, name, val, *len) */
        uint32_t v[16] = {0}, len = a[4] ? L32(a[4]) : 0;
        if (len > sizeof v) len = sizeof v;
        long long r = tiny_sc(118L, a[0], a[1], a[2], (uint32_t)(uintptr_t)v, (uint32_t)(uintptr_t)&len);
        if (tiny_err) return tiny_err;
        if ((a[1] == 0 && (a[2] == 1 || a[2] == 9)) || len < 4) { if (a[3]) __builtin_memcpy(HP(a[3]), v, len); }
        else for (uint32_t i = 0; i < len / 4; i++) S32(a[3] + 4 * i, v[i]);
        if (a[4]) S32(a[4], len);
        rv0 = (uint32_t)r; return 0; }
    case 83: case 86: {	/* setitimer(which, new, old) / getitimer(which, cur): struct itimerval = 4 ints */
        uint32_t nv[4], ov[4] = {0, 0, 0, 0};
        uint32_t in = num == 83 ? a[1] : 0, out = num == 83 ? a[2] : a[1];
        if (in) for (int i = 0; i < 4; i++) nv[i] = L32(in + 4 * i);
        long long r = num == 83 ? tiny_sc(83L, a[0], in ? (uint32_t)(uintptr_t)nv : 0, out ? (uint32_t)(uintptr_t)ov : 0)
                                : tiny_sc(86L, a[0], (uint32_t)(uintptr_t)ov);
        if (tiny_err) return tiny_err;
        if (out) for (int i = 0; i < 4; i++) S32(out + 4 * i, ov[i]);
        rv0 = (uint32_t)r; return 0; }
    case 220: {	/* getattrlist(path, attrlist, buf, size, options) */
        uint32_t al[6]; attrlist_from_guest(a[1], al);
        long long r = tiny_sc(220L, a[0], (uint32_t)(uintptr_t)al, a[2], a[3], a[4]);
        if (fs_trace() && al[2]) rt_log("[fs] getattrlist vol %x -> %d errno %d\n", al[2], (int)r, tiny_err);	/* volume queries only */
        if (tiny_err) return tiny_err;
        attrbuf_to_guest(a[2], al + 1);
        rv0 = (uint32_t)r; return 0; }
    case 221: {	/* setattrlist(path, attrlist, buf, size, options): buffer big-endian -> native in a copy */
        uint32_t al[6]; attrlist_from_guest(a[1], al);
        uint32_t n = a[3] > 4096 ? 4096 : a[3];
        static uint8_t tmp[4096];
        __builtin_memcpy(tmp, HP(a[2]), n);
        uint32_t t = (uint32_t)(uintptr_t)tmp, p = t;
        /* setattrlist has no length word: convert the settable groups in order */
        p = attr_group_swap(attr_cmn, al[1], p); p = attr_group_swap(attr_vol, al[2], p);
        p = attr_group_swap(attr_dir, al[3], p); attr_group_swap(attr_file, al[4], p);
        RAW(221L, a[0], (uint32_t)(uintptr_t)al, t, n, a[4]); }
    case 223: {	/* exchangedata(path1, path2, options): Dec 21 -- Internet Explorer saves every page it downloads to a
                 * temporary cache file and swaps it in with this (FSpExchangeFiles); it was "unimplemented", the swap
                 * never happened and IE drew an empty page. HFS+ in xnu-124 does it. */
        static int said;
        if (said++ < 8) rt_log("[fs] exchangedata('%s', '%s', %u)\n", GSTR(a[0]), a[1] ? GSTR(a[1]) : "", a[2]);
        if (a[1] == 0) return 14;
        RAW(223L, a[0], a[1], a[2]); }
    case 203: case 204: return 0;	/* mlock munlock: nothing here is ever paged out behind the program's back that it could notice */
    case 225: {	/* searchfs(path, fssearchblock, nummatches, script, options, state): Dec 22 -- PBCatSearch / FSCatalogSearch, i.e. Sherlock's file
                 * search and System Profiler's list of applications. The block: {attrlist to return, buffer, its size, max matches, time limit
                 * (2 words), criteria 1, size, criteria 2, size, attrlist of the criteria (6 words)}; the state is the kernel's own business. */
        uint32_t h[16], ra[6], sa[6], nm = 0;
        uint8_t crit[2][1600];
        for (int i = 0; i < 16; i++) h[i] = L32(a[1] + 4 * i);
        if (h[7] > sizeof crit[0] || h[9] > sizeof crit[1]) return EINVAL;
        attrlist_from_guest(h[0], ra); attrlist_from_guest(a[1] + 40, sa);
        h[0] = (uint32_t)(uintptr_t)ra;
        for (int i = 0; i < 6; i++) h[10 + i] = sa[i];
        for (int k = 0; k < 2; k++) {	/* a length word, then the common, directory and file attributes one after the other */
            uint32_t n = h[7 + 2 * k], t = (uint32_t)(uintptr_t)crit[k], q;
            memset(crit[k], 0, sizeof crit[k]);
            if (n) __builtin_memcpy(crit[k], HP(h[6 + 2 * k]), n);
            S32(t, *(uint32_t *)HP(t));
            q = attr_group_swap(attr_cmn, sa[1], t + 4); q = attr_group_swap(attr_dir, sa[3], q); attr_group_swap(attr_file, sa[4], q);
            h[6 + 2 * k] = t;
        }
        (void)tiny_sc(225L, a[0], (uint32_t)(uintptr_t)h, (uint32_t)(uintptr_t)&nm, a[3], a[4], a[5]);
        int e = tiny_err;
        if (e && e != 35 /* EAGAIN */) nm = 0;			/* EAGAIN: matches so far, call again */
        if (a[2]) S32(a[2], nm);
        uint32_t b = h[1], end = h[1] + h[2];
        for (uint32_t i = 0; i < nm && b + 4 <= end; i++) {
            uint32_t len = *(uint32_t *)HP(b);
            if (len < 4 || b + len > end) break;
            attrbuf_to_guest(b, ra + 1); b += len;
        }
        static int said;
        if (rt_trace || (nm && said++ < 3) || (e && e != 35 /* EAGAIN */)) rt_log("[fs] searchfs options %x criteria %x/%x/%x wants %x -> %u found, error %d\n", a[4], sa[1], sa[3], sa[4], ra[1], nm, e);
        rv0 = 0; return e; }
    case 167: {	/* mount(type, dir, flags, data) */
        const char *type = GSTR(a[0]);
        uint8_t buf[132];
        uint32_t data = a[3];
        if (data && strcmp(type, "hfs") == 0) { hfs_mount_data(data, buf); data = (uint32_t)(uintptr_t)buf; }
        else if (data && rt_trace) rt_log("[mount] %s data passed unconverted\n", type);
        RAW(167L, a[0], a[1], a[2], data); }
    }
    *handled = 0;
    return 0;
}
#endif

static int bsd(uint32_t num, const uint32_t *a) {
    int r;
    ssize_t n;
    struct stat st;
    rv0 = rv1 = 0;
#define RET(x) do { long _v = (long)(x); if (_v < 0) return errno; rv0 = (uint32_t)_v; return 0; } while (0)
    /* a NULL path is EFAULT from the kernel, not a crash in the bridge (MediaKit opens a NULL device
     * path when disk arbitration has nothing for it) */
    switch (num) {
    case 5: case 9: case 10: case 12: case 15: case 16: case 33: case 56: case 57: case 58: case 128:
    case 132: case 136: case 137: case 138: case 157: case 188: case 190: case 191: case 220: case 221: case 226:
        if (a[0] == 0) return 14;	/* EFAULT */
    }
#ifdef DARWIN1_KERNEL
    { int handled, e = bsd_darwin1(num, a, &handled); if (handled) return e; }
#endif
    switch (num) {
    case 1: {
#ifdef DARWIN1_KERNEL
        extern int rt_ppcx_running(void);
        if (rt_ppcx_running()) {		/* a PowerPC app ends itself: say why (apps that "just close") */
            uint32_t sp = C.r[1]; char m[420]; int n = snprintf(m, sizeof m, "[exit] the app ended itself: code %d, lr %08x, from", (int)a[0], C.lr);
            for (int i = 0; i < 24 && sp >= 0x1000 && sp < 0xc0000000u && !(sp & 3); i++) {
                uint32_t next = L32(sp);
                if (next <= sp || next - sp > 0x100000) break;
                n += snprintf(m + n, sizeof m - n, " %08x", L32(next + 8)); sp = next;
            }
            rt_log("%s\n", m);
        }
#endif
        extern void rt_cfm_exit_frames(int); extern void rt_ppcx_exit(void); rt_cfm_exit_frames((int)a[0]); rt_ppcx_exit(); fflush(stdout); _exit((int)a[0]); }
    case 2: case 66: { pid_t p = fork(); if (p < 0) { rt_log("[fork] failed: errno %d\n", errno); return errno; }
        if (p > 0) { static int fl; if (++fl <= 40) rt_log("[fork] -> child %d\n", (int)p); }
#ifdef MACH_PASSTHRU
        if (p == 0) { extern void rt_mach_fork_child(void); rt_mach_fork_child(); }
#endif
        if (p == 0) { rv0 = (uint32_t)getppid(); rv1 = 1; } else { rv0 = (uint32_t)p; rv1 = 0; } return 0; }
    case 3: n = read((int)a[0], HP(a[1]), a[2]);
        if (n > 0 && a[0] < 1024 && bpf_fds[a[0]]) { static int br; if (++br <= 30) rt_log("[bpf] read fd %u -> %ld bytes\n", a[0], (long)n); bpf_swap_read((uint8_t *)HP(a[1]), n); }
        if (n > 0 && a[0] < 1024 && route_fds[a[0]]) swap_route_msgs((uint8_t *)HP(a[1]), (size_t)n);
        if (n > 0 && a[0] < 1024 && kmem_fds[a[0]]) {
            uint8_t *q = (uint8_t *)HP(a[1]);
            if (n == 2) { uint8_t c = q[0]; q[0] = q[1]; q[1] = c; }
            else for (ssize_t i = 0; i + 4 <= n; i += 4) { uint32_t v; memcpy(&v, q + i, 4); v = __builtin_bswap32(v); memcpy(q + i, &v, 4); }
        }
        if (n > 0 && a[0] < 1024 && kev_fds[a[0]]) kev_swap_read((uint8_t *)HP(a[1]), n);
        /* TenLives: a 4-byte read of the magic at the start of an Intel (little-endian) Mach-O file comes
         * back big-endian (0xfeedface), as PowerPC code expects. CoreGraphics _Launch (loginwindow, Finder,
         * Dock) checks this word and otherwise launches the program through the PowerPC LaunchCFMApp,
         * which failed with "Bad CPU type" (86) for every translated app. */
        if (n == 4 && a[2] == 4) {
            uint8_t *m = (uint8_t *)HP(a[1]);
            if (m[0] == 0xce && m[1] == 0xfa && m[2] == 0xed && m[3] == 0xfe && lseek((int)a[0], 0, 1 /* SEEK_CUR */) == 4) {
                m[0] = 0xfe; m[1] = 0xed; m[2] = 0xfa; m[3] = 0xce;
            }
        }
        RET(n);
    case 4: if (a[0] < 1024 && route_fds[a[0]] && a[2] <= 4096) {
            uint8_t rb[4096]; memcpy(rb, HP(a[1]), a[2]); swap_route_msgs2(rb, a[2], 1);
            {   uint32_t fl, ad; uint16_t ml; memcpy(&ml, rb, 2); memcpy(&fl, rb + 8, 4); memcpy(&ad, rb + 12, 4);
                char sb[200]; int sp = 0;
                for (uint32_t o = 92, k = 0; o + 2 <= a[2] && k < 4 && sp < 150; k++) {
                    uint8_t sl = rb[o], fam = rb[o + 1];
                    sp += snprintf(sb + sp, sizeof sb - sp, " [len %u fam %u", sl, fam);
                    if (fam == 2 && sl >= 8) sp += snprintf(sb + sp, sizeof sb - sp, " %u.%u.%u.%u", rb[o + 4], rb[o + 5], rb[o + 6], rb[o + 7]);
                    sp += snprintf(sb + sp, sizeof sb - sp, "]");
                    o += sl ? ((sl + 3) & ~3u) : 4;
                }
                rt_log("[route] write type %u len %u msglen %u ver %u flags %x addrs %x%s\n", rb[3], a[2], ml, rb[2], fl, ad, sb); }
            n = write((int)a[0], rb, a[2]); if (n < 0) rt_log("[route] write -> errno %d\n", errno); RET(n); }
        n = write((int)a[0], HP(a[1]), a[2]);
        if (a[0] < 1024 && bpf_fds[a[0]]) { static int bw; if (++bw <= 30 || n < 0) rt_log("[bpf] write fd %u len %u -> %ld (errno %d)\n", a[0], a[2], (long)n, n < 0 ? errno : 0); }
        if (n < 0 && errno == EINVAL && a[2] >= 4) { uint8_t *q = HP(a[1]); rt_log("[write] fd %u len %u EINVAL, starts %02x %02x %02x %02x\n", a[0], a[2], q[0], q[1], q[2], q[3]); } if (a[0] == 2) log_stderr(HP(a[1]), a[2]); RET(n);
    case 5: { const char *op = redirect_path(HPATH(GSTR(a[0])));
#ifdef DARWIN1_KERNEL
        if (op[0] == '/' && (op[1] == 'm' || (op[1] == 'd' && (op[5] == 'k' || op[5] == 'm')))) RET(kmem_open(op, (int)a[1], (int)a[2]));
#endif
        RET(open(op, (int)a[1], (int)a[2])); }
    case 6: { extern int rt_host_private_fd(int); if (rt_host_private_fd((int)a[0])) RET(0); }	/* runtime log fds */
        forget_fd((int)a[0]); RET(close((int)a[0]));
    case 7: { int status = 0; struct rusage ru; pid_t p = wait4((pid_t)a[0], a[1] ? &status : 0, (int)a[2], a[3] ? &ru : 0);
        if (p < 0) return errno; if (a[1]) S32(a[1], (uint32_t)status); if (a[3]) put_rusage(a[3], &ru); rv0 = (uint32_t)p; return 0; }
    case 9: RET(link(HPATH(GSTR(a[0])), HPATH(GSTR(a[1]))));
    case 10: RET(unlink(HPATH(GSTR(a[0]))));
    /* delete(path): the Carbon File Manager's unlink (FSpDelete, PBHDelete). Missing, IE could not replace its
     * Toolbar.xml (FSpDelete then FSpCreate -> dupFNErr) and quit right after its splash (boot 25). */
    case 226: RET(unlink(HPATH(GSTR(a[0]))));
    case 12: RET(chdir(HPATH(GSTR(a[0]))));
    case 13: RET(fchdir((int)a[0]));
    case 15: RET(chmod(HPATH(GSTR(a[0])), (mode_t)a[1]));
    case 16: RET(chown(HPATH(GSTR(a[0])), a[1], a[2]));
    case 20: rv1 = (uint32_t)getppid(); RET(getpid());	/* 4.3BSD: r4 = ppid -- Darwin 1.x libc getppid() is getpid's 2nd value */
    case 23: RET(setuid(a[0]));
    case 126: RET(setreuid(a[0], a[1]));
    case 127: RET(setregid(a[0], a[1]));
    case 181: RET(setgid(a[0]));
    case 182: RET(setegid(a[0]));
    case 183: RET(seteuid(a[0]));
    case 80: {	/* setgroups(n, gids): loginwindow's initgroups needs it (was refused) */
        int n = (int)a[0]; if (n < 0 || n > 64) return EINVAL;
        gid_t gs[64]; for (int i = 0; i < n; i++) gs[i] = (gid_t)L32(a[1] + 4 * i);
        RET(setgroups(n, gs)); }
    case 24: rv1 = (uint32_t)geteuid(); RET(getuid());	/* r4 = euid */
    case 25: RET(geteuid());
    case 33: RET(access(HPATH(GSTR(a[0])), (int)a[1]));
    case 37:
        if ((int)a[1] == 6 && (pid_t)a[0] == getpid()) {	/* abort(): show where the guest gave up */
            rt_log("[cheetah-rt] abort() from lr %08x; guest frames:", C.lr);
            uint32_t sp = C.r[1];
            for (int i = 0; i < 12 && sp && sp < 0xF0000000u; i++) { rt_log(" %08x", L32(sp + 8)); sp = L32(sp); }
            rt_log("\n");
        }
        RET(kill((pid_t)a[0], (int)a[1]));
    case 39: RET(getppid());
    case 41: RET(dup((int)a[0]));
    case 42: { int p[2]; if (pipe(p) < 0) return errno; rv0 = (uint32_t)p[0]; rv1 = (uint32_t)p[1]; return 0; }
    case 43: RET(getegid());
    case 46: return do_sigaction((int)a[0], a[1], a[2]);
    case 50: RET(setlogin(GSTR(a[0])));
    case 103: /* sigreturn(scp): Darwin 1.x __sigtramp's exit from a handler */
        if (sigret_jmp) _longjmp(*sigret_jmp, 1);
        return EINVAL;
    case 47: rv1 = (uint32_t)getegid(); RET(getgid());	/* r4 = egid */
#ifdef GUEST_DARWIN1
    case 48: { sigset_t s, o; sigemptyset(&s);
        for (int k = 1; k < 32; k++) if (a[1] & (1u << (k - 1))) sigaddset(&s, k);
        if ((int)a[0] != SIG_UNBLOCK) { sigdelset(&s, SIGSEGV); sigdelset(&s, SIGBUS); sigdelset(&s, SIGILL); }	/* never block faults */
        if (sigprocmask((int)a[0], &s, &o) < 0) return errno;
        uint32_t om = 0; for (int k = 1; k < 32; k++) if (sigismember(&o, k)) om |= 1u << (k - 1);
        rv0 = om; rv1 = 0; return 0; }
    case 52: { sigset_t o; sigpending(&o); uint32_t om = 0; for (int k = 1; k < 32; k++) if (sigismember(&o, k)) om |= 1u << (k - 1);
        rv0 = om; rv1 = 0; return 0; }
    case 49: { const char *n = getlogin(); if (!n) return ENOENT; size_t l = strlen(n) + 1;
        if (l > a[1]) return ERANGE; memcpy(HP(a[0]), n, l); return 0; }
#else
    case 48: { sigset_t s, o; sigemptyset(&s);
        uint32_t m = a[1] ? L32(a[1]) : 0;
        for (int k = 1; k < 32; k++) if (m & (1u << (k - 1))) sigaddset(&s, k);
        if (sigprocmask((int)a[0], a[1] ? &s : 0, &o) < 0) return errno;
        if (a[2]) { uint32_t om = 0; for (int k = 1; k < 32; k++) if (sigismember(&o, k)) om |= 1u << (k - 1); S32(a[2], om); }
        return 0; }
    case 49: { const char *n = getlogin(); if (!n) return ENOENT; size_t l = strlen(n) + 1;
        if (l > a[1]) return ERANGE; memcpy(HP(a[0]), n, l); return 0; }
    case 52: { sigset_t o; sigpending(&o); uint32_t om = 0; for (int k = 1; k < 32; k++) if (sigismember(&o, k)) om |= 1u << (k - 1); S32(a[0], om); return 0; }
#endif
    case 54: return do_ioctl((int)a[0], a[1], a[2]);
    case 59: { /* execve: run the recompiled Panther binary for this guest path */
        char hp[2048];
        const char *gp = GSTR(a[0]);
        const char *fsroot = getenv("CHEETAH_FS");
        snprintf(hp, sizeof hp, "%s%s", fsroot && *fsroot ? fsroot : CHEETAH_FS, gp);
        rt_log("[exec] %s\n", gp);
        if (access(hp, X_OK) != 0 && access(hp, 4 /* R_OK */) == 0) {	/* ppcx: an app copied without its x bit (VLC 0.2.92) */
            uint8_t h4[4]; int fd4 = open(hp, 0); long n4 = fd4 >= 0 ? read(fd4, h4, 4) : -1; if (fd4 >= 0) close(fd4);
            if (n4 == 4 && ((h4[0] == 0xfe && h4[1] == 0xed && h4[2] == 0xfa && h4[3] == 0xce) || (h4[0] == 0xca && h4[1] == 0xfe && h4[2] == 0xba && h4[3] == 0xbe)))
                goto ppcx_exec;
        }
        if (access(hp, X_OK) != 0) {
            struct stat st2;
            if (stat(gp, &st2) != 0) return errno;
            rt_log("[cheetah-rt] execve %s: no recompiled translation (build it with tools/build_host.sh %s)\n", gp, gp);
            return ENOEXEC;
        }
        char *av[256], *ev[1024]; int i;
        for (i = 0; i < 255 && L32(a[1] + 4 * i); i++) av[i] = GSTR(L32(a[1] + 4 * i)); av[i] = 0;
        for (i = 0; a[2] && i < 1023 && L32(a[2] + 4 * i); i++) ev[i] = GSTR(L32(a[2] + 4 * i)); ev[i] = 0;
        execve(hp, av, ev);
        int e = errno;
        rt_log("[exec] %s -> errno %d\n", gp, e);
        if (0) { ppcx_exec:
            for (i = 0; i < 255 && L32(a[1] + 4 * i); i++) av[i] = GSTR(L32(a[1] + 4 * i)); av[i] = 0;
            for (i = 0; a[2] && i < 1023 && L32(a[2] + 4 * i); i++) ev[i] = GSTR(L32(a[2] + 4 * i)); ev[i] = 0;
            e = ENOEXEC;
        }
        {   /* ppcx: a PowerPC Mach-O the kernel cannot run (never translated): run it through ppcx-launch, which loads
             * it in its runtime (rt_macho.c) -- the interpreter runs it, the background translator makes it native */
            uint8_t h[8]; int fd = open(hp, 0);
            long n = fd >= 0 ? read(fd, h, 8) : -1;
            if (fd >= 0) close(fd);
            uint32_t m = n == 8 ? ((uint32_t)h[0] << 24 | h[1] << 16 | h[2] << 8 | h[3]) : 0;
            uint32_t cpu = n == 8 ? ((uint32_t)h[4] << 24 | h[5] << 16 | h[6] << 8 | h[7]) : 0;
            if ((m == 0xFEEDFACEu && cpu == 18) || m == 0xCAFEBABEu) {
                static char launch[] = "/usr/libexec/ppcx-launch";
                char *lv[258]; int k = 0;
                lv[k++] = av[0] && av[0][0] ? av[0] : launch; lv[k++] = hp;	/* the name it was given: Omni's starter runs ".OmniGraffle" as "OmniGraffle" */
                for (int j = 1; av[j] && k < 257; j++) lv[k++] = av[j];
                lv[k] = 0;
                rt_log("[ppcx] %s is PowerPC code: running it through %s\n", hp, launch);
                execve(launch, lv, ev);
                e = errno;
            }
        }
        return e; }
    case 58: if (host_mountpoint(HPATH(GSTR(a[0])))) return EINVAL;
             RET(readlink(HPATH(GSTR(a[0])), GSTR(a[1]), a[2]));
    case 60: RET(umask((mode_t)a[0]));
    case 73: return rt_guest_vm_deallocate(a[0], a[1]) ? EINVAL : 0;
    case 74: return 0; /* mprotect: guest memory is always RW in the harness */
    case 75: return 0; /* madvise */
    case 79: { gid_t gs[64]; int k = getgroups(a[0] > 64 ? 64 : (int)a[0], gs); if (k < 0) return errno;
        for (int i = 0; a[1] && i < k && (uint32_t)i < a[0]; i++) S32(a[1] + 4 * i, gs[i]); rv0 = (uint32_t)k; return 0; }
    case 81: RET(getpgrp());
    case 82: RET(setpgid((pid_t)a[0], (pid_t)a[1]));
    case 89: RET(getdtablesize());
    case 90: forget_fd((int)a[1]); RET(dup2((int)a[0], (int)a[1]));
    case 92: { int cmd = (int)a[1];
        if (cmd == F_GETFD || cmd == F_SETFD || cmd == F_GETFL || cmd == F_SETFL || cmd == F_DUPFD) RET(fcntl((int)a[0], cmd, (int)a[2]));
        if (cmd == 42 && a[2]) {	/* F_PREALLOCATE {flags, posmode, offset, length, bytes got}: Carbon's Allocate, AllocContig, FSAllocateFork (Dec 22). "Not
             * supported" came out as "disk full": Snapz Pro X could not write its settings; installers reserve space too. The answer is
             * yes if the disk has the room; the space itself is taken when the file grows (SetEOF or a write). */
            struct statfs f; uint64_t want = L64(a[2] + 16);
            if (fstatfs((int)a[0], &f) < 0) return errno;
            if (want / (f.f_bsize ? (uint64_t)f.f_bsize : 4096) >= (uint64_t)f.f_bavail) { S64(a[2] + 24, 0); return 28 /* ENOSPC */; }
            S64(a[2] + 24, want); return 0;
        }
        if (cmd == 44 || cmd == 45 || cmd == 48) return 0;	/* F_RDADVISE, F_RDAHEAD, F_NOCACHE: advice only */
        if ((cmd == 7 || cmd == 8 || cmd == 9) && a[2]) {	/* F_GETLK, F_SETLK, F_SETLKW (Dec 23: refused until now, so no keychain could be made: AtomicFile locks its file) */
            struct { int64_t start, len; int32_t pid; int16_t type, whence; } fl;
            fl.start = (int64_t)L64(a[2]); fl.len = (int64_t)L64(a[2] + 8); fl.pid = (int32_t)L32(a[2] + 16);
            fl.type = (int16_t)L16(a[2] + 20); fl.whence = (int16_t)L16(a[2] + 22);
            if (fcntl((int)a[0], cmd, &fl) < 0) return errno;
            if (cmd == 7) {
                S64(a[2], (uint64_t)fl.start); S64(a[2] + 8, (uint64_t)fl.len); S32(a[2] + 16, (uint32_t)fl.pid);
                S16(a[2] + 20, (uint16_t)fl.type); S16(a[2] + 22, (uint16_t)fl.whence);
            }
            return 0;
        }
        if (cmd == 5 || cmd == 6) RET(fcntl((int)a[0], cmd, (int)a[2]));	/* F_GETOWN, F_SETOWN */
        if (rt_trace) rt_log("[fcntl] cmd %d\n", cmd);
        return EINVAL; }
    case 93: { int nfds = (int)a[0]; struct timeval tv;
        if (a[4]) get_timeval(a[4], &tv);
        swap_fdset(a[1], nfds); swap_fdset(a[2], nfds); swap_fdset(a[3], nfds);
        r = select(nfds, a[1] ? (fd_set *)HP(a[1]) : 0, a[2] ? (fd_set *)HP(a[2]) : 0, a[3] ? (fd_set *)HP(a[3]) : 0, a[4] ? &tv : 0);
        int e = errno;
        swap_fdset(a[1], nfds); swap_fdset(a[2], nfds); swap_fdset(a[3], nfds);
        if (r < 0) return e; rv0 = (uint32_t)r; return 0; }
    case 95: RET(fsync((int)a[0]));
    case 111: { sigset_t s; sigemptyset(&s); uint32_t m = a[0];
        for (int k = 1; k < 32; k++) if (m & (1u << (k - 1))) sigaddset(&s, k);
        sigdelset(&s, SIGSEGV); sigdelset(&s, SIGBUS); sigdelset(&s, SIGILL);
        sigsuspend(&s); return EINTR; }
#ifdef DARWIN1_KERNEL
    case 122: {	/* settimeofday (Date & Time, date): was not passed on */
        int32_t tv[2], tz[2]; if (a[0]) { tv[0] = (int32_t)L32(a[0]); tv[1] = (int32_t)L32(a[0] + 4); } if (a[1]) { tz[0] = (int32_t)L32(a[1]); tz[1] = (int32_t)L32(a[1] + 4); }
        tiny_sc(122L, a[0] ? tv : 0, a[1] ? tz : 0); return tiny_err; }
    case 140: {	/* adjtime (ntpd) */
        int32_t d[2] = {0, 0}, o[2] = {0, 0}; if (a[0]) { d[0] = (int32_t)L32(a[0]); d[1] = (int32_t)L32(a[0] + 4); }
        tiny_sc(140L, d, a[1] ? o : 0); if (tiny_err) return tiny_err; if (a[1]) { S32(a[1], (uint32_t)o[0]); S32(a[1] + 4, (uint32_t)o[1]); } return 0; }
#endif
    case 116: { struct timeval tv; gettimeofday(&tv, 0); if (a[0]) put_timeval(a[0], &tv); if (a[1]) { S32(a[1], 0); S32(a[1] + 4, 0); } return 0; }
    case 117: { struct rusage ru; if (getrusage((int)a[0], &ru) < 0) return errno; put_rusage(a[1], &ru); return 0; }
    case 120: case 121: { int cnt = (int)a[2]; struct iovec iov[64]; if (cnt > 64) return EINVAL;
        for (int i = 0; i < cnt; i++) { iov[i].iov_base = HP(L32(a[1] + 8 * i)); iov[i].iov_len = L32(a[1] + 8 * i + 4); }
        n = num == 120 ? readv((int)a[0], iov, cnt) : writev((int)a[0], iov, cnt);
        if (num == 121 && a[0] == 2) for (int i = 0; i < cnt; i++) log_stderr(iov[i].iov_base, iov[i].iov_len);
        RET(n); }
    case 123: RET(fchown((int)a[0], a[1], a[2]));
    case 124: RET(fchmod((int)a[0], (mode_t)a[1]));
    case 128: RET(rename(HPATH(GSTR(a[0])), HPATH(GSTR(a[1]))));
    case 136: RET(mkdir(HPATH(GSTR(a[0])), (mode_t)a[1]));
    case 137: RET(rmdir(HPATH(GSTR(a[0]))));
    case 138: { struct timeval tv[2]; if (a[1]) { get_timeval(a[1], &tv[0]); get_timeval(a[1] + 8, &tv[1]); }
        RET(utimes(HPATH(GSTR(a[0])), a[1] ? tv : 0)); }
    case 147: RET(setsid());
    case 151: RET(getpgid((pid_t)a[0]));
    case 153: n = pread((int)a[0], HP(a[1]), a[2], OFF64(a[3], a[4])); RET(n);
    case 154: n = pwrite((int)a[0], HP(a[1]), a[2], OFF64(a[3], a[4])); RET(n);
    case 157: { struct statfs f; int r = statfs(HPATH(GSTR(a[0])), &f);
        if (fs_trace()) rt_log("[fs] statfs('%s') -> %d errno %d bsize %ld blocks %ld bfree %ld on '%s'\n", GSTR(a[0]), r, r < 0 ? errno : 0,
            r < 0 ? 0 : f.f_bsize, r < 0 ? 0 : f.f_blocks, r < 0 ? 0 : f.f_bfree, r < 0 ? "" : f.f_mntonname);
        if (r < 0) return errno; put_statfs(a[1], &f); return 0; }
    case 158: { struct statfs f; if (fstatfs((int)a[0], &f) < 0) return errno; put_statfs(a[1], &f); return 0; }
    case 18: { struct statfs *fs; int k = getmntinfo(&fs, MNT_NOWAIT); if (k < 0) return errno;
        uint32_t cap = a[0] ? a[1] / 272 : 0; int out = 0;
        for (int i = 0; i < k; i++) { if (a[0] && (uint32_t)i < cap) { put_statfs(a[0] + 272 * i, &fs[i]); out++; } }
        if (fs_trace()) { rt_log("[fs] getfsstat(buf %x, size %u) -> %d of %d\n", a[0], a[1], a[0] ? out : k, k);
            for (int i = 0; i < k; i++) rt_log("[fs]   %d: '%s' on '%s' bsize %ld blocks %ld\n", i, fs[i].f_mntfromname, fs[i].f_mntonname, fs[i].f_bsize, fs[i].f_blocks); }
        rv0 = (uint32_t)(a[0] ? out : k); return 0; }
    case 188: case 190: r = (num == 188 || host_mountpoint(HPATH(GSTR(a[0])))) ? stat(redirect_path(HPATH(GSTR(a[0]))), &st) : lstat(redirect_path(HPATH(GSTR(a[0]))), &st);
        if (r < 0) return errno; put_stat(a[1], &st); return 0;
    case 189: if (fstat((int)a[0], &st) < 0) return errno; put_stat(a[1], &st); return 0;
    case 191: RET(pathconf(HPATH(GSTR(a[0])), (int)a[1]));
    case 192: RET(fpathconf((int)a[0], (int)a[1]));
    case 194: { struct rlimit rl; if (getrlimit((int)a[0], &rl) < 0) return errno;
        S64(a[1], rl.rlim_cur); S64(a[1] + 8, rl.rlim_max); return 0; }
    case 195: { struct rlimit rl = {L64(a[1]), L64(a[1] + 8)}; RET(setrlimit((int)a[0], &rl)); }
    case 196: return do_getdirentries((int)a[0], a[1], a[2], a[3]);
    case 197: return do_mmap(a[0], a[1], (int)a[2], (int)a[3], (int)a[4], OFF64(a[5], a[6]));
    case 199: { off_t o = lseek((int)a[0], OFF64(a[1], a[2]), (int)a[3]); if (o < 0) return errno;
        if ((int)a[0] >= 0 && (int)a[0] < 1024 && dirs[a[0]] && o == 0) { closedir(dirs[a[0]]->d); free(dirs[a[0]]); dirs[a[0]] = 0; }
        rv0 = (uint32_t)((uint64_t)o >> 32); rv1 = (uint32_t)o; return 0; }
    case 200: RET(truncate(HPATH(GSTR(a[0])), OFF64(a[1], a[2])));
#ifndef DARWIN1_KERNEL
    case 220: case 221: return 45;	/* get/setattrlist: EOPNOTSUPP, as 10.0 UFS -- Carbon falls back to stat */
#endif
    case 201: RET(ftruncate((int)a[0], OFF64(a[1], a[2])));
    case 202: return do_sysctl(a[0], a[1], a[2], a[3], a[4], a[5]);
    case 327: RET(issetugid());
    }
#undef RET
    rt_log("[cheetah-rt] unimplemented syscall %u (%s) args %08x %08x %08x %08x\n", num,
           num < CHEETAH_NSYS ? cheetah_sysnames[num] : "?", a[0], a[1], a[2], a[3]);
    return ENOSYS;
}

/* ------------------------------------------------------------------ Mach */
/* emulated kernel objects: names that can never be real host port names (mach_host.c FAKE()) */
#define PORT_TASK   0x7f000103u
#define PORT_THREAD 0x7f000203u
#define PORT_HOST   0x7f000303u
#define PORT_BOOT   0x7f000403u
#define PORT_CLOCK  0x7f000503u
static uint32_t next_port = 0x7f001003;
#ifdef HOST_MACH
int rt_host_mach_msg(uint32_t msg, uint32_t option, uint32_t send_size, uint32_t rcv_size, uint32_t rcv_name, uint32_t timeout, uint32_t *r);
uint32_t rt_host_bootstrap_port(void);
uint32_t rt_host_reply_port(void);
int rt_hsem(int op, uint32_t sem, uint32_t v, const uint32_t *x, uint32_t *out);
int rt_iokit_is_port(uint32_t p); uint32_t rt_iokit_master(void); int rt_iokit_msg(uint32_t msg, uint32_t send_size);
#endif

static uint32_t new_port(void) { uint32_t p = next_port; next_port += 0x100; return p; }
#if defined(HOST_MACH) && defined(RT_THREADS)
#include <pthread.h>
int rt_host_thread_start(const uint32_t *w, uint32_t cnt);
static struct hthread { uint32_t port, cnt, started; uint32_t state[40]; } hthreads[256];
static int nhthreads;
static uint32_t host_thread_new(void) {
    static pthread_mutex_t l = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&l);
    uint32_t p = 0x7f300003u + ((uint32_t)(nhthreads & 0xfff) << 8);
    if (nhthreads < 256) { memset(&hthreads[nhthreads], 0, sizeof hthreads[0]); hthreads[nhthreads++].port = p; }
    pthread_mutex_unlock(&l);
    return p;
}
static struct hthread *host_thread(uint32_t port) {
    for (int i = 0; i < nhthreads; i++) if (hthreads[i].port == port) return &hthreads[i];
    return 0;
}
#endif

/* Write a simple MIG reply: header + NDR + RetCode (+ extra words). */
static void mig_reply(uint32_t msg, uint32_t reply_port, uint32_t id, int ret, int nextra, const uint32_t *extra) {
    uint32_t size = 24 + 8 + 4 + 4 * nextra;
    S32(msg, 18);                /* MACH_MSG_TYPE_MOVE_SEND_ONCE (local) */
    S32(msg + 4, size);
    S32(msg + 8, 0);
    S32(msg + 12, reply_port);
    S32(msg + 16, 0);
    S32(msg + 20, id + 100);
    memset(HP(msg + 24), 0, 8);  /* NDR record, big-endian */
    S32(msg + 32, (uint32_t)ret);
    for (int i = 0; i < nextra; i++) S32(msg + 36 + 4 * i, extra[i]);
}

static void mig_reply_port(uint32_t msg, uint32_t reply_port, uint32_t id, uint32_t port) {
    S32(msg, 0x80000000u | 18);  /* complex */
    S32(msg + 4, 40);
    S32(msg + 8, 0);
    S32(msg + 12, reply_port);
    S32(msg + 16, 0);
    S32(msg + 20, id + 100);
    S32(msg + 24, 1);            /* descriptor count */
    S32(msg + 28, port);
    S32(msg + 32, 0);
    S32(msg + 36, (17u << 8) | 0); /* disposition MOVE_SEND, type PORT_DESCRIPTOR */
}

static uint32_t mach_msg(uint32_t msg, uint32_t option, uint32_t send_size, uint32_t rcv_size, uint32_t rcv_name, uint32_t timeout) {
    (void)send_size; (void)rcv_size; (void)rcv_name; (void)timeout;
#ifdef HOST_MACH	/* Cheetah-on-Mac: real ports between translated processes (runtime/mach_host.c) */
    { uint32_t r; if (rt_host_mach_msg(msg, option, send_size, rcv_size, rcv_name, timeout, &r)) return r; }
#endif
    if (!(option & 1)) rt_fatal("mach_msg receive-only not supported yet");
    uint32_t remote = L32(msg + 8), local = L32(msg + 12), id = L32(msg + 20);
    uint32_t b = msg + 32;  /* first argument after header + NDR */
    if (rt_trace == 1) rt_log("[mach] msg id %u to %04x\n", id, remote);
    int err;
#ifdef HOST_MACH
    if (rt_iokit_is_port(remote) || (id >= 2800 && id < 2900)) { rt_iokit_msg(msg, send_size); return 0; }
#endif
    switch (id) {
    case 3801: { /* vm_allocate(task, *address, size, flags) */
        uint32_t addr = L32(b), size = L32(b + 4), flags = L32(b + 8);
        uint32_t g = rt_guest_vm_allocate(size, addr, flags & 1, &err);
        if (rt_trace == 1) rt_log("[vm] allocate addr=%08x size=%08x flags=%x -> %08x err=%d\n", addr, size, flags, g, err);
        uint32_t ex[1] = {g};
        mig_reply(msg, local, id, err, 1, ex);
        return 0; }
    case 3802: rt_guest_vm_deallocate(L32(b), L32(b + 4)); mig_reply(msg, local, id, 0, 0, 0); return 0;
    case 3803: case 3804: case 3811: mig_reply(msg, local, id, 0, 0, 0); return 0;
    case 3809: { /* vm_read_overwrite(task, address, size, data) -> outsize */
        memmove(HP(L32(b + 8)), HP(L32(b)), L32(b + 4));
        uint32_t ex[1] = {L32(b + 4)}; mig_reply(msg, local, id, 0, 1, ex); return 0; }
    case 3808: memmove(HP(L32(b + 8)), HP(L32(b)), L32(b + 4)); mig_reply(msg, local, id, 0, 0, 0); return 0;
    case 3409: { /* task_get_special_port(task, which) */
        uint32_t which = L32(b);
#ifdef HOST_MACH
        uint32_t port = which == 4 ? rt_host_bootstrap_port() : which == 1 ? PORT_TASK : which == 2 ? PORT_HOST : 0;
#else
        uint32_t port = which == 4 ? PORT_BOOT : which == 1 ? PORT_TASK : which == 2 ? PORT_HOST : 0;
#endif
        mig_reply_port(msg, local, id, port); return 0; }
    case 3410: case 3413: mig_reply(msg, local, id, 0, 0, 0); return 0;
#ifdef HOST_MACH
    case 3418: { uint32_t sem = 0; int kr = rt_hsem(100, L32(b), L32(b + 4), 0, &sem);
        if (kr) mig_reply(msg, local, id, kr, 0, 0); else mig_reply_port(msg, local, id, sem); return 0; }	/* semaphore_create */
    case 3419: mig_reply(msg, local, id, rt_hsem(101, L32(msg + 28), 0, 0, 0), 0, 0); return 0;
#else
    case 3418: { uint32_t p = new_port(); mig_reply_port(msg, local, id, p); return 0; } /* semaphore_create */
    case 3419: mig_reply(msg, local, id, 0, 0, 0); return 0;
#endif
    case 3404: mig_reply(msg, local, id, 5 /* KERN_FAILURE: nothing registered */, 0, 0); return 0;
    case 3812: { /* vm_map: complex request, 1 port descriptor (memory object) then NDR + args */
        uint32_t obj = L32(msg + 28), q = msg + 48;
        uint32_t addr = L32(q), size = L32(q + 4), flags = L32(q + 12);
        if (obj != 0) { mig_reply(msg, local, id, 4 /* KERN_INVALID_ARGUMENT */, 0, 0); return 0; }
        uint32_t g = rt_guest_vm_allocate(size, addr, flags & 1, &err);
        uint32_t ex[1] = {g};
        mig_reply(msg, local, id, err, 1, ex);
        return 0; }
    case 3612: case 3613: case 3616: case 3617: mig_reply(msg, local, id, 0, 0, 0); return 0; /* thread info/policy */
#if defined(HOST_MACH) && defined(RT_THREADS)
    /* guest threads (libc pthread_create: thread_create, thread_set_state(PPC_THREAD_STATE), thread_resume) */
    case 3411: { uint32_t t = host_thread_new(); mig_reply_port(msg, local, id, t); return 0; }
    case 3412: case 3604: {			/* create_running(task, flavor, state) / set_state(thread, flavor, state) */
        uint32_t flavor = L32(b), cnt = L32(b + 4), w[40] = {0};
        for (uint32_t i = 0; i < cnt && i < 40; i++) w[i] = L32(b + 8 + 4 * i);
        if (flavor != 1) { mig_reply(msg, local, id, 4, 0, 0); return 0; }
        if (id == 3412) {
            uint32_t t = host_thread_new(); int kr = rt_host_thread_start(w, cnt);
            if (kr) mig_reply(msg, local, id, kr, 0, 0); else mig_reply_port(msg, local, id, t);
            return 0; }
        struct hthread *h = host_thread(remote);
        if (h) { memcpy(h->state, w, sizeof w); h->cnt = cnt; }
        mig_reply(msg, local, id, h ? 0 : 4, 0, 0); return 0; }
    case 3606: {				/* thread_resume: start it the first time */
        struct hthread *h = host_thread(remote); int kr = 0;
        if (h && !h->started && h->cnt) { h->started = 1; kr = rt_host_thread_start(h->state, h->cnt); }
        mig_reply(msg, local, id, kr, 0, 0); return 0; }
    case 3603: {				/* thread_get_state: a fresh PPC state */
        uint32_t want = L32(b + 4), n = want < 40 ? want : 40, ex[41]; ex[0] = n;
        for (uint32_t i = 0; i < n; i++) ex[1 + i] = 0;
        mig_reply(msg, local, id, 0, 1 + n, ex); return 0; }
    case 3600: if (remote == PORT_THREAD) pthread_exit(0); mig_reply(msg, local, id, 0, 0, 0); return 0;	/* thread_terminate */
    case 3605: case 3607: case 3608: case 3609: case 3610: case 3611: mig_reply(msg, local, id, 0, 0, 0); return 0;
#endif
    case 206: mig_reply_port(msg, local, id, PORT_CLOCK); return 0;   /* host_get_clock_service */
#ifdef HOST_MACH
    case 205: mig_reply_port(msg, local, id, rt_iokit_master()); return 0;	/* host_get_io_master: iokit_host.c */
#endif
    case 1000: { struct timespec ts; 
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint32_t ex[2] = {(uint32_t)ts.tv_sec, (uint32_t)ts.tv_nsec}; mig_reply(msg, local, id, 0, 2, ex); return 0; } /* clock_get_time */
    case 202: { uint32_t ex[1] = {4096}; mig_reply(msg, local, id, 0, 1, ex); return 0; } /* host_page_size */
    case 200: { /* host_info(host, flavor, count) */
        uint32_t flavor = L32(b), cnt = L32(b + 4);
        uint32_t data[16] = {0}, n = 0;
        if (flavor == 1) { data[0] = 1; data[1] = 1; data[2] = 0x40000000; data[3] = 18; data[4] = 9; n = 5; } /* basic: ppc 750 (G3: no AltiVec, see mach_darwin1.c) */
        else if (flavor == 3) { data[0] = 10; data[1] = 10; n = 2; }
        else if (flavor == 5) { n = 8; }
        if (n > cnt) n = cnt;
        uint32_t ex[17]; ex[0] = n; for (uint32_t i = 0; i < n; i++) ex[1 + i] = data[i];
        mig_reply(msg, local, id, 0, 1 + n, ex); return 0; }
    case 3204: { uint32_t p = new_port(); uint32_t ex[1] = {p}; mig_reply(msg, local, id, 0, 1, ex); return 0; } /* mach_port_allocate */
    case 3205: case 3206: case 3208: case 3214: case 3218: case 3226: mig_reply(msg, local, id, 0, 0, 0); return 0;
    }
    if (remote == PORT_BOOT) { mig_reply(msg, local, id, 1102 /* BOOTSTRAP_UNKNOWN_SERVICE */, 0, 0); return 0; }
    rt_log("[cheetah-rt] unhandled Mach message id %u to port %04x\n", id, remote);
    mig_reply(msg, local, id, -303 /* MIG_BAD_ID */, 0, 0);
    return 0;
}

#ifdef HOST_MACH
uint32_t rt_task_port_request(uint32_t msg, uint32_t size) { return mach_msg(msg, 1, size, 0, 0, 0); }
#endif
#ifdef MACH_PASSTHRU
uint32_t rt_mach_trap_passthru(int num, const uint32_t *a);
#endif
static uint32_t mach_trap(int num, const uint32_t *a) {
#ifdef MACH_PASSTHRU	/* real kernel Mach (Mac OS X 10.0 on xnu-124): runtime/mach_darwin1.c */
    return rt_mach_trap_passthru(num, a);
#endif
    switch (num) {
#ifdef HOST_MACH
    case -26: return rt_host_reply_port();
#else
    case -26: return new_port();
#endif
    case -27: return PORT_THREAD;
    case -28: return PORT_TASK;
    case -29: return PORT_HOST;
    case -31: return mach_msg(a[0], a[1], a[2], a[3], a[4], a[5]);
    case -32: return mach_msg(a[0], a[1], a[2], a[3], a[4], a[5]);
#ifdef HOST_MACH	/* real semaphores (semaphore_create gave out real names) */
    case -33: case -34: case -35: case -36: case -37: case -38: case -39: { uint32_t x[3] = { a[1], a[2], a[3] }; return rt_hsem(-num, a[0], 0, x, 0); }
#else
    case -33: case -34: case -35: return 0;
    case -36: return 0;
#endif
    case -59: case -60: case -61: rt_host_yield(); return 0;
    case -62: { /* clock_sleep_trap(clock, type, sec, nsec, wakeup*) */
        struct timespec now, ts; clock_gettime(CLOCK_MONOTONIC, &now);
        int64_t want = (int64_t)a[2] * 1000000000LL + a[3];
        if (a[1] == 0) want -= (int64_t)now.tv_sec * 1000000000LL + now.tv_nsec; /* TIME_ABSOLUTE */
        if (want > 0) { ts.tv_sec = want / 1000000000LL; ts.tv_nsec = want % 1000000000LL; nanosleep(&ts, 0); }
        if (a[4]) { clock_gettime(CLOCK_MONOTONIC, &now); S32(a[4], (uint32_t)now.tv_sec); S32(a[4] + 4, (uint32_t)now.tv_nsec); }
        return 0; }
    case -89: S32(a[0], 40); S32(a[0] + 4, 1); return 0; /* mach_timebase_info: 25 MHz => 40 ns/tick */
    case -46: S32(a[1], (uint32_t)getpid()); return 0;   /* pid_for_task */
    }
    rt_log("[cheetah-rt] unimplemented Mach trap %d\n", num);
    return 0x10000003u; /* MACH_SEND_INVALID_DEST-ish */
}

uint32_t rt_ipod_entry(int which);	/* runtime/ipod_plugin.c in CFM builds, else rt_cfm.c's stub */
/* ------------------------------------------------------------------ entry */
int rt_sc(uint32_t pc) {
    int32_t num = (int32_t)C.r[0];
    uint32_t a[8];
    if (num == 0x7FF1) {
        C.cthread_self = C.r[3];
#ifdef GUEST_DARWIN1
        /* Dec 21: 10.0's _pthread_init records 0xC0000000 (a PowerPC Mac's USRSTACK) as the main thread's stack top
         * (pthread + 584, size at + 588); our guest stack is elsewhere (rt_core.c rt_main), so the Thread Manager's
         * ThreadCurrentStackSpace(main) found r1 outside the stack and always answered 0. Internet Explorer checks it
         * before going into nested elements ("under 6 KB: stop"): every page was blank except its background. */
        uint32_t p = C.r[3];
        if (C.stack_size >= 0x400000 && p >= 0x1000 && p < 0xb0000000u && L32(p) == 0x54485244u /* 'THRD' */ && L32(p + 584) == 0xC0000000u) {
            S32(p + 584, C.stack_top);
            rt_log("[thread] main thread's stack top is %08x (pthread had c0000000), size %x, r1 %08x\n", C.stack_top, L32(p + 588), C.r[1]);
        }
#endif
        return 0;
    }
    if (num == 0x7FF2) { C.r[3] = C.cthread_self; return 0; }
    if (num == 0x7FF3) { C.r[3] = 0; return 0; }
    if (num == 0x7FF8 || num == 0x7FF9) { C.r[3] = rt_ipod_entry(num - 0x7FF8); return 0; }	/* iTunes iPod plug-in */
    if (num < 0) {
        for (int i = 0; i < 8; i++) a[i] = C.r[3 + i];
        C.r[3] = mach_trap(num, a);
        deliver_pending();
        return 0;
    }
    int k = 0;
    if (num == 0) { num = (int32_t)C.r[3]; k = 1; }
    else if (num == 198) { num = (int32_t)C.r[4]; k = 2; }
    for (int i = 0; i < 8; i++) a[i] = (3 + k + i) <= 10 ? C.r[3 + k + i] : 0;
    if (rt_trace == 1) {
        rt_log("[sc] %d %s(%08x, %08x, %08x) pc=%08x", num, num < CHEETAH_NSYS ? cheetah_sysnames[num] : "?", a[0], a[1], a[2], pc);
        if ((num == 5 || num == 59 || num == 188 || num == 190 || num == 33 || num == 10 || num == 136 || num == 220 || num == 12) && a[0])
            rt_log(" \"%s\"", GSTR(a[0]));
        rt_log("\n");
    }
    int err;
    for (;;) {
        err = bsd((uint32_t)num, a);
        if (err != EINTR || !any_pending) break;
        /* interrupted by a signal: run the guest handler(s); restart like BSD does when the handler was
         * installed with SA_RESTART (read write wait4 ioctl open recv/send accept ...; never select/sleep) */
        int restart = 0;
        static const int restartable[] = { 3, 4, 5, 7, 27, 28, 29, 30, 54, 120, 121, 133, 102, 101, 0 };
        int is_r = 0;
        for (int k = 0; restartable[k]; k++) if ((int)num == restartable[k]) is_r = 1;
        for (int sg = 1; sg < 32; sg++) if (pending_sigs[sg] && (gsigs[sg].flags & SA_RESTART)) restart = 1;
        deliver_pending();
        if (!(restart && is_r)) break;
    }
    if (rt_trace == 2 && (num == 5 || num == 188 || num == 190 || num == 33 || num == 12 || num == 59 || num == 196 || num == 58) && a[0] > 0x1000)
        rt_log("[f] %s(\"%s\") -> %d\n", num < CHEETAH_NSYS ? cheetah_sysnames[num] : "?", GSTR(a[0]), err);	/* files trace */
    {	/* TenLives diagnostics: pax's failing system calls and its error output go to the console */
        static int is_pax = -1, logged;
        if (is_pax < 0) { const char *p = rt_exec_path, *b = p; for (; p && *p; p++) if (*p == '/') b = p + 1; is_pax = b && b[0] == 'p' && b[1] == 'a' && b[2] == 'x' && !b[3]; }
        if (is_pax && err && err != 17 && err != 66 && logged < 300) {
            logged++;
            char p1[128] = "", p2[128] = "";
            if (a[0] > 0x1000 && a[0] < 0xc0000000u && num != 3 && num != 4 && num != 6) { strncpy(p1, GSTR(a[0]), 127); p1[127] = 0; }
            if ((num == 9 || num == 57 || num == 128) && a[1] > 0x1000) { strncpy(p2, GSTR(a[1]), 127); p2[127] = 0; }
            rt_log("[pax] sc %d errno %d '%s' '%s'\n", num, err, p1, p2);
        }
        if (is_pax && num == 4 && a[0] == 2 && !err && a[2] && logged < 600) {	/* pax's stderr */
            char m[200]; uint32_t n = a[2] < 199 ? a[2] : 199; memcpy(m, HP(a[1]), n); m[n] = 0;
            logged++; rt_log("[pax-err] %s%s", m, (n && m[n - 1] == '\n') ? "" : "\n");
        }
    }
    deliver_pending();
    if (err) { C.r[3] = (uint32_t)err; return 0; }
    C.r[3] = rv0;
    C.r[4] = rv1;
    return 1;
}

#ifdef DARWIN1_KERNEL
/* kill -INFO: writes where the program is right now to the log (Dec 22; for programs that hang or spin) */
static void where_handler(int sig) {
    (void)sig;
    uint32_t sp = C.r[1]; char m[600]; int n = snprintf(m, sizeof m, "[where] lr %08x frames", C.lr);
    for (int i = 0; i < 40 && sp >= 0x1000 && sp < 0xc0000000u && !(sp & 3); i++) {
        uint32_t next = L32(sp);
        if (next <= sp || next - sp > 0x100000) break;
        n += snprintf(m + n, sizeof m - n, " %08x", L32(next + 8)); sp = next;
    }
    rt_log("%s\n", m);
}
#endif
void rt_bridge_init(void) {
#ifdef DARWIN1_KERNEL
    /* faults in translated code must reach host_handler: a blocked SIGSEGV on xnu-124 just retries the
     * faulting instruction forever, and masks survive exec */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = (void (*)(int))host_handler;
    sigaction(SIGSEGV, &sa, 0);
    sigaction(SIGBUS, &sa, 0);
    sigaction(SIGILL, &sa, 0);
    sa.sa_handler = where_handler; sigaction(29 /* SIGINFO */, &sa, 0); sa.sa_handler = (void (*)(int))host_handler;
    sigset_t m; sigemptyset(&m); sigaddset(&m, SIGSEGV); sigaddset(&m, SIGBUS);
    sigprocmask(SIG_UNBLOCK, &m, 0);
#endif
}
