/* tinylibc: the small slice of libc the PantherRecomp runtime needs, implemented
 * directly on the i386 Darwin kernel ABI so the process maps no native dylibs
 * (Panther's own libraries need the 0x90000000-0xAFFFFFFF range). */
#include "tiny_all.h"

extern long long tiny_sc(long n, ...);
extern long tiny_mach(long n, ...);
extern int tiny_err;
extern void tiny_sigtramp(void);
int errno;
char **environ;

#define SC(...) ({ long long _r = tiny_sc(__VA_ARGS__); if (tiny_err) errno = tiny_err; tiny_err ? -1L : (long)_r; })
#define LO(o) ((long)(uint32_t)((uint64_t)(o)))
#define HI(o) ((long)(uint32_t)((uint64_t)(o) >> 32))

/* ------------------------------------------------------------ syscalls */
ssize_t read(int fd, void *b, size_t n) { return SC(3, fd, b, n); }
ssize_t write(int fd, const void *b, size_t n) { return SC(4, fd, b, n); }
int open(const char *p, int fl, ...) { va_list ap; va_start(ap, fl); int m = va_arg(ap, int); va_end(ap); return (int)SC(5, p, fl, m); }
int close(int fd) { return (int)SC(6, fd); }
pid_t wait4(pid_t p, int *st, int o, struct rusage *ru) { return (pid_t)SC(7, p, st, o, ru); }
int link(const char *a, const char *b) { return (int)SC(9, a, b); }
int unlink(const char *p) { return (int)SC(10, p); }
int symlink(const char *a, const char *b) { return (int)SC(57, a, b); }
int chdir(const char *p) { return (int)SC(12, p); }
int fchdir(int fd) { return (int)SC(13, fd); }
int chmod(const char *p, mode_t m) { return (int)SC(15, p, m); }
int chown(const char *p, uid_t u, gid_t g) { return (int)SC(16, p, u, g); }
pid_t getpid(void) { return (pid_t)SC(20); }
int setuid(uid_t u) { return (int)SC(23, u); }
uid_t getuid(void) { return (uid_t)SC(24); }
uid_t geteuid(void) { return (uid_t)SC(25); }
int access(const char *p, int m) { return (int)SC(33, p, m); }
int kill(pid_t p, int s) { return (int)SC(37, p, s); }
pid_t getppid(void) { return (pid_t)SC(39); }
int dup(int fd) { return (int)SC(41, fd); }
gid_t getegid(void) { return (gid_t)SC(43); }
gid_t getgid(void) { return (gid_t)SC(47); }
int ioctl(int fd, unsigned long req, ...) { va_list ap; va_start(ap, req); void *a = va_arg(ap, void *); va_end(ap); return (int)SC(54, fd, req, a); }
ssize_t readlink(const char *p, char *b, size_t n) { return SC(58, p, b, n); }
int execve(const char *p, char *const a[], char *const e[]) { return (int)SC(59, p, a, e); }
mode_t umask(mode_t m) { return (mode_t)SC(60, m); }
int munmap(void *a, size_t n) { return (int)SC(73, a, n); }
int getgroups(int n, gid_t *g) { return (int)SC(79, n, g); }
int setgroups(int n, const gid_t *g) { return (int)SC(80, n, g); }
pid_t getpgrp(void) { return (pid_t)SC(81); }
int setpgid(pid_t a, pid_t b) { return (int)SC(82, a, b); }
int getdtablesize(void) { return (int)SC(89); }
int dup2(int a, int b) { return (int)SC(90, a, b); }
int fcntl(int fd, int c, ...) { va_list ap; va_start(ap, c); long a = va_arg(ap, long); va_end(ap); return (int)SC(92, fd, c, a); }
int select(int n, fd_set *r, fd_set *w, fd_set *e, struct timeval *t) { return (int)SC(93, n, r, w, e, t); }
int fsync(int fd) { return (int)SC(95, fd); }
void sync(void) { (void)SC(36); }
int mprotect(void *a, unsigned long len, int prot) { return (int)SC(74, a, len, prot); }
int getrusage(int w, struct rusage *r) { return (int)SC(117, w, r); }
ssize_t readv(int fd, const struct iovec *v, int n) { return SC(120, fd, v, n); }
ssize_t writev(int fd, const struct iovec *v, int n) { return SC(121, fd, v, n); }
int fchown(int fd, uid_t u, gid_t g) { return (int)SC(123, fd, u, g); }
int fchmod(int fd, mode_t m) { return (int)SC(124, fd, m); }
int setreuid(uid_t a, uid_t b) { return (int)SC(126, a, b); }
int setregid(gid_t a, gid_t b) { return (int)SC(127, a, b); }
int rename(const char *a, const char *b) { return (int)SC(128, a, b); }
int mkdir(const char *p, mode_t m) { return (int)SC(136, p, m); }
int rmdir(const char *p) { return (int)SC(137, p); }
int utimes(const char *p, const struct timeval *t) { return (int)SC(138, p, t); }
pid_t setsid(void) { return (pid_t)SC(147); }
#ifdef DARWIN1_KERNEL	/* xnu-124 has no getpgid/pread/pwrite */
pid_t getpgid(pid_t p) { if (p == 0 || p == getpid()) return getpgrp(); errno = 3 /* ESRCH */; return -1; }
#define TINY_POS_IO(name, buf_t, sysno) \
ssize_t name(int fd, buf_t b, size_t n, off_t o) { \
    off_t cur = lseek(fd, 0, 1); if (cur < 0 || lseek(fd, o, 0) < 0) return -1; \
    ssize_t r = SC(sysno, fd, b, n); int e = errno; lseek(fd, cur, 0); errno = e; return r; }
TINY_POS_IO(pread, void *, 3)
TINY_POS_IO(pwrite, const void *, 4)
#else
pid_t getpgid(pid_t p) { return (pid_t)SC(151, p); }
ssize_t pread(int fd, void *b, size_t n, off_t o) { return SC(153, fd, b, n, LO(o), HI(o)); }
ssize_t pwrite(int fd, const void *b, size_t n, off_t o) { return SC(154, fd, b, n, LO(o), HI(o)); }
#endif
int statfs(const char *p, struct statfs *s) { return (int)SC(157, p, s); }
int fstatfs(int fd, struct statfs *s) { return (int)SC(158, fd, s); }
int setgid(gid_t g) { return (int)SC(181, g); }
int setegid(gid_t g) { return (int)SC(182, g); }
int seteuid(uid_t u) { return (int)SC(183, u); }
int stat(const char *p, struct stat *s) { return (int)SC(188, p, s); }
int fstat(int fd, struct stat *s) { return (int)SC(189, fd, s); }
int lstat(const char *p, struct stat *s) { return (int)SC(190, p, s); }
long pathconf(const char *p, int n) { return SC(191, p, n); }
long fpathconf(int fd, int n) { return SC(192, fd, n); }
int getrlimit(int r, struct rlimit *l) { return (int)SC(194, r, l); }
int setrlimit(int r, const struct rlimit *l) { return (int)SC(195, r, l); }
void *mmap(void *a, size_t n, int p, int f, int fd, off_t o) { long r = SC(197, a, n, p, f, fd, LO(o), HI(o)); return r == -1 && tiny_err ? MAP_FAILED : (void *)r; }
int truncate(const char *p, off_t o) { return (int)SC(200, p, LO(o), HI(o)); }
int ftruncate(int fd, off_t o) { return (int)SC(201, fd, LO(o), HI(o)); }
int sysctl(int *n, unsigned l, void *o, size_t *ol, void *nw, size_t nl) { return (int)SC(202, n, l, o, ol, nw, nl); }
#ifdef DARWIN1_KERNEL	/* not in xnu-124 */
int issetugid(void) { return 0; }
int setlogin(const char *n) { return (int)SC(50, n); }
#else
int issetugid(void) { return (int)SC(327); }
#endif
void _exit(int c) { for (;;) tiny_sc(1, c); }

off_t lseek(int fd, off_t o, int w) {
    long long r = tiny_sc(199, fd, LO(o), HI(o), w);
    if (tiny_err) { errno = tiny_err; return -1; }
    return (off_t)r;
}
pid_t fork(void) {
    long long r = tiny_sc(2);
    if (tiny_err) { errno = tiny_err; return -1; }
    return ((uint32_t)((uint64_t)r >> 32)) ? 0 : (pid_t)(uint32_t)r;  /* edx = 1 in the child */
}
int pipe(int fds[2]) {
    long long r = tiny_sc(42);
    if (tiny_err) { errno = tiny_err; return -1; }
    fds[0] = (int)(uint32_t)r; fds[1] = (int)(uint32_t)((uint64_t)r >> 32);
    return 0;
}
int gettimeofday(struct timeval *tv, void *tz) {
    struct timeval t = {0, 0};
    long long r = tiny_sc(116, &t, tz);
    if (tiny_err) { errno = tiny_err; return -1; }
    if ((uint32_t)r) { t.tv_sec = (time_t)(uint32_t)r; t.tv_usec = (suseconds_t)(uint32_t)((uint64_t)r >> 32); } /* 10.5+ returns in eax:edx */
    if (tv) *tv = t;
    return 0;
}
int clock_gettime(int c, struct timespec *ts) { struct timeval tv; (void)c; gettimeofday(&tv, 0); ts->tv_sec = tv.tv_sec; ts->tv_nsec = tv.tv_usec * 1000; return 0; }
int nanosleep(const struct timespec *t, struct timespec *rem) { struct timeval tv = {t->tv_sec, (suseconds_t)(t->tv_nsec / 1000)}; (void)rem; return select(0, 0, 0, 0, &tv); }
int sched_yield(void) { tiny_mach(-59, 0); return 0; }

/* signals: kernel wants struct __sigaction {handler, tramp, mask, flags} */
#ifdef DARWIN1_KERNEL
/* xnu-124: struct sigaction is {handler, mask, flags}; the kernel calls the handler directly, so
 * route everything through tiny_sigtramp, which calls the real handler and then sigreturn. */
extern void (*tiny_sighandlers[32])(int);
int sigaction(int sig, const struct sigaction *a, struct sigaction *o) {
    struct { void *h; sigset_t mask; int flags; } k, ok;
    void (*prev)(int) = (sig > 0 && sig < 32) ? tiny_sighandlers[sig] : 0;
    if (a) {
        void (*h)(int) = a->sa_handler;
        k.h = (h == SIG_DFL || h == SIG_IGN) ? (void *)h : (void *)tiny_sigtramp;
        k.mask = a->sa_mask; k.flags = a->sa_flags & ~SA_SIGINFO;
    }
    int r = (int)SC(46, sig, a ? &k : 0, o ? &ok : 0);
    if (r == 0 && a && sig > 0 && sig < 32) tiny_sighandlers[sig] = a->sa_handler;
    if (r == 0 && o) { o->sa_handler = ok.h == (void *)tiny_sigtramp ? prev : (void (*)(int))ok.h; o->sa_mask = ok.mask; o->sa_flags = ok.flags; }
    return r;
}
int sigprocmask(int how, const sigset_t *s, sigset_t *o) {	/* by value, old mask in eax */
    long long r = s ? tiny_sc(48, how, *s) : tiny_sc(48, SIG_BLOCK, 0);	/* NULL set = query */
    if (tiny_err) { errno = tiny_err; return -1; }
    if (o) *o = (sigset_t)(uint32_t)r;
    return 0;
}
int sigpending(sigset_t *s) { long long r = tiny_sc(52); if (tiny_err) { errno = tiny_err; return -1; } *s = (sigset_t)(uint32_t)r; return 0; }
#else
int sigaction(int sig, const struct sigaction *a, struct sigaction *o) {
    struct { void *h; void *tramp; sigset_t mask; int flags; } k;
    if (a) { k.h = (void *)a->sa_handler; k.tramp = (void *)tiny_sigtramp; k.mask = a->sa_mask; k.flags = a->sa_flags; }
    return (int)SC(46, sig, a ? &k : 0, o);
}
int sigprocmask(int how, const sigset_t *s, sigset_t *o) { return (int)SC(48, how, s, o); }
int sigpending(sigset_t *s) { return (int)SC(52, s); }
#endif
int sigsuspend(const sigset_t *s) { return (int)SC(111, *s); }

/* terminal */
int tcgetattr(int fd, struct termios *t) { return ioctl(fd, 0x402c7413u, t); }
int tcsetattr(int fd, int how, const struct termios *t) { return ioctl(fd, 0x802c7414u + (unsigned)how, (void *)t); }
int tcgetpgrp(int fd) { int p; return ioctl(fd, 0x40047477u, &p) < 0 ? -1 : p; }
int tcsetpgrp(int fd, pid_t p) { return ioctl(fd, 0x80047476u, &p); }
char *getlogin(void) { static char b[256]; return SC(49, b, sizeof b) < 0 ? 0 : b; }
struct passwd *getpwuid(uid_t u) { (void)u; return 0; }

/* directories on getdirentries(2) */
struct tiny_dir { int fd; long base; int len, pos; char buf[8192]; };
DIR *fdopendir(int fd) { DIR *d = calloc(1, sizeof *d); d->fd = fd; return d; }
struct dirent *readdir(DIR *d) {
    for (;;) {
        if (d->pos >= d->len) {
            d->len = (int)SC(196, d->fd, d->buf, sizeof d->buf, &d->base);
            d->pos = 0;
            if (d->len <= 0) return 0;
        }
        struct dirent *e = (struct dirent *)(d->buf + d->pos);
        if (e->d_reclen == 0) { d->len = 0; return 0; }
        d->pos += e->d_reclen;
        if (e->d_ino) return e;
    }
}
int closedir(DIR *d) { close(d->fd); free(d); return 0; }
int getmntinfo(struct statfs **out, int flags) {
    static struct statfs *buf;
    int n = (int)SC(18, 0, 0, flags);
    if (n <= 0) return n;
    buf = calloc((size_t)n + 4, sizeof *buf);
    n = (int)SC(18, buf, (n + 4) * (int)sizeof *buf, flags);
    *out = buf;
    return n;
}

/* ------------------------------------------------------------ memory */
static char *heap_cur, *heap_end;
static volatile int heap_lock;	/* threads allocate at once (guest threads, the ppcx background translator) */
void *malloc(size_t n) {
    n = (n + 15) & ~(size_t)15;
    unsigned tries = 0;	/* gives up its turn after a few tries (Dec 22, see RT_LOCK in rt_internal.h) */
    while (__sync_lock_test_and_set(&heap_lock, 1)) { if (++tries < 50) __builtin_ia32_pause(); else sched_yield(); }
    if (heap_cur + n + 16 > heap_end) {
        size_t chunk = n + 16 > (1u << 20) ? n + 16 : (1u << 20);
        char *p = mmap(0, chunk, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p == MAP_FAILED) { __sync_lock_release(&heap_lock); return 0; }
        heap_cur = p; heap_end = p + chunk;
    }
    *(size_t *)heap_cur = n;
    void *r = heap_cur + 16;
    heap_cur += n + 16;
    __sync_lock_release(&heap_lock);
    return r;
}
void *calloc(size_t a, size_t b) { void *p = malloc(a * b); if (p) memset(p, 0, a * b); return p; }
void *realloc(void *p, size_t n) { void *q = malloc(n); if (p && q) { size_t o = *(size_t *)((char *)p - 16); memcpy(q, p, o < n ? o : n); } return q; }
void free(void *p) { (void)p; }

void *memcpy(void *d, const void *s, size_t n) { return memmove(d, s, n); }
void *memmove(void *d, const void *s, size_t n) {
    unsigned char *dp = d; const unsigned char *sp = s;
    if (dp == sp || !n) return d;
    if (dp < sp || dp >= sp + n) {
        while (n >= 4 && !(((uintptr_t)dp | (uintptr_t)sp) & 3)) { *(uint32_t *)dp = *(const uint32_t *)sp; dp += 4; sp += 4; n -= 4; }
        while (n--) *dp++ = *sp++;
    } else {
        dp += n; sp += n;
        while (n--) *--dp = *--sp;
    }
    return d;
}
void *memset(void *d, int c, size_t n) { unsigned char *p = d; while (n--) *p++ = (unsigned char)c; return d; }
int memcmp(const void *a, const void *b, size_t n) { const unsigned char *x = a, *y = b; for (; n; n--, x++, y++) if (*x != *y) return *x - *y; return 0; }
size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
int strcmp(const char *a, const char *b) { while (*a && *a == *b) a++, b++; return (unsigned char)*a - (unsigned char)*b; }
int strncmp(const char *a, const char *b, size_t n) { for (; n; n--, a++, b++) { if (*a != *b) return (unsigned char)*a - (unsigned char)*b; if (!*a) return 0; } return 0; }
char *strncpy(char *d, const char *s, size_t n) { size_t i = 0; for (; i < n && s[i]; i++) d[i] = s[i]; for (; i < n; i++) d[i] = 0; return d; }
char *getenv(const char *k) {
    size_t l = strlen(k);
    for (char **e = environ; e && *e; e++) if (!strncmp(*e, k, l) && (*e)[l] == '=') return *e + l + 1;
    return 0;
}

/* ------------------------------------------------------------ stdio */
struct tiny_file { int fd; };
static struct tiny_file f_out = {1}, f_err = {2};
FILE *stdout = &f_out, *stderr = &f_err;
int fflush(FILE *f) { (void)f; return 0; }
FILE *fopen(const char *p, const char *m) {
    int fl = m[0] == 'r' ? O_RDONLY : m[0] == 'a' ? (O_WRONLY | O_CREAT | O_APPEND) : (O_WRONLY | O_CREAT | O_TRUNC);
    int fd = open(p, fl, 0644);
    if (fd < 0) return 0;
    FILE *f = malloc(sizeof *f); f->fd = fd; return f;
}
int fclose(FILE *f) { close(f->fd); return 0; }

static void out_num(char *buf, size_t cap, size_t *k, unsigned long long v, int base, int upper, int width, int zero, int left, int neg) {
    char tmp[32]; int n = 0;
    const char *dig = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    do { tmp[n++] = dig[v % (unsigned)base]; v /= (unsigned)base; } while (v);
    if (neg) tmp[n++] = '-';
    int pad = width > n ? width - n : 0;
    if (!left && !zero) while (pad-- > 0) { if (*k < cap) buf[*k] = ' '; (*k)++; }
    if (!left && zero) { if (neg) { if (*k < cap) buf[*k] = '-'; (*k)++; n--; } while (pad-- > 0) { if (*k < cap) buf[*k] = '0'; (*k)++; } }
    while (n) { if (*k < cap) buf[*k] = tmp[--n]; (*k)++; }
    if (left) while (pad-- > 0) { if (*k < cap) buf[*k] = ' '; (*k)++; }
}

int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
    size_t k = 0;
    if (cap == 0) buf = 0;
    size_t lim = cap ? cap - 1 : 0;
    for (; *fmt; fmt++) {
        if (*fmt != '%') { if (k < lim) buf[k] = *fmt; k++; continue; }
        fmt++;
        int left = 0, zero = 0, width = 0, lng = 0;
        for (;; fmt++) { if (*fmt == '-') left = 1; else if (*fmt == '0') zero = 1; else break; }
        if (*fmt == '*') { width = va_arg(ap, int); fmt++; if (width < 0) { left = 1; width = -width; } }
        while (*fmt >= '0' && *fmt <= '9') width = width * 10 + (*fmt++ - '0');
        int prec = -1;		/* only %s uses it */
        if (*fmt == '.') {
            prec = 0; fmt++;
            if (*fmt == '*') { prec = va_arg(ap, int); fmt++; }
            else while (*fmt >= '0' && *fmt <= '9') prec = prec * 10 + (*fmt++ - '0');
        }
        while (*fmt == 'l' || *fmt == 'z' || *fmt == 'h') { if (*fmt == 'l') lng++; fmt++; }
        switch (*fmt) {
        case 'd': case 'i': { long long v = lng >= 2 ? va_arg(ap, long long) : va_arg(ap, long);
            out_num(buf, lim, &k, (unsigned long long)(v < 0 ? -v : v), 10, 0, width, zero, left, v < 0); break; }
        case 'u': { unsigned long long v = lng >= 2 ? va_arg(ap, unsigned long long) : va_arg(ap, unsigned long);
            out_num(buf, lim, &k, v, 10, 0, width, zero, left, 0); break; }
        case 'x': case 'X': { unsigned long long v = lng >= 2 ? va_arg(ap, unsigned long long) : va_arg(ap, unsigned long);
            out_num(buf, lim, &k, v, 16, *fmt == 'X', width, zero, left, 0); break; }
        case 'p': out_num(buf, lim, &k, (uintptr_t)va_arg(ap, void *), 16, 0, 8, 1, 0, 0); break;
        case 'c': { char c = (char)va_arg(ap, int); if (k < lim) buf[k] = c; k++; break; }
        case 's': { const char *s = va_arg(ap, const char *); if (!s) s = "(null)";
            size_t l = 0; while ((prec < 0 || l < (size_t)prec) && s[l]) l++;
            int pad = width > (int)l ? width - (int)l : 0;
            if (!left) while (pad-- > 0) { if (k < lim) buf[k] = ' '; k++; }
            for (size_t i = 0; i < l; i++) { if (k < lim) buf[k] = s[i]; k++; }
            if (left) while (pad-- > 0) { if (k < lim) buf[k] = ' '; k++; }
            break; }
        case '%': if (k < lim) buf[k] = '%'; k++; break;
        default: break;
        }
    }
    if (buf) buf[k < lim ? k : lim] = 0;
    return (int)k;
}
int snprintf(char *b, size_t n, const char *f, ...) { va_list ap; va_start(ap, f); int r = vsnprintf(b, n, f, ap); va_end(ap); return r; }
int vfprintf(FILE *f, const char *fmt, va_list ap) {
    char b[2048]; int n = vsnprintf(b, sizeof b, fmt, ap);
    write(f->fd, b, (size_t)(n < (int)sizeof b ? n : (int)sizeof b - 1));
    return n;
}
int fprintf(FILE *f, const char *fmt, ...) { va_list ap; va_start(ap, fmt); int r = vfprintf(f, fmt, ap); va_end(ap); return r; }
size_t fwrite(const void *p, size_t sz, size_t n, FILE *f) { ssize_t r = write(f->fd, p, sz * n); return r < 0 ? 0 : (size_t)r / (sz ? sz : 1); }
int fputs(const char *s, FILE *f) { return (int)write(f->fd, s, strlen(s)); }
int fputc(int c, FILE *f) { char ch = (char)c; return write(f->fd, &ch, 1) == 1 ? c : -1; }
int putchar(int c) { return fputc(c, stdout); }
int puts(const char *s) { fputs(s, stdout); return fputc('\n', stdout); }
void perror(const char *s) { fprintf(stderr, "%s: errno %d\n", s, errno); }
void exit(int c) { _exit(c); }

/* ------------------------------------------------------------ math (SSE2) */
int fesetround(int m) {
    /* both units: SSE does the arithmetic, but fma() (PPC fmadd) runs on the x87 */
    uint32_t csr; __asm__ volatile("stmxcsr %0" : "=m"(csr));
    csr = (csr & ~0x6000u) | ((uint32_t)m << 3);
    __asm__ volatile("ldmxcsr %0" : : "m"(csr));
    uint16_t cw; __asm__ volatile("fnstcw %0" : "=m"(cw));
#ifdef TL_PENTIUM3
    /* PPC double operations and the split product in fma need 53 bits. */
    cw = (uint16_t)((cw & ~0x0F00u) | (uint16_t)m | 0x0200u);
#else
    cw = (uint16_t)((cw & ~0x0C00u) | (uint16_t)m | 0x0300u);	/* rounding = m, 64-bit precision */
#endif
    __asm__ volatile("fldcw %0" : : "m"(cw));
    return 0;
}
/* trunc and fma without the x87: on a real Sandy Bridge the x87 path ran pathologically slowly in the
 * translated GUI processes (fma/trunc were the top of every profile), QEMU never showed it */
static inline uint64_t tl_bits(double x) { uint64_t u; __builtin_memcpy(&u, &x, 8); return u; }
static inline double tl_dbl(uint64_t u) { double x; __builtin_memcpy(&x, &u, 8); return x; }
double trunc(double x) {
    uint64_t u = tl_bits(x);
    int e = (int)((u >> 52) & 0x7ff) - 1023;
    if (e >= 52) return x;					/* already integral, or inf/nan */
    if (e < 0) return tl_dbl(u & 0x8000000000000000ull);	/* |x| < 1: signed zero */
    return tl_dbl(u & ~((1ull << (52 - e)) - 1));
}
double nearbyint(double x) {
    if (!(x > -4503599627370496.0 && x < 4503599627370496.0)) return x;
    volatile double big = x < 0 ? -4503599627370496.0 : 4503599627370496.0;
    volatile double t = x + big;
    return t - big;
}
#ifdef TL_PENTIUM3
double sqrt(double x) { double r; __asm__("fsqrt" : "=t"(r) : "0"(x)); return r; }
#else
double sqrt(double x) { double r; __asm__("sqrtsd %1, %0" : "=x"(r) : "x"(x)); return r; }
#endif
#pragma STDC FP_CONTRACT OFF
/* a*b + c with the product kept exact (Dekker/Veltkamp split + TwoSum: ~106-bit intermediate), SSE only */
double fma(double a, double b, double c) {
    volatile double p = a * b;
    uint32_t ea = (uint32_t)(tl_bits(a) >> 52) & 0x7ff, eb = (uint32_t)(tl_bits(b) >> 52) & 0x7ff;
    uint32_t ec = (uint32_t)(tl_bits(c) >> 52) & 0x7ff, ep = (uint32_t)(tl_bits(p) >> 52) & 0x7ff;
    /* specials, zeros, and products near overflow/underflow: the plain expression is what PPC gives there */
    if (ea == 0x7ff || eb == 0x7ff || ec == 0x7ff || ep == 0x7ff || ea == 0 || eb == 0 ||
        ea > 1023 + 500 || eb > 1023 + 500 || ea < 1023 - 450 || eb < 1023 - 450 || ep < 1023 - 900)
        return p + c;
    const double S = 134217729.0;				/* 2^27 + 1 */
    volatile double t = S * a; double ah = t - (t - a), al = a - ah;
    t = S * b; double bh = t - (t - b), bl = b - bh;
    double e = ((ah * bh - p) + ah * bl + al * bh) + al * bl;	/* a*b == p + e exactly */
    volatile double s = p + c; double z = s - p;
    double f = (p - (s - z)) + (c - z);				/* p + c == s + f exactly */
    return s + (f + e);
}

/* ------------------------------------------------------------ compiler support */
static uint64_t udivmod64(uint64_t n, uint64_t d, uint64_t *rem) {
    if (d == 0) { if (rem) *rem = 0; return 0; }
    uint64_t q = 0, r = 0;
    for (int i = 63; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1);
        if (r >= d) { r -= d; q |= 1ull << i; }
    }
    if (rem) *rem = r;
    return q;
}
uint64_t __udivdi3(uint64_t n, uint64_t d) { return udivmod64(n, d, 0); }
uint64_t __umoddi3(uint64_t n, uint64_t d) { uint64_t r; udivmod64(n, d, &r); return r; }
int64_t __divdi3(int64_t n, int64_t d) {
    int neg = (n < 0) ^ (d < 0);
    uint64_t q = udivmod64(n < 0 ? -(uint64_t)n : (uint64_t)n, d < 0 ? -(uint64_t)d : (uint64_t)d, 0);
    return neg ? -(int64_t)q : (int64_t)q;
}
int64_t __moddi3(int64_t n, int64_t d) {
    uint64_t r;
    udivmod64(n < 0 ? -(uint64_t)n : (uint64_t)n, d < 0 ? -(uint64_t)d : (uint64_t)d, &r);
    return n < 0 ? -(int64_t)r : (int64_t)r;
}

/* ------------------------------------------------------------ entry */
extern int main(int, char **, char **);
void tiny_main(int argc, char **argv, char **envp) {
    environ = envp;
    exit(main(argc, argv, envp));
}

char *strrchr(const char *s, int c) { const char *r = 0; for (;; s++) { if (*s == (char)c) r = s; if (!*s) return (char *)r; } }
char *strstr(const char *h, const char *n) {
    if (!*n) return (char *)h;
    for (; *h; h++) { const char *a = h, *b = n; while (*a && *b && *a == *b) { a++; b++; } if (!*b) return (char *)h; }
    return 0;
}
