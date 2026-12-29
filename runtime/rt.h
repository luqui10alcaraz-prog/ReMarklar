/* PantherRecomp runtime: CPU state and big-endian guest memory model.
 *
 * Translated code (code_N.c) uses only what is defined here. Guest memory is a flat
 * 32-bit big-endian address space. On the i386 target guest addresses are host
 * addresses (MEMBASE == 0); on the 64-bit host test harness guest memory lives in a
 * reserved 4 GB window at MEMBASE.
 */
#ifndef PANTHER_RT_H
#define PANTHER_RT_H
#include <stdint.h>
#include <stddef.h>
#include <setjmp.h>

typedef union { double d; uint64_t u; } fpr_t;

typedef struct {
    uint32_t r[32];
    fpr_t f[32];
    uint32_t cr, lr, ctr, xer, fpscr, vrsave;
    uint32_t ret;          /* address the last blr returned to */
    uint32_t resv;         /* lwarx reservation */
    int resv_valid;
    uint32_t cthread_self; /* USPRG3 / cthread_set_self value */
    uint32_t resv_raw;     /* lwarx: the reserved word as loaded (for the stwcx. compare-and-swap) */
    uint32_t rv0, rv1;     /* syscall bridge: r3/r4 results */
    uint32_t start_pc;     /* new threads: srr0 from the PPC thread state */
    uint32_t stack_top;    /* guest stack top this thread started with (0: unknown, no check) */
    uint32_t sp_reported;  /* a frame push outside the stack was logged once */
    uint32_t stack_size;   /* how far below stack_top r1 may go (pthread stacks are 0x81000; main 8 MB) */
    /* rt_call's lookup cache (guest address -> translated function), per thread, direct-mapped by address */
#define RT_LC_N 512
    uint32_t lc_addr[RT_LC_N];
    void (*lc_fn[RT_LC_N])(void);
    jmp_buf *probe_jmp;    /* a read that may fault is under way on this thread: where to go on (bridge_posix.c host_handler) */
    uint32_t tail_pc;      /* interpreter / new translations: the code that just returned goes on here (rt_call's loop; Dec 23) */
    uint32_t sj_region;    /* this thread called setjmp from a new translation: its frames must stay (rt_x_tail) */
} cpu_t;

/* stwu r1 (a frame push): a guest stack pointer more than stack_size below the thread's stack top, or above it, is a
 * wild r1 -- IE's OT queue was overwritten by a stack frame in the heap (boots 28-33) */
void rt_sp_bad(uint32_t ea, uint32_t pc);
#define SP_PUSH(ea, pc) do { if (C.stack_top && (uint32_t)(C.stack_top - (ea)) > C.stack_size) rt_sp_bad((ea), (pc)); } while (0)

#ifdef RT_THREADS
/* Each native thread runs on a stack aligned to RT_STACK_ALIGN with its PPC CPU state at the
 * stack's base (the main thread's 512 KB kernel stack, 0xBFF80000-0xC0000000, is already aligned).
 * Host harness (64-bit): 16 MB stacks made by rt_host_darwin.c, the main guest thread included. */
#if defined(__aarch64__) || defined(__x86_64__)
#define RT_STACK_ALIGN 0x1000000u
static inline cpu_t *rt_cpu(void) {
    uintptr_t sp;
#ifdef __aarch64__
    __asm__("mov %0, sp" : "=r" (sp));
#else
    __asm__("movq %%rsp, %0" : "=r" (sp));
#endif
    return (cpu_t *)(sp & ~(uintptr_t)(RT_STACK_ALIGN - 1));
}
#else
#define RT_STACK_ALIGN 0x80000u
static inline cpu_t *rt_cpu(void) {
    uintptr_t sp;
    __asm__("movl %%esp, %0" : "=r" (sp));
    return (cpu_t *)(sp & ~(uintptr_t)(RT_STACK_ALIGN - 1));
}
#endif
/* PPC addresses >= 0xc0000000 (kernel space on i386) are relocated by this, in every process alike */
#define RT_HIGH_SHIFT 0x60000000u
#define C (*rt_cpu())
#else
extern cpu_t C;
#endif

struct rt_fn { uint32_t addr; void (*fn)(void); };
struct rt_seg { uint32_t vmaddr, vmsize, off, filesize; int prot; const char *name; };
struct rt_image { const char *name; uint32_t header; };
struct rt_export { const char *name; uint32_t addr; };

#ifdef RT_IDENTITY
#define MEMBASE ((uintptr_t)0)
#else
extern uintptr_t MEMBASE;
#endif
#define HP(a) ((uint8_t *)(MEMBASE + (uintptr_t)(uint32_t)(a)))

static inline uint32_t rt_ld32(uint32_t a) { uint32_t v; __builtin_memcpy(&v, HP(a), 4); return __builtin_bswap32(v); }
static inline uint32_t rt_ld16(uint32_t a) { uint16_t v; __builtin_memcpy(&v, HP(a), 2); return __builtin_bswap16(v); }
static inline uint64_t rt_ld64(uint32_t a) { uint64_t v; __builtin_memcpy(&v, HP(a), 8); return __builtin_bswap64(v); }
static inline void rt_st32(uint32_t a, uint32_t v) { v = __builtin_bswap32(v); __builtin_memcpy(HP(a), &v, 4); }
static inline void rt_st16(uint32_t a, uint32_t v) { uint16_t h = __builtin_bswap16((uint16_t)v); __builtin_memcpy(HP(a), &h, 2); }
static inline void rt_st64(uint32_t a, uint64_t v) { v = __builtin_bswap64(v); __builtin_memcpy(HP(a), &v, 8); }
static inline float rt_ldf32(uint32_t a) { uint32_t v = rt_ld32(a); float f; __builtin_memcpy(&f, &v, 4); return f; }
static inline void rt_stf32(uint32_t a, float f) { uint32_t v; __builtin_memcpy(&v, &f, 4); rt_st32(a, v); }
static inline uint32_t rt_ld32le(uint32_t a) { uint32_t v; __builtin_memcpy(&v, HP(a), 4); return v; }
static inline uint32_t rt_ld16le(uint32_t a) { uint16_t v; __builtin_memcpy(&v, HP(a), 2); return v; }
static inline void rt_st32le(uint32_t a, uint32_t v) { __builtin_memcpy(HP(a), &v, 4); }
static inline void rt_st16le(uint32_t a, uint32_t v) { uint16_t h = (uint16_t)v; __builtin_memcpy(HP(a), &h, 2); }

#define L32(a) rt_ld32(a)
#define L16(a) rt_ld16(a)
#define L8(a) ((uint32_t)*HP(a))
#define L64(a) rt_ld64(a)
#define LF32(a) rt_ldf32(a)
#define S32(a, v) rt_st32((a), (v))
#define S16(a, v) rt_st16((a), (v))
#define S8(a, v) (*HP(a) = (uint8_t)(v))
#define S64(a, v) rt_st64((a), (v))
#define SF32(a, v) rt_stf32((a), (v))
#define L32LE(a) rt_ld32le(a)
#define L16LE(a) rt_ld16le(a)
#define S32LE(a, v) rt_st32le((a), (v))
#define S16LE(a, v) rt_st16le((a), (v))

#define ROTL(x, n) ((uint32_t)(((uint32_t)(x) << ((n) & 31)) | ((uint32_t)(x) >> ((32 - ((n) & 31)) & 31))))

/* translated code with register caching (RT_REGCACHE, tools/recomp/translate.py) keeps cr / xer in locals: the
 * macros name them through RCR / RXER; everything else (runtime, interpreter) uses the CPU struct */
#ifndef RCR
#define RCR C.cr
#endif
#ifndef RXER
#define RXER C.xer
#endif
#ifndef SPILL
#define SPILL() ((void)0)
#define RELOAD() ((void)0)
#endif
#ifndef RT_TRAP_CALL
#define RT_TRAP_CALL(pc) rt_trap(pc)
#endif
#define GET_CRB(bi) ((RCR >> (31 - (bi))) & 1u)
#define SET_CRB(bi, v) (RCR = (RCR & ~(1u << (31 - (bi)))) | ((uint32_t)(v) << (31 - (bi))))
#define GET_CRF(n) ((RCR >> (28 - 4 * (n))) & 0xFu)
#define SET_CRF(n, v) (RCR = (RCR & ~(0xFu << (28 - 4 * (n)))) | ((((uint32_t)(v)) & 0xFu) << (28 - 4 * (n))))
#define GET_SO() ((RXER >> 31) & 1u)
#define GET_CA() ((RXER >> 29) & 1u)
#define SET_CA(v) (RXER = (RXER & ~0x20000000u) | ((v) ? 0x20000000u : 0u))
#define SET_OV(v) do { if (v) RXER |= 0xC0000000u; else RXER &= ~0x40000000u; } while (0)
#define SET_CR0(r) SET_CRF(0, ((int32_t)(r) < 0 ? 8u : (int32_t)(r) > 0 ? 4u : 2u) | GET_SO())
#define CMP_S(n, a, b) do { int32_t _a = (a), _b = (b); SET_CRF(n, (_a < _b ? 8u : _a > _b ? 4u : 2u) | GET_SO()); } while (0)
#define CMP_U(n, a, b) do { uint32_t _a = (a), _b = (b); SET_CRF(n, (_a < _b ? 8u : _a > _b ? 4u : 2u) | GET_SO()); } while (0)
#define FCMP(n, a, b) do { double _a = (a), _b = (b); uint32_t _c = (_a != _a || _b != _b) ? 1u : _a < _b ? 8u : _a > _b ? 4u : 2u; SET_CRF(n, _c); C.fpscr = (C.fpscr & ~0xF000u) | (_c << 12); } while (0)

#define RETURN() do { C.ret = C.lr; return; } while (0)
/* a mismatched return is a C++ exception (or longjmp-like) transfer: rt_badret runs landing pads and returns 1 when
 * this host frame is stale and must be left too (the guest is resuming in an older frame) */
#define CHECKRET(a) do { if (__builtin_expect(C.ret != (a), 0)) { if (rt_badret(a)) return; } } while (0)
#define TRAP_IF(to, a, b, pc) do { int32_t _a = (int32_t)(a), _b = (int32_t)(b); \
    if ((((to) & 16) && _a < _b) || (((to) & 8) && _a > _b) || (((to) & 4) && _a == _b) || \
        (((to) & 2) && (uint32_t)_a < (uint32_t)_b) || (((to) & 1) && (uint32_t)_a > (uint32_t)_b)) RT_TRAP_CALL(pc); } while (0)

#ifndef COMMPAGE_EA
#define COMMPAGE_EA(a) (a)
#endif
#if defined(__i386__)
/* PPC fmadd without the x87 (the i386 ABI returns a double in st(0): an out-of-line fma() costs x87 ops):
 * a*b + c with the product kept exact (Veltkamp split + TwoSum, ~106-bit intermediate), all SSE, inlined */
static inline uint64_t rt_dbits(double x) { uint64_t u; __builtin_memcpy(&u, &x, 8); return u; }
static inline double rt_fma_sse(double a, double b, double c) {
    double p = a * b;
    uint32_t ea = (uint32_t)(rt_dbits(a) >> 52) & 0x7ff, eb = (uint32_t)(rt_dbits(b) >> 52) & 0x7ff;
    uint32_t ec = (uint32_t)(rt_dbits(c) >> 52) & 0x7ff, ep = (uint32_t)(rt_dbits(p) >> 52) & 0x7ff;
    if (__builtin_expect(ea == 0x7ff || eb == 0x7ff || ec == 0x7ff || ep == 0x7ff || ea == 0 || eb == 0 ||
        ea > 1023 + 500 || eb > 1023 + 500 || ea < 1023 - 450 || eb < 1023 - 450 || ep < 1023 - 900, 0))
        return p + c;
    const double S = 134217729.0;
    double t = S * a, ah = t - (t - a), al = a - ah;
    t = S * b; double bh = t - (t - b), bl = b - bh;
    double e = ((ah * bh - p) + ah * bl + al * bh) + al * bl;
    double s = p + c, z = s - p;
    double f = (p - (s - z)) + (c - z);
    return s + (f + e);
}
#ifdef TL_PENTIUM3
extern double fma(double, double, double);
#define FMA(a, b, c) fma((a), (b), (c))
#else
#define FMA(a, b, c) rt_fma_sse((a), (b), (c))
#endif
#else
#define FMA(a, b, c) __builtin_fma((a), (b), (c))
#endif
#define SQRT(x) __builtin_sqrt(x)
#ifndef INT32_MIN
#define INT32_MIN (-2147483647 - 1)
#endif

/* runtime services used by translated code */
void rt_call(uint32_t addr);
uint32_t rt_lwarx(uint32_t ea);
int rt_stwcx(uint32_t ea, uint32_t v);
int rt_sc(uint32_t pc);
uint32_t rt_mftb(int upper);
void rt_set_fpscr(uint32_t v);
int32_t rt_fctiw(double x, int toward_zero);
void rt_dcbz(uint32_t ea);
void rt_lswi(int rd, uint32_t ea, uint32_t nb);
void rt_stswi(int rs, uint32_t ea, uint32_t nb);
__attribute__((noreturn)) void rt_altivec(uint32_t pc, uint32_t word);
__attribute__((noreturn)) void rt_illegal(uint32_t pc, uint32_t word);
void rt_trap(uint32_t pc);
void rt_badjump(uint32_t target, uint32_t func);
int rt_badret(uint32_t expected);
void rt_log(const char *fmt, ...);
void rt_cpu_name_patch(uint32_t obj, int count);	/* loginwindow.cpatch */
void rt_about_memory(uint32_t mb_at); void rt_about_memory_format(uint32_t mb_at); void rt_about_version(void); void rt_about_frame(void); void rt_front_finder(uint32_t obj);	/* rt_about.inc */
void rt_profile_text(int what, uint32_t str255); void rt_profile_cut(void); void rt_profile_limit(void); void rt_profile_window(void); void rt_profile_memory(void); void rt_profile_layout(void); void rt_profile_grow(uint32_t used); void rt_app_msg(uint32_t obj, const char *name);	/* Apple System Profiler.cpatch */
void rt_clock_wifi_prefix(int slot);	/* loginwindow.cpatch: Wi-Fi status before the menu-bar clock */
void rt_dump_words(uint32_t at, int n);
void rt_airport_change(int step, uint32_t status, uint32_t at);	/* configd.cpatch */
void rt_du_format(void);	/* Disk Utility.cpatch */
void rt_pdisk_name(uint32_t at);	/* System Preferences.cpatch: Startup Disk pane */
void rt_netpane_status(void);	/* System Preferences.cpatch: Network pane AirPort tab connection state */
void rt_airport_join_hook(void);	/* Apple80211 WirelessJoinWEP: pass a WPA/WPA2 password through (Drivers/wifi) */
int rt_sa_wifi(void); int rt_sa_next(void); int rt_sa_film(void); void rt_sa_film_go(void); void rt_sa_film_turn(void);	/* SetupAssistant.cpatch (rt_setup.inc) */
int rt_on_installer(void);	/* Installer.cpatch: started from the installer drive */
int rt_inst_second(void); void rt_inst_begin(uint32_t self); void rt_inst_drawn(void); void rt_inst_fraction(void); void rt_inst_seconds(void); int rt_inst_tick(void);	/* Installer.cpatch: one bar */
extern int rt_desk_pic; void rt_desk_pic_size(void); void rt_desk_pic_src(uint32_t rect); void rt_desk_pic_fill(uint32_t pt);	/* Finder.cpatch */
extern int rt_unwinding;
jmp_buf *rt_jmpslot(uint32_t guest_jmpbuf);
__attribute__((noreturn)) void rt_do_longjmp(uint32_t guest_jmpbuf);

/* generated tables */
extern const unsigned rt_nfuncs;
extern const struct rt_fn rt_funcs[];

#endif
