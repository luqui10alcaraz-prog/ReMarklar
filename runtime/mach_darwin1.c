/*
 * Real Mach for the recompiled Mac OS X 10.0 userland on xnu-124 i386 (MACH_PASSTHRU).
 *
 * The guest is a big-endian PPC world, the kernel little-endian. Guest memory is identity-mapped,
 * so the kernel reads and writes guest buffers directly; this file only fixes byte order:
 *   - Mach traps go to the kernel by number (both architectures share xnu-124's mach_trap_table);
 *     traps that write through pointers get their results swapped.
 *   - mach_msg: the header, descriptors (words 0-1; the bitfield word has the same byte layout in
 *     both ABIs), OOL port arrays and the receive trailer are swapped on the way in and out.
 *   - Message bodies are swapped only for kernel MIG messages: requests to kernel objects
 *     (mach_port_kernel_object, cached per name), their replies (id + 100), and kernel-originated
 *     notifications. Layouts come from runtime/mig_swap_darwin1.h (tools/gen_mig_swap.py).
 *   - Messages between two recompiled processes are big-endian on both ends; bodies pass untouched.
 */
#include "rt.h"
#include "rt_internal.h"
#include "tiny_all.h"
#include "mig_swap_darwin1.h"

extern long tiny_mach(long n, ...);

#define MACH_SEND_MSG		0x00000001
#define MACH_RCV_MSG		0x00000002
#define MACH_MSGH_BITS_COMPLEX	0x80000000u
#define MACH_RCV_TOO_LARGE	0x10004004
#define MACH_MSG_SUCCESS	0

static inline uint32_t bs32(uint32_t v) { return __builtin_bswap32(v); }
static inline uint32_t rd(uint32_t a) { uint32_t v; __builtin_memcpy(&v, HP(a), 4); return v; }   /* raw */
static inline void wr(uint32_t a, uint32_t v) { __builtin_memcpy(HP(a), &v, 4); }
static inline void sw(uint32_t a) { wr(a, bs32(rd(a))); }

/* ------------------------------------------------------------ kernel-object cache */
#define KC_N 1024
static struct { uint32_t name; int8_t kernel; } kc[KC_N];
static uint32_t self_task, native_reply;

static void kc_forget(uint32_t name) {
    for (unsigned i = 0, h = name % KC_N; i < KC_N; i++, h = (h + 1) % KC_N) {
        if (kc[h].name == name) { kc[h].kernel = -1; return; }
        if (kc[h].name == 0) return;
    }
}

/* native (little-endian) mach_port_kernel_object(task, name, &type, &addr) */
static int query_kernel_object(uint32_t name) {
    struct { uint32_t bits, size, remote, local, reserved, id; uint8_t ndr[8]; uint32_t a[8]; } m;
    __builtin_memset(&m, 0, sizeof m);
    if (!native_reply) native_reply = (uint32_t)tiny_mach(-26);
    m.bits = 19 | (21u << 8);		/* COPY_SEND, MAKE_SEND_ONCE */
    m.size = 24 + 8 + 4;
    m.remote = self_task; m.local = native_reply; m.id = 3225;
    m.ndr[4] = 1;			/* int_rep: little endian */
    m.a[0] = name;
    long r = tiny_mach(-32, &m, MACH_SEND_MSG | MACH_RCV_MSG, m.size, (uint32_t)sizeof m, native_reply, 0, 0, 0, 0);
    if (rt_trace == 1) rt_log("[mach] kernel_object(%x): r=%lx id=%u ret=%x type=%x\n", name, r, m.id, m.a[0], m.a[1]);
    if (r != 0 || m.id != 3325) return 0;
    return m.a[0] == 0 /* RetCode */ && m.a[1] != 0 /* object type */;
}

/* mach_port_kernel_object answers KERN_FAILURE on a release xnu-124, so kernel ports are tracked:
 * the self ports, plus every port right that arrives in the body of a kernel reply (task_threads,
 * host_get_clock_service, io_* objects, semaphores, ...), except task_get_special_port /
 * task_get_exception_ports replies, which hand out user ports such as the bootstrap port. */
static void kc_set(uint32_t name, int k) {
    if (name == 0 || name == 0xffffffffu) return;
    unsigned h = name % KC_N;
    for (unsigned i = 0; i < KC_N; i++, h = (h + 1) % KC_N)
        if (kc[h].name == name || kc[h].name == 0) { kc[h].name = name; kc[h].kernel = (int8_t)k; return; }
}

static int is_kernel_port(uint32_t name) {
    if (name == 0 || name == 0xffffffffu) return 0;
    if (!self_task) {
        self_task = (uint32_t)tiny_mach(-28);
        kc_set(self_task, 1);
        kc_set((uint32_t)tiny_mach(-29), 1);	/* host */
    }
    unsigned h = name % KC_N;
    for (unsigned i = 0; i < KC_N; i++, h = (h + 1) % KC_N) {
        if (kc[h].name == name) return kc[h].kernel > 0;
        if (kc[h].name == 0) break;
    }
    return 0;
}

static int learning_kernel_ports;
static uint32_t host_info_flavor;

static struct { uint32_t stale, fresh; } reply_map[16];
/* a forked child has a new IPC space: forget every cached name */
static int rt_forked;
void rt_mach_fork_child(void) {
    rt_forked = 1;
    __builtin_memset(kc, 0, sizeof kc);
    __builtin_memset(reply_map, 0, sizeof reply_map);
    self_task = 0; native_reply = 0;
}	/* set while converting a kernel reply that hands out kernel ports */

/* ------------------------------------------------------------ MIG body programs */
static const char *mig_prog(uint32_t id) {
    int lo = 0, hi = MIG_SWAPS_N - 1;
    while (lo <= hi) {
        int m = (lo + hi) / 2;
        if (mig_swaps[m].id == id) return mig_swaps[m].prog;
        if (mig_swaps[m].id < id) lo = m + 1; else hi = m - 1;
    }
    return 0;
}

static inline unsigned u16at(const char *p) { return (unsigned)(uint8_t)p[0] | ((unsigned)(uint8_t)p[1] << 8); }

/* Swap the descriptors starting at p; returns the address after them. to_kernel: BE -> LE. */
static int ool_ints;	/* Dec 23: this kernel reply hands out arrays of 32-bit numbers in memory of their own (processor ticks, port names): they
			 * stayed little-endian, and CPU Monitor showed an idle processor as busy */
static uint32_t swap_descriptors(uint32_t p, uint32_t end, int to_kernel, int ool_port_arrays) {
    uint32_t n = to_kernel ? bs32(rd(p)) : rd(p);
    sw(p); p += 4;
    for (uint32_t i = 0; i < n && p + 12 <= end; i++, p += 12) {
        uint8_t type = *(uint8_t *)HP(p + 11);
        uint32_t w0 = to_kernel ? bs32(rd(p)) : rd(p), w1 = to_kernel ? bs32(rd(p + 4)) : rd(p + 4);
        if (type == 2 && ool_port_arrays && w0)	/* OOL ports: swap the name array itself */
            for (uint32_t k = 0; k < w1; k++) sw(w0 + 4 * k);
        if (type == 1 && ool_ints && !to_kernel && w0)
            for (uint32_t k = 0; k + 4 <= w1; k += 4) sw(w0 + k);
        if (type == 0 && !to_kernel) kc_set(w0, learning_kernel_ports);	/* names we just received */
        sw(p); sw(p + 4);
    }
    return p;
}

static void run_prog(const char *prog, uint32_t p, uint32_t end, int to_kernel) {
    uint32_t cnt = 0;
    for (const char *op = prog; *op != 'E' && p < end; ) {
        char c = *op++;
        unsigned n = 0;
        switch (c) {
        case 'D': p = swap_descriptors(p, end, to_kernel, 1); break;
        case 'C': cnt = to_kernel ? bs32(rd(p)) : rd(p); sw(p); p += 4; break;
        case 'W': n = u16at(op); op += 2; for (unsigned i = 0; i < n && p < end; i++, p += 4) sw(p); break;
        case 'H': n = u16at(op); op += 2;
            for (unsigned i = 0; i < n; i++, p += 2) { uint16_t v; __builtin_memcpy(&v, HP(p), 2); v = __builtin_bswap16(v); __builtin_memcpy(HP(p), &v, 2); }
            p = (p + 3) & ~3u; break;
        case 'Q': n = u16at(op); op += 2;
            for (unsigned i = 0; i < n; i++, p += 8) { uint64_t v; __builtin_memcpy(&v, HP(p), 8); v = __builtin_bswap64(v); __builtin_memcpy(HP(p), &v, 8); }
            break;
        case 'B': n = u16at(op); op += 2; p += n; break;
        case 'V': {
            char k = op[0]; unsigned es = u16at(op + 2), max = u16at(op + 4); op += 6;
            if (cnt > max) cnt = max;
            if (k == 'W') for (unsigned i = 0; i < cnt * es / 4; i++) sw(p + 4 * i);
            else if (k == 'Q') for (unsigned i = 0; i < cnt; i++) { uint64_t v; __builtin_memcpy(&v, HP(p + 8 * i), 8); v = __builtin_bswap64(v); __builtin_memcpy(HP(p + 8 * i), &v, 8); }
            else if (k == 'H') for (unsigned i = 0; i < cnt; i++) { uint16_t v; __builtin_memcpy(&v, HP(p + 2 * i), 2); v = __builtin_bswap16(v); __builtin_memcpy(HP(p + 2 * i), &v, 2); }
            p += (cnt * es + 3) & ~3u;
            break; }
        default: return;
        }
    }
}

/* Convert a whole message in place. to_kernel: guest BE -> kernel LE (before send); else after
 * receive. kernel_body: also convert the MIG body. Returns msgh_id (host order). */
static void swap_message(uint32_t msg, int to_kernel, int kernel_body, uint32_t send_size) {
    uint32_t bits = to_kernel ? bs32(rd(msg)) : rd(msg);
    uint32_t size = to_kernel ? send_size : rd(msg + 4);	/* MIG leaves msgh_size for the trap to fill */
    uint32_t id = to_kernel ? bs32(rd(msg + 20)) : rd(msg + 20);
    for (int i = 0; i < 6; i++) sw(msg + 4 * i);
    uint32_t end = msg + size, p = msg + 24;
    const char *prog = kernel_body ? mig_prog(id) : 0;
    if (prog && prog[0] == 'D' && !(bits & MACH_MSGH_BITS_COMPLEX) && size >= 36) {
        /* a routine that normally replies with port descriptors failed: the reply is a plain mig_reply_error
         * (NDR record, RetCode) -- swap the RetCode, not "descriptors" (the guest saw "unknown error code") */
        sw(msg + 32);
        return;
    }
    ool_ints = !to_kernel && (id == 304 || id == 3300 || id == 3312);	/* host_processor_info, mach_port_names, mach_port_get_set_status */
    if (prog) { run_prog(prog, p, end, to_kernel); ool_ints = 0; return; }
    if (bits & MACH_MSGH_BITS_COMPLEX)		/* user message: descriptors only, body stays BE */
        swap_descriptors(p, end, to_kernel, kernel_body);
    ool_ints = 0;
}

static void swap_trailer(uint32_t msg) {   /* after receive (header already BE) */
    uint32_t size = bs32(rd(msg + 4)), t = msg + ((size + 3) & ~3u);
    uint32_t tsize = rd(t + 4);
    if (tsize < 8 || tsize > 64) tsize = 8;
    for (uint32_t i = 0; i < tsize / 4; i++) sw(t + 4 * i);
}

/* kernel-originated messages that arrive without a request of ours: notifications */
/* Mach notifications (64..72: port deleted / destroyed / no senders / send once / dead name) come from the kernel
 * with no reply port and are at most 40 bytes. CFMessagePort numbers its messages with a counter (msgh_id =
 * conversation id), so after ~64 messages a user message carried an id in this range and had its BE body
 * "converted": byteslen 257 read as 0x01010000, memmove past the end (SpeechRecognitionServer, Dec 15). */
static int kernel_originated(uint32_t id, uint32_t msg) {
    if (id < 64 || id > 72) return 0;
    uint32_t bits = rd(msg), size = rd(msg + 4), reply = rd(msg + 8);	/* host order: not swapped yet */
    if (reply) return 0;
    /* the exact shapes of mach/notify.h (Dec 23): a small one-way CFMessagePort message (4 bytes for a disk arbitration client) also
     * has no reply port and 40 bytes or less; its length 4 became 0x04000000 and Disk Utility died in memmove at the 3rd Partition */
    if (id == 71) return size == 24;						/* send once: nothing after the header */
    if (id == 69) return (bits & MACH_MSGH_BITS_COMPLEX) && size == 40 && rd(msg + 24) == 1;	/* port destroyed: one descriptor */
    return size == 36 && !(bits & MACH_MSGH_BITS_COMPLEX) && rd(msg + 24) == 0 && rd(msg + 28) == 1;	/* the kernel's little-endian NDR record, a word */
}


/* IOKit notifications (Dec 23): a new disk, a device that went away, power messages, finished asynchronous calls. The
 * kernel sends them on its own with msgh_id 53 and little-endian contents { size, type 100..199, reference[8], words }.
 * Unswapped, IODispatchCalloutFromMessage saw an unknown type and dropped them: hdid waited for its disk for ever.
 * CFMessagePort counts its ids through 53 too, so the contents must fit exactly (type is 0x64000000+ from a guest). */
static int iokit_notification(uint32_t id, uint32_t msg) {
    if (id != 53) return 0;
    uint32_t size = rd(msg + 4), n = rd(msg + 24), type = rd(msg + 28);
    return size >= 64 && size <= 4096 && type >= 100 && type <= 199 && n <= size - 64 + 4;
}

/* Network ports' counters (Dec 23): a connection opened with kIONUCType (IONetworkOpen) hands out structures as plain
 * bytes: the handle of a set of counters, and the counters. All are words, so they are converted here; Network Utility
 * gave the handle back the wrong way round and its packet counts stayed empty. */
static uint32_t net_conns[16];
static int net_conn_find(uint32_t port) { for (int i = 0; port && i < 16; i++) if (net_conns[i] == port) return i; return -1; }

/* ------------------------------------------------------------ threads
 * A guest thread is a native kernel thread whose stack is aligned to RT_STACK_ALIGN with its PPC
 * CPU state at the stack base (see rt.h). The guest asks the kernel for threads with PPC thread
 * state; those requests are carried out here with the i386 equivalent. */
extern void rt_call(uint32_t addr);

struct nmsg { uint32_t bits, size, remote, local, reserved, id; uint32_t w[24]; };

static long nrpc(struct nmsg *m, uint32_t remote, uint32_t id, uint32_t send_size) {
    if (!native_reply) native_reply = (uint32_t)tiny_mach(-26);
    m->bits = 19 | (21u << 8); m->size = send_size; m->remote = remote; m->local = native_reply;
    m->reserved = 0; m->id = id;
    return tiny_mach(-32, m, MACH_SEND_MSG | MACH_RCV_MSG, send_size, (uint32_t)sizeof *m, native_reply, 0, 0, 0, 0);
}
static void ndr_le(uint32_t *w) { w[0] = 0; w[1] = 0x00000001u; }	/* NDR: int_rep little endian */

/* kernel uptime in ns via SYSTEM_CLOCK (host_get_clock_service + clock_get_time), for timebase sync */
uint64_t rt_kernel_uptime_ns(void) {
    static uint32_t clock_port;
    struct nmsg m;
    if (!clock_port) {
        __builtin_memset(&m, 0, sizeof m); ndr_le(m.w); m.w[2] = 0;	/* SYSTEM_CLOCK */
        if (nrpc(&m, (uint32_t)tiny_mach(-29), 206, 24 + 8 + 4) != 0 || m.id != 306 || !(m.bits & MACH_MSGH_BITS_COMPLEX)) return 0;
        clock_port = m.w[1];
    }
    __builtin_memset(&m, 0, sizeof m);
    if (nrpc(&m, clock_port, 1000, 24) != 0 || m.id != 1100 || m.w[2] != 0) return 0;
    return (uint64_t)m.w[3] * 1000000000ull + m.w[4];		/* NDR(2), RetCode, sec, nsec */
}

static __attribute__((noreturn)) void rt_thread_entry(void) {
#ifdef TL_PENTIUM3
    rt_set_fpscr(C.fpscr);
#endif
    rt_call(C.start_pc);
    for (;;) { struct nmsg m; nrpc(&m, (uint32_t)tiny_mach(-27), 3600, 24); }	/* thread_terminate(self) */
}

/* The native stacks of guest threads: a thread's is used again 5 s after its thread_terminate (by then it runs no more).
 * Until Dec 22 each new thread took 1 MB of addresses for good; Internet Explorer starts hundreds an hour. */
extern uint64_t rt_host_timebase(void);
#define NSTK 256
static struct { uint32_t port; uintptr_t base; uint64_t ended; } stks[NSTK];	/* ended: timebase, 0 = running */
static volatile int stks_lock;
static void stks_in(void) { RT_LOCK(stks_lock); }
static void stks_out(void) { __sync_lock_release(&stks_lock); }
static void stack_ended(uint32_t port) {
    uint64_t now = rt_host_timebase(); stks_in();
    for (int i = 0; i < NSTK; i++) if (stks[i].base && !stks[i].ended && stks[i].port == port) stks[i].ended = now ? now : 1;
    stks_out();
}
static uintptr_t stack_for(uint32_t port) {
    uint64_t now = rt_host_timebase(); uintptr_t base = 0; stks_in();
    for (int i = 0; i < NSTK && !base; i++) if (stks[i].ended && now - stks[i].ended > 125000000ull /* 25 MHz */) { base = stks[i].base; stks[i].port = port; stks[i].ended = 0; }
    stks_out(); if (base) return base;
    uint8_t *p = mmap(0, 2 * RT_STACK_ALIGN, 7, 0x1002 /* MAP_ANON|MAP_PRIVATE */, -1, 0);
    if (p == (void *)-1) return 0;
    base = ((uintptr_t)p + RT_STACK_ALIGN - 1) & ~(uintptr_t)(RT_STACK_ALIGN - 1);
    if (base > (uintptr_t)p) munmap(p, base - (uintptr_t)p);				/* only the aligned half is needed */
    munmap((void *)(base + RT_STACK_ALIGN), (uintptr_t)p + RT_STACK_ALIGN - base);
    stks_in(); for (int i = 0; i < NSTK; i++) if (!stks[i].base) { stks[i].port = port; stks[i].ended = 0; stks[i].base = base; break; } stks_out();
    return base;
}
/* the aligned stack, load the PPC state, point the native thread at rt_thread_entry */
static int start_guest_thread(uint32_t thread, uint32_t state, uint32_t cnt) {
    uintptr_t base = stack_for(thread);
    if (!base) return 3;
    cpu_t *c = (cpu_t *)base;
    __builtin_memset(c, 0, sizeof *c);
    uint32_t w[40] = {0};
    for (uint32_t i = 0; i < cnt && i < 40; i++) w[i] = bs32(rd(state + 4 * i));
    c->start_pc = w[0];
    for (int i = 0; i < 32; i++) c->r[i] = w[2 + i];
    c->cr = w[34]; c->xer = w[35]; c->lr = w[36]; c->ctr = w[37]; c->vrsave = w[39];
    c->stack_top = w[3]; c->stack_size = 0x81000;	/* pthread stacks are 0x81000 */			/* r1 at start: the thread's stack top (SP_PUSH checks against it) */
    {   /* every guest thread's entry and stack (IE boot 42: a stack frame from MemPoolFree landed inside Open
         * Transport's heap data, so some thread ran with r1 inside the heap) */
        static int nthr;
        if (nthr++ < 300) rt_log("[thread] start pc %08x r1 %08x r3 %08x lr %08x\n", w[0], w[3], w[5], w[36]);
    }
    uintptr_t top = base + RT_STACK_ALIGN;
    *(uint32_t *)(top - 4) = 0;			/* fake return address */
    struct nmsg m;
    __builtin_memset(&m, 0, sizeof m);
    ndr_le(m.w);
    m.w[2] = (uint32_t)-1;			/* i386_THREAD_STATE (xnu-124) */
    m.w[3] = 16;				/* eax ebx ecx edx edi esi ebp esp ss eflags eip cs ds es fs gs */
    m.w[4 + 7] = (uint32_t)(top - 4);
    m.w[4 + 9] = 0x202;
    m.w[4 + 10] = (uint32_t)(uintptr_t)rt_thread_entry;
    long r = nrpc(&m, thread, 3604, 24 + 8 + 8 + 64);
    if (r != 0 || m.id != 3704) return 5;
    return (int)m.w[2];				/* RetCode */
}

/* ppcx: a native helper thread (the background translator): own aligned stack with a zeroed cpu_t at its base,
 * started at fn, which never returns */
static long nrpc_own(struct nmsg *m, uint32_t remote, uint32_t id, uint32_t send_size, uint32_t reply) {
    m->bits = 19 | (21u << 8); m->size = send_size; m->remote = remote; m->local = reply;
    m->reserved = 0; m->id = id;
    return tiny_mach(-32, m, MACH_SEND_MSG | MACH_RCV_MSG, send_size, (uint32_t)sizeof *m, reply, 0, 0, 0, 0);
}
int rt_spawn_native_thread(void (*fn)(void)) {
    struct nmsg m;
    if (!self_task) is_kernel_port(1);
    uint32_t reply = (uint32_t)tiny_mach(-26);	/* its own reply port: guest threads use the shared one meanwhile */
#define nrpc(m_, r_, i_, s_) nrpc_own((m_), (r_), (i_), (s_), reply)
    __builtin_memset(&m, 0, sizeof m);
    if (nrpc(&m, self_task, 3411, 24) != 0 || m.id != 3511 || !(m.bits & MACH_MSGH_BITS_COMPLEX)) return 1;
    uint32_t thread = m.w[1];
    uint8_t *p = mmap(0, 2 * RT_STACK_ALIGN, 7, 0x1002, -1, 0);
    if (p == (void *)-1) return 2;
    uintptr_t base = ((uintptr_t)p + RT_STACK_ALIGN - 1) & ~(uintptr_t)(RT_STACK_ALIGN - 1);
    __builtin_memset((void *)base, 0, sizeof(cpu_t));
    uintptr_t top = base + RT_STACK_ALIGN - 16;
    *(uint32_t *)(top - 4) = 0;
    __builtin_memset(&m, 0, sizeof m);
    ndr_le(m.w);
    m.w[2] = (uint32_t)-1; m.w[3] = 16;
    m.w[4 + 7] = (uint32_t)(top - 4);
    m.w[4 + 9] = 0x202;
    m.w[4 + 10] = (uint32_t)(uintptr_t)fn;
    if (nrpc(&m, thread, 3604, 24 + 8 + 8 + 64) != 0 || m.id != 3704 || m.w[2]) return 3;
    __builtin_memset(&m, 0, sizeof m);
    nrpc(&m, thread, 3606, 24);	/* thread_resume */
    return 0;
#undef nrpc
}

static void guest_reply_simple(uint32_t msg, uint32_t reply_port, uint32_t id, uint32_t ret) {
    wr(msg, bs32(18)); wr(msg + 4, bs32(36)); wr(msg + 8, 0); wr(msg + 12, bs32(reply_port));
    wr(msg + 16, 0); wr(msg + 20, bs32(id));
    wr(msg + 24, 0); wr(msg + 28, 0); wr(msg + 32, bs32(ret));
    wr(msg + 36, 0); wr(msg + 40, bs32(8));	/* trailer */
}

/* thread_create_running(task, flavor, state) and thread_set_state(thread, PPC_THREAD_STATE, ...) */
static int intercept_threads(uint32_t msg, uint32_t rcv_msg) {
    uint32_t id = bs32(rd(msg + 20)), remote = bs32(rd(msg + 8)), reply = bs32(rd(msg + 12));
    if (id == 3600) { stack_ended(remote); return 0; }	/* thread_terminate: goes on to the kernel */
    if (id == 3412 && remote == self_task && bs32(rd(msg + 32)) == 1) {
        struct nmsg m;
        __builtin_memset(&m, 0, sizeof m);
        if (nrpc(&m, self_task, 3411, 24) != 0 || m.id != 3511 || !(m.bits & MACH_MSGH_BITS_COMPLEX)) {
            guest_reply_simple(rcv_msg, reply, 3512, 5); return 1;
        }
        uint32_t thread = m.w[1];			/* body count, then port descriptor name */
        kc_set(thread, 1);
        int kr = start_guest_thread(thread, msg + 40, bs32(rd(msg + 36)));
        if (kr == 0) { __builtin_memset(&m, 0, sizeof m); nrpc(&m, thread, 3606, 24); }	/* thread_resume */
        if (kr) { guest_reply_simple(rcv_msg, reply, 3512, (uint32_t)kr); return 1; }
        wr(rcv_msg, bs32(MACH_MSGH_BITS_COMPLEX | 18)); wr(rcv_msg + 4, bs32(40)); wr(rcv_msg + 8, 0);
        wr(rcv_msg + 12, bs32(reply)); wr(rcv_msg + 16, 0); wr(rcv_msg + 20, bs32(3512));
        wr(rcv_msg + 24, bs32(1));			/* one descriptor */
        wr(rcv_msg + 28, bs32(thread)); wr(rcv_msg + 32, 0);
        uint8_t *d = HP(rcv_msg + 36); d[0] = 0; d[1] = 0; d[2] = 17 /* MOVE_SEND */; d[3] = 0 /* port */;
        wr(rcv_msg + 40, 0); wr(rcv_msg + 44, bs32(8));
        if (rt_trace == 1) rt_log("[thread] created %x pc %x\n", thread, bs32(rd(msg + 40)));
        return 1;
    }
    if (id == 3413 || id == 3613) {	/* task/thread_set_exception_ports: keep faults as Unix signals
                                           (a guest Mach exception handler would see i386 thread state) */
        if (rt_trace == 1) rt_log("[mach] %s_set_exception_ports ignored\n", id == 3413 ? "task" : "thread");
        guest_reply_simple(rcv_msg, reply, id + 100, 0);
        return 1;
    }
    if (id == 3603 && bs32(rd(msg + 32)) == 1) {	/* thread_get_state(PPC_THREAD_STATE): a fresh PPC state */
        uint32_t want = bs32(rd(msg + 36)), n = want < 40 ? want : 40;
        wr(rcv_msg, bs32(18)); wr(rcv_msg + 4, bs32(40 + 4 * n)); wr(rcv_msg + 8, 0);
        wr(rcv_msg + 12, bs32(reply)); wr(rcv_msg + 16, 0); wr(rcv_msg + 20, bs32(3703));
        wr(rcv_msg + 24, 0); wr(rcv_msg + 28, 0);	/* NDR */
        wr(rcv_msg + 32, 0); wr(rcv_msg + 36, bs32(n));	/* RetCode, old_stateCnt */
        for (uint32_t i = 0; i < n; i++) wr(rcv_msg + 40 + 4 * i, 0);
        wr(rcv_msg + 40 + 4 * n, 0); wr(rcv_msg + 44 + 4 * n, bs32(8));
        return 1;
    }
    if (id == 3604 && bs32(rd(msg + 32)) == 1) {	/* PPC_THREAD_STATE on a new, suspended thread */
        if (rt_trace == 1) { rt_log("[thread] set_state cnt %u:", bs32(rd(msg + 36)));
            for (int i = 0; i < 12; i++) rt_log(" %x", bs32(rd(msg + 40 + 4 * i))); rt_log("\n"); }
        int kr = start_guest_thread(remote, msg + 40, bs32(rd(msg + 36)));
        guest_reply_simple(rcv_msg, reply, 3704, (uint32_t)kr);
        if (rt_trace == 1) rt_log("[thread] state for %x pc %x -> %d\n", remote, bs32(rd(msg + 40)), kr);
        return 1;
    }
    return 0;
}

int rt_signal_pending(void);
/* A forked child gets a new IPC space, but the guest's cached MIG reply port (from the parent) can survive into it:
 * every RPC then fails with MACH_SEND_INVALID_REPLY. configd's daemon child died this way in every boot (its
 * CFRunLoop mode setup got the error and CF asserted, so no DHCP anywhere). Map each such stale name to a fresh reply
 * port and use it in its place from then on. */

/* Forked children: Mach ports are not inherited, but CoreFoundation objects made in the parent (the main run loop's
 * wake-up port, its default mode's port set) are -- our runtime runs every framework initializer at launch, while
 * 10.0's dyld ran them lazily after configd had forked. configd's daemon child then asserted in __CFRunLoopFindMode
 * (mach_port_insert_member -> KERN_INVALID_NAME), so no DHCP in any boot. Re-create such names in the child: a
 * receive right with a send right for the member, a port set for the set, then redo the insert. */
static uint32_t native_port_call3(uint32_t task, uint32_t id, uint32_t a1, uint32_t a2) {
    struct nmsg m; __builtin_memset(&m, 0, sizeof m);
    ndr_le(m.w); m.w[2] = a1; m.w[3] = a2;
    long r = nrpc(&m, task, id, 24 + 8 + 8);
    if (r != 0 || m.id != id + 100) return 0xffffffffu;
    return m.w[2];						/* RetCode */
}
static uint32_t native_make_send(uint32_t task, uint32_t name) {	/* mach_port_insert_right(task, name, name, MAKE_SEND) */
    struct nmsg m; __builtin_memset(&m, 0, sizeof m);
    m.w[0] = 1;							/* body: one descriptor */
    m.w[1] = name; m.w[2] = 0; m.w[3] = (20u << 16);	/* port descriptor: MACH_MSG_TYPE_MAKE_SEND, type PORT */
    m.w[4] = 0; m.w[5] = 0x00000001u;				/* NDR little endian */
    m.w[6] = name;
    long r;
    if (!native_reply) native_reply = (uint32_t)tiny_mach(-26);
    m.bits = 19 | (21u << 8) | 0x80000000u; m.size = 24 + 4 + 12 + 8 + 4; m.remote = task; m.local = native_reply;
    m.reserved = 0; m.id = 3214;
    r = tiny_mach(-32, &m, MACH_SEND_MSG | MACH_RCV_MSG, m.size, (uint32_t)sizeof m, native_reply, 0, 0, 0, 0);
    if (r != 0 || m.id != 3314) return 0xffffffffu;
    return m.w[2];
}
static int resurrect_insert_member(uint32_t task, uint32_t member, uint32_t pset) {
    uint32_t a = native_port_call3(task, 3203, 1 /* RECEIVE */, member);	/* mach_port_allocate_name */
    uint32_t b = a == 0 ? native_make_send(task, member) : 0;
    uint32_t c = native_port_call3(task, 3203, 3 /* PORT_SET */, pset);
    uint32_t d = native_port_call3(task, 3226, member, pset);			/* mach_port_insert_member */
    static int n;
    if (n++ < 40) rt_log("[port] forked child: re-created parent names (receive %x: %x, send %x, port set %x: %x), insert -> %x\n",
                         member, a, b, pset, c, d);
    return d == 0;
}

/* A two-finger scroll interrupts only the app's own wait for events (rt_scroll_spot, rt_core.c). Interrupting other receives and calling the app
 * from them froze Finder's contextual menus (Dec 21) and Internet Explorer (Dec 22). */
static uint32_t map_reply(uint32_t name) {
    for (int i = 0; i < 16; i++) if (reply_map[i].stale && reply_map[i].stale == name) return reply_map[i].fresh;
    return name;
}
static uint32_t rt_mach_msg_passthru1(const uint32_t *a);
uint32_t rt_mach_msg_passthru(const uint32_t *a) {
    uint32_t b[8]; for (int i = 0; i < 8; i++) b[i] = a[i];
    uint32_t msg = b[0], option = b[1];
    if (reply_map[0].stale && (option & MACH_SEND_MSG)) {		/* substitute a known stale reply port */
        uint32_t lp = bs32(rd(msg + 12)), np = map_reply(lp);
        if (np != lp) { wr(msg + 12, bs32(np)); if (b[4] == lp) b[4] = np; }
    }
    if (reply_map[0].stale && (option & MACH_RCV_MSG) && map_reply(b[4]) != b[4]) b[4] = map_reply(b[4]);
    /* Dec 21: Finder / the Dock stop at a contextual menu, idle in mach_msg: a request on the main thread that waits a
     * long time for its answer is logged (message id, destination port, seconds) when it finally returns */
    int rpc = (option & MACH_SEND_MSG) && (option & MACH_RCV_MSG);
    uint32_t rpc_id = rpc ? bs32(rd(msg + 20)) : 0, rpc_port = rpc ? bs32(rd(msg + 8)) : 0;
    extern uint64_t rt_host_timebase(void); uint64_t rpc_t0 = option & MACH_RCV_MSG ? rt_host_timebase() : 0;	/* no system call (Dec 22) */
    uint32_t r = rt_mach_msg_passthru1(b);
    extern int rt_ie_process;
    if (!rpc && (option & MACH_RCV_MSG) && !rt_ie_process) {
        /* and a plain receive (an event loop's wait) that lasts 3 s or more: which port, its timeout, what woke it --
         * to see what Finder's contextual menu waits for while it sticks */
        long ms = (long)((rt_host_timebase() - rpc_t0) / 25000);
        static int said;
        if (ms >= 3000 && said++ < 200)
            rt_log("[wait] receive on port %x (timeout %s%u ms) waited %ld ms -> result %x, message id %u from port %x\n",
                   b[4], (option & 0x100) ? "" : "none/", b[5], ms, r, r == 0 ? bs32(rd(msg + 20)) : 0, r == 0 ? bs32(rd(msg + 12)) : 0);
        /* the first long waits of the main thread: who is waiting (guest return addresses) */
        static uint32_t wp[16]; static unsigned char wn[16]; int wi = 0;
        if (ms >= 300 && C.stack_size >= 0x400000) while (wi < 16 && wp[wi] && wp[wi] != b[4]) wi++; else wi = 16;
        if (wi < 16 && wn[wi] < 4) {
            wp[wi] = b[4]; wn[wi]++;
            rt_log("[wait] main thread, port %x, timeout %u, %ld ms, woken by %u, called from:", b[4], (option & 0x100) ? b[5] : 0, ms, r == 0 ? bs32(rd(msg + 20)) : r);
            uint32_t sp = C.r[1];
            for (int i = 0; i < 40 && sp >= 0x1000 && sp < 0xC0000000u && !(sp & 3); i++) {
                uint32_t next = bs32(rd(sp)); if (next <= sp) break;
                rt_log(" %08x", bs32(rd(next + 8))); sp = next;
            }
            rt_log("\n");
        }
    }
    if (rpc) {
        long ms = (long)((rt_host_timebase() - rpc_t0) / 25000);
        static int said;
        if (ms >= 2000 && said++ < 30)
            rt_log("[slow] request id %u ('%c%c%c%c') to port %x waited %ld ms for its answer (result %x)\n", rpc_id,
                   (char)(rpc_id >> 24 ? rpc_id >> 24 : '.'), (char)(rpc_id >> 16 & 255 ? rpc_id >> 16 & 255 : '.'),
                   (char)(rpc_id >> 8 & 255 ? rpc_id >> 8 & 255 : '.'), (char)(rpc_id & 255 ? rpc_id & 255 : '.'), rpc_port, ms, r);
    }
    if (r == 0x10000009u && (option & MACH_SEND_MSG)) {	/* MACH_SEND_INVALID_REPLY: the reply port is not ours */
        uint32_t lp = bs32(rd(msg + 12));
        int i; for (i = 0; i < 16 && reply_map[i].stale; i++) ;
        if (lp && i < 16) {
            uint32_t np = (uint32_t)tiny_mach(-26);		/* mach_reply_port */
            kc_set(np, 0);
            reply_map[i].stale = lp; reply_map[i].fresh = np;
            rt_log("[mach] reply port %x is not valid in this task (forked child?): using new reply port %x\n", lp, np);
            wr(msg + 12, bs32(np)); if (b[4] == lp) b[4] = np;
            r = rt_mach_msg_passthru1(b);
        }
    }
    /* Dec 20: an RPC (send + receive on the reply port) that gets MACH_RCV_TOO_LARGE lost a stray, larger message the
     * kernel already destroyed; its real reply is still to come. MIG stubs treat the error as fatal (configd crashed
     * in _configset every boot, so no DHCP). Wait again for the reply, up to 10 s, before giving the error back. */
    if (r == 0x10004004u && (option & MACH_SEND_MSG) && (option & MACH_RCV_MSG) && !(option & 0x4 /* MACH_RCV_LARGE */)) {
        for (int tries = 0; tries < 4 && r == 0x10004004u; tries++) {
            uint32_t c[8] = { b[0], (option & ~(uint32_t)MACH_SEND_MSG) | 0x100 /* MACH_RCV_TIMEOUT */, 0, b[3], b[4], 10000, b[6], b[7] };
            static int said;
            if (said++ < 20) rt_log("[mach] reply on %x was preceded by a too-large message: waiting for the real reply\n", b[4]);
            r = rt_mach_msg_passthru1(c);
        }
        if (r == 0x10004003u) r = 0x10004004u;		/* no reply after all: the original error */
    }
    return r;
}
static uint32_t rt_mach_msg_passthru1(const uint32_t *a) {   /* a[0..7] */
    int net_open = 0, net_struct = 0;
    uint32_t iok_last_id = 0, port_last_id = 0, port_args[3] = {0, 0, 0};
    uint32_t msg = a[0], option = a[1], send_size = a[2], rcv_size = a[3], rcv_name = a[4];
    uint32_t timeout = a[5], notify = a[6], rcv_msg = a[7] ? a[7] : msg;
    int kernel_req = 0;
    uint32_t sent[6];			/* the header as the guest wrote it */
    if (!self_task) is_kernel_port(1);
    if ((option & MACH_SEND_MSG) && intercept_threads(msg, rcv_msg)) return 0;
    if (option & MACH_SEND_MSG) {
        uint32_t remote = bs32(rd(msg + 8)), id = bs32(rd(msg + 20));
        for (int i = 0; i < 6; i++) sent[i] = rd(msg + 4 * i);
        kernel_req = is_kernel_port(remote);
        /* kernel-only subsystems (IOKit, mach_port, task, thread_act, vm_map): a port that arrived in a
         * user message (a memory entry or task port the WindowServer passed along) is still a kernel object */
        if (!kernel_req && mig_prog(id) && ((id >= 2800 && id < 2900) || (id >= 3200 && id < 3300) ||
            (id >= 3400 && id < 3500) || (id >= 3600 && id < 3700) || (id >= 3800 && id < 3900)))
            { kernel_req = 1; kc_set(remote, 1); }
        /* only mach_port_destroy surely ends the name: after deallocate/mod_refs other references may
         * remain (the WindowServer drops one ref to an IOKit service and keeps using it). Reused names
         * are re-learned when they arrive (descriptors) or are allocated (mach_port_allocate, reply port). */
        if (kernel_req && id == 3607) {		/* thread_abort: see ev_wait */
            extern volatile uint32_t rt_aborts, rt_abort_ports[16];
            rt_abort_ports[rt_aborts % 16] = remote; __sync_fetch_and_add(&rt_aborts, 1);
        }
        if (kernel_req && id == 3205)
            kc_forget(bs32(rd(msg + 24 + 8)));
        if (rt_trace == 1) { rt_log("[mach] send id %u to %x%s:", id, remote, kernel_req ? " (kernel)" : "");
            for (uint32_t i = 24; i < send_size && i < 64; i += 4) rt_log(" %x", bs32(rd(msg + i)));
            rt_log("\n"); }
        /* PPC addresses at or above 0xc0000000 are kernel space on i386: the high window (pbs's pasteboard
         * at 0xff000000) moves down by RT_HIGH_SHIFT for fixed vm_allocate / vm_deallocate / vm_protect */
        if (kernel_req && id == 200 && send_size >= 36)	/* host_info: remember the flavor (see below) */
            host_info_flavor = bs32(rd(msg + 32));
        if (kernel_req && (id == 3801 || id == 3802 || id == 3803) && send_size >= 40) {
            uint32_t va = bs32(rd(msg + 32));
            if (va >= 0xc0000000u && !(id == 3801 && (bs32(rd(msg + 40)) & 1)))
                wr(msg + 32, bs32(va - RT_HIGH_SHIFT));
        }
        iok_last_id = (kernel_req && id >= 2800 && id < 2900) ? id : 0;
        if (iok_last_id == 2815 && send_size >= 52) net_open = bs32(rd(msg + 48)) == 0xff000001u;
        else if (iok_last_id == 2823 || iok_last_id == 2825) net_struct = net_conn_find(remote) >= 0;
        else if (iok_last_id == 2816) { int i = net_conn_find(remote); if (i >= 0) net_conns[i] = 0; }
        /* forked children: the port calls CFRunLoop makes for a new mode (configd's daemon child asserts in
         * __CFRunLoopFindMode when mach_port_allocate(PORT_SET) or mach_port_insert_member fails) */
        if (rt_forked && (id == 3204 || id == 3226 || id == 3212)) {
            port_last_id = id; port_args[0] = remote; port_args[1] = bs32(rd(msg + 32)); port_args[2] = bs32(rd(msg + 36));
        }
        wr(msg + 4, bs32(send_size));	/* MIG leaves msgh_size to the trap; xnu-124 servers check it */
        swap_message(msg, 1, kernel_req, send_size);
    }
    if (rt_trace == 1 && (option & MACH_SEND_MSG) && kernel_req) {
        rt_log("[mach] kernel sees (size %u):", send_size);
        for (int i = 0; i < 16; i++) rt_log(" %08x", rd(msg + 4 * i));
        rt_log("\n");
    }
    /* A guest signal (SIGCHLD...) caught by the host handler just before a blocking receive leaves the
     * thread waiting forever with the guest handler never run (SystemStarter hung after a startup item).
     * Wait in slices of at most 1 s; when a signal is pending, report MACH_RCV_INTERRUPTED: the guest's
     * mach_msg() retries the receive itself after rt_sc has run the handler. */
    long r;
    extern int rt_itunes_process;
    /* iTunes: its timed waits are sliced too, so a media key is seen within 0.2 s */
    extern int rt_carbon_scroll; int rt_scroll_check(void); int rt_scroll_spot(void);
    /* Carbon apps (Dec 20): the main thread's waits are cut into 40 ms slices, so a two-finger scroll is seen at once */
    int scroll_main = rt_carbon_scroll == 1 && C.stack_size >= 0x400000 && !(option & MACH_SEND_MSG);
    int itunes_wait = (rt_itunes_process || scroll_main) && (option & MACH_RCV_MSG) && !(option & MACH_SEND_MSG) && (option & 0x100) && timeout > (scroll_main ? 40u : 200u);
    if ((option & MACH_RCV_MSG) && (!(option & 0x100 /* MACH_RCV_TIMEOUT */) || itunes_wait)) {
        uint32_t opt = option & ~0x100u, left = timeout;
        for (;;) {
            /* only pure receives: a send+receive's reply must come back through this same call, where the
             * request's byte-swap state (kernel_req) is known */
            if (!(option & MACH_SEND_MSG) && rt_signal_pending()) { r = 0x10004005; break; }	/* MACH_RCV_INTERRUPTED */
            /* iTunes: a media key interrupts the wait; the guest's mach_msg() retries and the retry posts the key */
            int rt_media_check(void);
            if (rt_itunes_process && !(option & MACH_SEND_MSG) && rt_media_check()) { r = 0x10004005; break; }
            /* the scroll is noted (pending) either way: an unknown port's receive is left to return by itself and the
             * next mach_msg entry scrolls (and learns that entry's port when no menu is open) */
            if (scroll_main && rt_scroll_spot() && rt_scroll_check()) { r = 0x10004005; break; }	/* the retry's mach_msg entry scrolls */
            uint32_t slice = scroll_main ? 40 : rt_itunes_process ? 200 : 1000;
            if (itunes_wait && left < slice) slice = left;
            r = tiny_mach(-32, msg, opt | 0x100, send_size, rcv_size, rcv_name, slice, notify, a[7], 0);
            if (r != 0x10004003 /* MACH_RCV_TIMED_OUT */) break;
            if (itunes_wait && (left -= slice) == 0) break;	/* the guest's own timeout */
            opt &= ~MACH_SEND_MSG;		/* the send part (if any) is done */
        }
    } else
        r = tiny_mach(-32, msg, option, send_size, rcv_size, rcv_name, timeout, notify, a[7], 0); /* PPC passes 8 args */
    if (r != 0 && rt_trace && r != 0x10004003) rt_log("[mach] mach_msg -> %lx\n", r);
    /* IOKit requests (CoreAudio finding, opening and mapping the audio engine; iTunes playback never started,
     * boot 41): id, result, and for a simple reply its return code */
    if (port_last_id) {
        static int pn;
        if (pn++ < 80) rt_log("[port] %s(%x, %x, %x) -> transport %lx, reply words %08x %08x %08x %08x\n",
            port_last_id == 3204 ? "mach_port_allocate" : port_last_id == 3226 ? "mach_port_insert_member" : "mach_port_move_member",
            port_args[0], port_args[1], port_args[2], r, rd(rcv_msg + 20), rd(rcv_msg + 32), rd(rcv_msg + 36), rd(rcv_msg + 40));
        /* KERN_INVALID_NAME / KERN_INVALID_RIGHT for a name inherited from the parent: re-create and redo */
        if (rt_forked && r == 0 && (option & MACH_RCV_MSG) && port_last_id == 3226 &&
            (rd(rcv_msg + 32) == 15 || rd(rcv_msg + 32) == 17) && resurrect_insert_member(port_args[0], port_args[1], port_args[2]))
            wr(rcv_msg + 32, 0);
        port_last_id = 0;
    }
    if (r == 0 && (option & MACH_RCV_MSG)) {	/* the reply, still as the kernel wrote it */
        if (net_open && rd(rcv_msg + 20) == 2915 && (rd(rcv_msg) & MACH_MSGH_BITS_COMPLEX)) {
            int i = 0; while (i < 15 && net_conns[i]) i++;
            net_conns[i] = rd(rcv_msg + 28);
        }
        if (net_struct && (rd(rcv_msg + 20) == 2923 || rd(rcv_msg + 20) == 2925) && rd(rcv_msg + 32) == 0) {
            uint32_t n = rd(rcv_msg + 36);
            if (n <= 4096 && 40 + n <= rd(rcv_msg + 4)) for (uint32_t i = 0; i + 4 <= n; i += 4) sw(rcv_msg + 40 + i);
        }
    }
    if (iok_last_id && rt_trace) {
        static int iok_n;
        if (iok_n++ < 400) {
            uint32_t rc = (r == 0 && (option & MACH_RCV_MSG)) ? bs32(rd(rcv_msg + 32)) : 0;
            rt_log("[iokit] request %u -> %lx, reply id %u retcode %x\n", iok_last_id, r,
                   (r == 0 && (option & MACH_RCV_MSG)) ? bs32(rd(rcv_msg + 20)) : 0, rc);
        }
        if (iok_last_id == 2819 && r == 0 && (option & MACH_RCV_MSG)) {	/* reply: NDR, RetCode, address */
            extern uint32_t rt_audio_status_page;
            uint32_t a1 = rd(rcv_msg + 36), a2 = bs32(a1);
            rt_audio_status_page = (a1 >= 0x1000 && a1 < 0xC0000000u && !(a1 & 0xfff)) ? a1 : a2;
            rt_log("[iokit] mapped memory at %08x (raw %08x)\n", rt_audio_status_page, a1);
        }
        iok_last_id = 0;
    }
    if ((option & MACH_SEND_MSG) && (r & 0xffffff00) == 0x10000000 && r != 0)	/* send failed: restore */
        { wr(msg + 4, send_size); swap_message(msg, 0, kernel_req, 0); }
    /* Dec 23: a message that was sent stays as the guest wrote it (unless the answer was received over it). DirectoryService's
     * clients send a long message in parts, each time with the same header: every part after the first went to a port with
     * its bytes the wrong way round (AppleFileServer could not start). */
    if ((option & MACH_SEND_MSG) && ((r == 0 && (!(option & MACH_RCV_MSG) || rcv_msg != msg)) || ((r & 0xffffff00) == 0x10004000 && r != MACH_RCV_TOO_LARGE))) {
        for (int i = 0; i < 6; i++) wr(msg + 4 * i, sent[i]);
        if (!kernel_req && (bs32(sent[0]) & MACH_MSGH_BITS_COMPLEX)) {	/* its descriptors too (what they point to may be gone) */
            uint32_t p = msg + 24, n = rd(p); sw(p); p += 4;
            for (uint32_t i = 0; i < n && p + 12 <= msg + send_size; i++, p += 12) { sw(p); sw(p + 4); }
        }
    }
    if ((option & MACH_RCV_MSG) && r == MACH_RCV_TOO_LARGE)
        /* MACH_RCV_LARGE: the message stays queued and the kernel reports its size in msgh_size; CF's run
         * loop reallocates to that size -- unswapped, 0x0f48 read as 0x480f0000 and pbs's realloc failed */
        sw(rcv_msg + 4);
    if ((option & MACH_RCV_MSG) && r == MACH_MSG_SUCCESS) {
        uint32_t id = rd(rcv_msg + 20);
        /* a reply to a kernel request (id + 100, or a MIG error reply), or a kernel notification */
        int kbody = kernel_req || kernel_originated(id, rcv_msg);
        if (rt_trace == 1) { rt_log("[mach] recv id %u%s raw:", id, kbody ? " (kernel)" : "");
            for (int i = 0; i < 12; i++) rt_log(" %08x", rd(rcv_msg + 4 * i)); rt_log("\n"); }
        learning_kernel_ports = kbody && id != 3509 && id != 3514 && id != 3515;
        int ion = !kbody && iokit_notification(id, rcv_msg);
        uint32_t ion_end = ion ? rcv_msg + (rd(rcv_msg + 4) & ~3u) : 0;
        swap_message(rcv_msg, 0, kbody, 0);
        learning_kernel_ports = 0;
        if (ion) for (uint32_t q = rcv_msg + 24; q < ion_end; q += 4) sw(q);
        if (ion && bs32(rd(rcv_msg + 8))) kc_set(bs32(rd(rcv_msg + 8)), 1);	/* the iterator or service it is about */
        /* host_info(HOST_BASIC_INFO): the recompiled userland is PowerPC code and checks Mach-O files
         * (bundles, packages) against the host CPU -- report a PowerPC (G4) like hw.machine does */
        if (kernel_req && id == 300 && host_info_flavor == 1 && rd(rcv_msg + 32) == 0 && bs32(rd(rcv_msg + 36)) >= 5) {
            wr(rcv_msg + 52, bs32(18));		/* CPU_TYPE_POWERPC */
            /* a G3 (750), not a G4: CarbonCore's Gestalt derives AltiVec from the subtype, and iTunes then ran its
             * AltiVec code (boot 28). hw.vectorunit already says 0. */
            wr(rcv_msg + 56, bs32(9));		/* CPU_SUBTYPE_POWERPC_750 */
        }
        if (kernel_req && id == 3304 && bs32(rd(rcv_msg + 4)) >= 40 && rd(rcv_msg + 32) == 0)
            kc_set(bs32(rd(rcv_msg + 36)), 0);	/* mach_port_allocate: a new user port name */
        if (rt_trace == 1 && kbody && !(bs32(rd(rcv_msg)) & MACH_MSGH_BITS_COMPLEX) && bs32(rd(rcv_msg + 4)) >= 36)
            rt_log("[mach]   RetCode %d\n", (int)bs32(rd(rcv_msg + 32)));
        swap_trailer(rcv_msg);
    }
    return (uint32_t)r;
}

/* Mach traps. Returns the value for r3. */
/* the first Mach traps each secondary thread makes (iTunes boot 43: CoreAudio's I/O thread starts after the engine
 * is registered and never calls performClientIO -- this shows what it does instead). Keyed by the thread's CPU block. */
uint32_t rt_audio_status_page;
static void trap_log(int num, const uint32_t *a) {
    if (!rt_trace || !C.stack_top || C.stack_size > 0x100000) return;	/* secondary (pthread) threads only */
    static struct { uintptr_t cpu; int n; } seen[64];
    uintptr_t me = (uintptr_t)&C;
    int i;
    for (i = 0; i < 64 && seen[i].cpu && seen[i].cpu != me; i++) ;
    if (i == 64) return;
    if (!seen[i].cpu) seen[i].cpu = me;
    if (seen[i].n++ >= 40) return;
    uint32_t id = (num == -31 || num == -32) && a[0] ? bs32(rd(a[0] + 20)) : 0;
    rt_log("[trap] thread %x (r1 %08x lr %08x) trap %d args %x %x %x %x%s%u\n", (unsigned)(me >> 12), C.r[1], C.lr, num,
           a[0], a[1], a[2], a[3], id ? " msg id " : "", id);
    if (rt_audio_status_page) {	/* the guest clock next to the audio engine's status page: both must agree */
        extern uint64_t rt_host_timebase(void);
        uint64_t tb = rt_host_timebase();
        uint32_t sp = rt_audio_status_page;
        rt_log("[trap]   now tb %08x%08x | status v%u loops %u last %08x%08x erase %u\n", (uint32_t)(tb >> 32), (uint32_t)tb,
               L32(sp), L32(sp + 4), L32(sp + 8), L32(sp + 12), L32(sp + 16));
    }
}

/* a program that asks for events again and again without waiting (Internet Explorer while a timer of a page runs) never got to the check between
 * the slices of a wait: look here too, every 20 million cycles (about 8 ms) at most */
int rt_scroll_check(void);
static int scroll_poll(void) { static uint32_t last; uint32_t lo, hi; __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi)); uint32_t t = lo >> 10 | hi << 22; if (t - last < 20000) return 0; last = t; return 1; }
uint32_t rt_mach_trap_passthru(int num, const uint32_t *a) {
    trap_log(num, a);
    switch (num) {
    case -31: {
        { extern int rt_carbon_scroll; extern volatile int rt_scroll_pending; int rt_scroll_decide(void); int rt_scroll_handle(void);
          static unsigned calls;
          if (rt_carbon_scroll < 0 && !(++calls & 127)) rt_scroll_decide();
          { int rt_scroll_spot(void); if ((rt_scroll_pending || (rt_carbon_scroll == 1 && scroll_poll())) && C.stack_size >= 0x400000 && (a[1] & (MACH_RCV_MSG | MACH_SEND_MSG)) == MACH_RCV_MSG && rt_scroll_spot() && (rt_scroll_pending || rt_scroll_check())) rt_scroll_handle(); } }
        extern int rt_itunes_process; extern volatile uint32_t rt_media_pending; void rt_media_post(void);
        if (rt_itunes_process && rt_media_pending) rt_media_post();	/* media keys found while iTunes waited (below) */
        uint32_t b[9] = {a[0], a[1], a[2], a[3], a[4], a[5], a[6], 0, 0}; return rt_mach_msg_passthru(b); }
    case -32: {	/* Dec 20: iTunes retries an interrupted receive through this trap too: post pending media keys here as well */
        { extern int rt_carbon_scroll; extern volatile int rt_scroll_pending; int rt_scroll_decide(void); int rt_scroll_handle(void);
          static unsigned calls;
          if (rt_carbon_scroll < 0 && !(++calls & 127)) rt_scroll_decide();
          { int rt_scroll_spot(void); if ((rt_scroll_pending || (rt_carbon_scroll == 1 && scroll_poll())) && C.stack_size >= 0x400000 && (a[1] & (MACH_RCV_MSG | MACH_SEND_MSG)) == MACH_RCV_MSG && rt_scroll_spot() && (rt_scroll_pending || rt_scroll_check())) rt_scroll_handle(); } }
        extern int rt_itunes_process; extern volatile uint32_t rt_media_pending; void rt_media_post(void);
        if (rt_itunes_process && rt_media_pending) rt_media_post();
        return rt_mach_msg_passthru(a); }
    case -45: { /* task_for_pid(target, pid, *task) */
        uint32_t t = 0; long r = tiny_mach(-45, a[0], a[1], &t); wr(a[2], bs32(t)); return (uint32_t)r; }
    case -46: { /* pid_for_task(task, *pid) */
        uint32_t pid = 0; long r = tiny_mach(-46, a[0], &pid); wr(a[1], bs32(pid)); return (uint32_t)r; }
    case -62: { /* clock_sleep_trap(clock, type, sec, nsec, *wakeup) */
        uint32_t w[2] = {0, 0}; long r = tiny_mach(-62, a[0], a[1], a[2], a[3], a[4] ? w : 0);
        if (a[4]) { wr(a[4], bs32(w[0])); wr(a[4] + 4, bs32(w[1])); }
        return (uint32_t)r; }
    case -43: { /* map_fd(fd, offset, *va, findspace, size) */
        uint32_t va = bs32(rd(a[2])); long r = tiny_mach(-43, a[0], a[1], &va, a[3], a[4]); wr(a[2], bs32(va)); return (uint32_t)r; }
    case -27: { uint32_t t = (uint32_t)tiny_mach(-27); is_kernel_port(t); kc_set(t, 1); return t; }
    /* the host and task ports too: a program that gives its host port back (mach_port_deallocate) gets another name the next time; it was
     * unknown here, host_info went out big-endian and failed ("can't determine the host architecture": OmniWeb had no picture plug-ins,
     * loginwindow says it too; Dec 22) */
    case -28: case -29: { uint32_t t = (uint32_t)tiny_mach(num); is_kernel_port(t); kc_set(t, 1); return t; }
    case -95: /* MKGetTimeBaseInfo (PPC-only trap): the runtime's guest timebase is 25 MHz = 40 ns/tick */
        if (a[0]) wr(a[0], 0); if (a[1]) wr(a[1], bs32(40)); if (a[2]) wr(a[2], bs32(1));
        if (a[3]) wr(a[3], bs32(1)); if (a[4]) wr(a[4], bs32(1));
        return 0;
    /* mk_timer: deadlines are guest timebase ticks (25 MHz, kernel-uptime based: rt_host_timebase);
     * xnu-124 i386 AbsoluteTime is uptime in ns, {lo, hi} */
    case -91: case -92: return (uint32_t)tiny_mach(num, a[0]);
    case -93: { uint64_t t = ((uint64_t)a[1] << 32 | a[2]) * 40;
        return (uint32_t)tiny_mach(-93, a[0], (uint32_t)t, (uint32_t)(t >> 32)); }
    case -94: { uint32_t r[2] = {0, 0}; long kr = tiny_mach(-94, a[0], a[1] ? r : 0);
        if (a[1]) { uint64_t t = ((uint64_t)r[1] << 32 | r[0]) / 40; wr(a[1], bs32((uint32_t)(t >> 32))); wr(a[1] + 4, bs32((uint32_t)t)); }
        return (uint32_t)kr; }
    case -26: { uint32_t t = (uint32_t)tiny_mach(-26); if (self_task) kc_set(t, 0); return t; }	/* mach_reply_port */
    case -36: case -37: {
        /* semaphore_wait(sem) / semaphore_wait_signal(wait, signal). The kernel ends the wait with KERN_ABORTED (14)
         * when a signal hits the thread; Mac OS X 10.0's pthread_cond_wait then simply returns. Open Transport's
         * synchronous calls queue a request record on the caller's stack and wait on a condition until OT's worker
         * dequeues it: an early return leaves that stack record linked in OT's request queue, and IE crashed walking it
         * when OT shut down (boots 41-53). Retry an aborted wait (the signal half is done: wait only). */
        uint32_t kr = (uint32_t)tiny_mach(num, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
        static int naborts;
        while (kr == 14) {
            if (naborts++ < 50) rt_log("[sem] %s on %x aborted (KERN_ABORTED), waiting again\n",
                                       num == -36 ? "semaphore_wait" : "semaphore_wait_signal", a[0]);
            kr = (uint32_t)tiny_mach(-36, a[0]);
        }
        return kr; }
    case -38: case -39: {	/* semaphore_timedwait(sem, sec, nsec) / semaphore_timedwait_signal(wait, signal, sec, nsec) */
        uint32_t kr = (uint32_t)tiny_mach(num, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
        static int ntimeouts;
        if (kr == 49 && C.stack_size <= 0x100000 && ntimeouts++ < 60)	/* KERN_OPERATION_TIMED_OUT, secondary threads */
            rt_log("[sem] %s timed out: sem %x, timeout %u s %u ns, lr %08x\n", num == -38 ? "timedwait" : "timedwait_signal",
                   a[0], num == -38 ? a[1] : a[2], num == -38 ? a[2] : a[3], C.lr);
        return kr; }
    case -33: case -34: case -35:
    case -41: case -59: case -60: case -61: case -48: case -49: case -51:
        return (uint32_t)tiny_mach(num, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
    case -100: {	/* iokit_user_client_trap(connect, index, p1..p6): CoreAudio's performClientIO (IOAudioFamily) */
        uint32_t kr = (uint32_t)tiny_mach(num, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
        static int n100;
        if (n100 < 40 || (kr && n100 < 400)) { n100++;
            rt_log("[iokit] user client trap(connect %x, index %u, %x %x %x %x) -> %x\n", a[0], a[1], a[2], a[3], a[4], a[5], kr); }
        return kr; }
    }
    rt_log("[cheetah-rt] Mach trap %d not passed through\n", num);
    return 0x10000003u;
}
