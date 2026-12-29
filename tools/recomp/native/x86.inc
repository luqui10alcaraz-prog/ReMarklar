/* x86.inc: writing i386 instructions into a scratch buffer, jumps with labels, and the final pass that makes every jump as short as it can be. */
typedef uint8_t u8; typedef uint32_t u32; typedef uint64_t u64; typedef int32_t s32;

enum { EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI };
enum { CC_O, CC_NO, CC_B, CC_AE, CC_E, CC_NE, CC_BE, CC_A, CC_S, CC_NS, CC_P, CC_NP, CC_L, CC_GE, CC_LE, CC_G, CC_JMP = 0xFF };
enum { ADD, OR, ADC, SBB, AND, SUB, XOR, CMP };			/* the eight operations with one encoding */
enum { ROL = 0, ROR = 1, SHL = 4, SHR = 5, SAR = 7 };

typedef struct { u32 at, lab; u8 cc, len; } Jump;			/* len: 5 / 6 long, 2 short, 0 not needed at all */
typedef struct { s32 base, index, disp; } EA;				/* host registers, -1: none */

#define GROW(p, n, cap, type) do { if ((n) == (cap)) { (cap) = (cap) ? (cap) * 2 : 64; (p) = realloc((p), (cap) * sizeof(type)); if (!(p)) { perror("gen"); exit(1); } } } while (0)

typedef struct {
    u8 *b; u32 n, cap;
    Jump *j; u32 nj, jcap;
    Rel *r; u32 nr, rcap;
    u32 *lab; u32 nlab, labcap;			/* label -> place in b */
    int flags_host;				/* sign and zero flags are those of this register's value (as after "test r,r"), -1: unknown */
    int cf;					/* the carry flag holds the guest's CA: 1 as it is, 2 inverted, 0 no */
} Asm;

static inline void b1(Asm *a, u32 v) { if (a->n + 16 > a->cap) { a->cap = a->cap ? a->cap * 2 : 1 << 16; a->b = realloc(a->b, a->cap); if (!a->b) { perror("gen"); exit(1); } } a->b[a->n++] = (u8)v; }
static inline void b4(Asm *a, u32 v) { b1(a, v); b1(a, v >> 8); b1(a, v >> 16); b1(a, v >> 24); }

/* the bytes that say which registers / which memory an instruction works on */
static void m_reg(Asm *a, int reg, int rm) { b1(a, 0xC0 | reg << 3 | rm); }
static void m_ea(Asm *a, int reg, EA e) {
    reg <<= 3;
    if (e.base < 0 && e.index < 0) { b1(a, reg | 5); b4(a, (u32)e.disp); return; }
    if (e.base < 0) { e.base = e.index; e.index = -1; }
    if (e.index == ESP) { s32 t = e.base; e.base = e.index; e.index = t; }
    int mod = e.disp == 0 && e.base != EBP ? 0 : e.disp >= -128 && e.disp < 128 ? 0x40 : 0x80;
    if (e.index >= 0) { b1(a, mod | reg | 4); b1(a, e.index << 3 | e.base); }
    else if (e.base == ESP) { b1(a, mod | reg | 4); b1(a, 0x24); }
    else b1(a, mod | reg | e.base);
    if (mod == 0x40) b1(a, (u32)e.disp); else if (mod == 0x80) b4(a, (u32)e.disp);
}
#define CPU_BIAS 128							/* ebp = the CPU state + 128: registers and f0-f15 within a one-byte distance */
static inline EA cpu(u32 off) { return (EA){ EBP, -1, (s32)off - CPU_BIAS }; }
static inline EA at(int base, s32 disp) { return (EA){ base, -1, disp }; }
static inline EA slot(int k) { return (EA){ ESP, -1, k }; }		/* the function's own 12 bytes: two arguments for helpers, then CA */
#define CA_SLOT 8

static inline void nofl(Asm *a) { a->flags_host = -1; }		/* the instruction just written changed the flags */
static inline void wrote(Asm *a, int h) { if (a->flags_host == h) a->flags_host = -1; }

/* these leave the flags alone */
static void mov_rr(Asm *a, int d, int s) { if (d != s) { b1(a, 0x89); m_reg(a, s, d); wrote(a, d); } }
static void mov_ri(Asm *a, int d, u32 v) { b1(a, 0xB8 + d); b4(a, v); wrote(a, d); }
static void mov_rm(Asm *a, int d, EA e) { if (d == EAX && e.base < 0 && e.index < 0) { b1(a, 0xA1); b4(a, (u32)e.disp); } else { b1(a, 0x8B); m_ea(a, d, e); } wrote(a, d); }
static void mov_mr(Asm *a, EA e, int s) { if (s == EAX && e.base < 0 && e.index < 0) { b1(a, 0xA3); b4(a, (u32)e.disp); } else { b1(a, 0x89); m_ea(a, s, e); } }
static void mov_mi(Asm *a, EA e, u32 v) { b1(a, 0xC7); m_ea(a, 0, e); b4(a, v); }
static void mov_m8r(Asm *a, EA e, int s) { b1(a, 0x88); m_ea(a, s, e); }
static void mov_m8i(Asm *a, EA e, u32 v) { b1(a, 0xC6); m_ea(a, 0, e); b1(a, v); }
static void mov_m16r(Asm *a, EA e, int s) { b1(a, 0x66); b1(a, 0x89); m_ea(a, s, e); }
static void mov_m16i(Asm *a, EA e, u32 v) { b1(a, 0x66); b1(a, 0xC7); m_ea(a, 0, e); b1(a, v); b1(a, v >> 8); }
static void movx_rm(Asm *a, int op, int d, EA e) { b1(a, 0x0F); b1(a, op); m_ea(a, d, e); wrote(a, d); }	/* B6 / B7 zero, BE / BF sign: 8 / 16 bits */
static void movx_rr(Asm *a, int op, int d, int s) { b1(a, 0x0F); b1(a, op); m_reg(a, d, s); wrote(a, d); }
static void lea(Asm *a, int d, EA e) {
    if (e.index < 0 && e.base >= 0 && !e.disp) { mov_rr(a, d, e.base); return; }
    if (e.base < 0 && e.index < 0) { mov_ri(a, d, (u32)e.disp); return; }
    b1(a, 0x8D); m_ea(a, d, e); wrote(a, d);
}
static void bswap(Asm *a, int r) { b1(a, 0x0F); b1(a, 0xC8 + r); wrote(a, r); }
static void xchg(Asm *a, int x, int y) { b1(a, 0x87); m_reg(a, x, y); nofl(a); }
static void not_r(Asm *a, int r) { b1(a, 0xF7); m_reg(a, 2, r); wrote(a, r); }
static void cmov(Asm *a, int cc, int d, int s) { b1(a, 0x0F); b1(a, 0x40 + cc); m_reg(a, d, s); wrote(a, d); }
static void setcc_r(Asm *a, int cc, int r) { b1(a, 0x0F); b1(a, 0x90 + cc); m_reg(a, 0, r); wrote(a, r); }		/* al cl dl bl only */
static void setcc_m(Asm *a, int cc, EA e) { b1(a, 0x0F); b1(a, 0x90 + cc); m_ea(a, 0, e); }

/* these change them */
static void alu_rr(Asm *a, int op, int d, int s) { b1(a, op << 3 | 1); m_reg(a, s, d); nofl(a); if (op == AND || op == OR || op == XOR) a->flags_host = d; }
static void alu_rm(Asm *a, int op, int d, EA e) { b1(a, op << 3 | 3); m_ea(a, d, e); nofl(a); if (op == AND || op == OR || op == XOR) a->flags_host = d; }
static void alu_mr(Asm *a, int op, EA e, int s) { b1(a, op << 3 | 1); m_ea(a, s, e); nofl(a); }
static void alu_ri(Asm *a, int op, int d, u32 v) {
    if ((s32)v >= -128 && (s32)v < 128) { b1(a, 0x83); m_reg(a, op, d); b1(a, v); }
    else if (d == EAX) { b1(a, op << 3 | 5); b4(a, v); }
    else { b1(a, 0x81); m_reg(a, op, d); b4(a, v); }
    nofl(a); if (op == AND || op == OR || op == XOR) a->flags_host = d;
}
static void alu_mi(Asm *a, int op, EA e, u32 v) {
    if ((s32)v >= -128 && (s32)v < 128) { b1(a, 0x83); m_ea(a, op, e); b1(a, v); } else { b1(a, 0x81); m_ea(a, op, e); b4(a, v); }
    nofl(a);
}
static void alu_m8i(Asm *a, int op, EA e, u32 v) { b1(a, 0x80); m_ea(a, op, e); b1(a, v); nofl(a); }
static void test_rr(Asm *a, int x, int y) { if (x == y && a->flags_host == x) return; b1(a, 0x85); m_reg(a, y, x); nofl(a); if (x == y) a->flags_host = x; }
static void test_ri(Asm *a, int r, u32 v) {
    if (v < 256 && r < 4) { if (r == EAX) b1(a, 0xA8); else { b1(a, 0xF6); m_reg(a, 0, r); } b1(a, v); }
    else { if (r == EAX) b1(a, 0xA9); else { b1(a, 0xF7); m_reg(a, 0, r); } b4(a, v); }
    nofl(a);
}
static void test_m8i(Asm *a, EA e, u32 v) { b1(a, 0xF6); m_ea(a, 0, e); b1(a, v); nofl(a); }
static void shift_ri(Asm *a, int op, int r, int n) { n &= 31; if (!n) return; if (n == 1) { b1(a, 0xD1); m_reg(a, op, r); } else { b1(a, 0xC1); m_reg(a, op, r); b1(a, n); } nofl(a); }
static void shift_rcl(Asm *a, int op, int r) { b1(a, 0xD3); m_reg(a, op, r); nofl(a); }
static void rol16_8(Asm *a, int r) { b1(a, 0x66); b1(a, 0xC1); m_reg(a, ROL, r); b1(a, 8); nofl(a); }
static void neg_r(Asm *a, int r) { b1(a, 0xF7); m_reg(a, 3, r); nofl(a); }
static void inc_dec(Asm *a, int dec, int r) { b1(a, (dec ? 0x48 : 0x40) + r); nofl(a); a->flags_host = -1; }
static void dec_m(Asm *a, EA e) { b1(a, 0xFF); m_ea(a, 1, e); nofl(a); }
static void imul_rr(Asm *a, int d, int s) { b1(a, 0x0F); b1(a, 0xAF); m_reg(a, d, s); nofl(a); }
static void imul_rm(Asm *a, int d, EA e) { b1(a, 0x0F); b1(a, 0xAF); m_ea(a, d, e); nofl(a); }
static void imul_rri(Asm *a, int d, int s, s32 v) { if (v >= -128 && v < 128) { b1(a, 0x6B); m_reg(a, d, s); b1(a, (u32)v); } else { b1(a, 0x69); m_reg(a, d, s); b4(a, (u32)v); } nofl(a); }
static void muldiv(Asm *a, int op, int r) { b1(a, 0xF7); m_reg(a, op, r); nofl(a); }		/* 4 mul 5 imul 6 div 7 idiv: edx:eax */
static void cdq(Asm *a) { b1(a, 0x99); wrote(a, EDX); }
static void bsr(Asm *a, int d, int s) { b1(a, 0x0F); b1(a, 0xBD); m_reg(a, d, s); nofl(a); }

/* SSE2, doubles in xmm0-7 */
#ifdef TL_PENTIUM3
/* Fail translation here instead of silently shipping an incompatible opcode
 * if a future optimization bypasses the PIII decoder. The stack checker
 * uses plain SSE1 movups, with no prefix. */
#define CHECK_SSE(pre) do { if (pre) { fprintf(stderr, "unexpected SSE2 emission on Pentium III\n"); abort(); } } while (0)
#else
#define CHECK_SSE(pre) ((void)0)
#endif
static void sse_rr(Asm *a, int pre, int op, int d, int s) { CHECK_SSE(pre); if (pre) b1(a, pre); b1(a, 0x0F); b1(a, op); m_reg(a, d, s); }
static void sse_rm(Asm *a, int pre, int op, int d, EA e) { CHECK_SSE(pre); if (pre) b1(a, pre); b1(a, 0x0F); b1(a, op); m_ea(a, d, e); }
#define movsd_rm(a, d, e) sse_rm(a, 0xF2, 0x10, d, e)
#define movsd_mr(a, e, s) sse_rm(a, 0xF2, 0x11, s, e)
#define movapd(a, d, s) do { if ((d) != (s)) sse_rr(a, 0, 0x28, d, s); } while (0)
#define movd_xr(a, x, r) sse_rr(a, 0x66, 0x6E, x, r)
#define movd_rx(a, r, x) sse_rr(a, 0x66, 0x7E, x, r)
static void ucomisd(Asm *a, int x, int y) { sse_rr(a, 0x66, 0x2E, x, y); nofl(a); }
static void ucomisd_m(Asm *a, int x, EA e) { sse_rm(a, 0x66, 0x2E, x, e); nofl(a); }
enum { F_SQRT = 0x51, F_ADD = 0x58, F_MUL = 0x59, F_CVT = 0x5A, F_SUB = 0x5C, F_DIV = 0x5E };

/* labels, jumps, calls */
static u32 newlabel(Asm *a) { GROW(a->lab, a->nlab, a->labcap, u32); a->lab[a->nlab] = ~0u; return a->nlab++; }
static void place(Asm *a, u32 l) { a->lab[l] = a->n; nofl(a); }
static void jump(Asm *a, int cc, u32 l) {
    GROW(a->j, a->nj, a->jcap, Jump); a->j[a->nj++] = (Jump){ a->n, l, (u8)cc, cc == CC_JMP ? 5 : 6 };
    if (cc == CC_JMP) b1(a, 0xE9); else { b1(a, 0x0F); b1(a, 0x80 + cc); }
    b4(a, 0);
}
static void rel(Asm *a, int kind, u32 sym) { GROW(a->r, a->nr, a->rcap, Rel); a->r[a->nr++] = (Rel){ a->n, sym, (u8)kind }; }
static void call_sym(Asm *a, u32 sym) { b1(a, 0xE8); rel(a, R_CALL, sym); b4(a, 0); nofl(a); a->cf = 0; }
static void jmp_sym(Asm *a, u32 sym) { b1(a, 0xE9); rel(a, R_CALL, sym); b4(a, 0); }

/* how many bytes the jumps before place p lost */
static u32 lost(const Asm *a, const u32 *sum, u32 p) {
    u32 lo = 0, hi = a->nj;
    while (lo < hi) { u32 m = (lo + hi) / 2; if (a->j[m].at < p) lo = m + 1; else hi = m; }
    return sum[lo];
}
/* the finished function to the end of o; *base gets where it begins there. Labels are turned into final places. */
static void finish(Asm *a, Out *o) {
    static _Thread_local u32 *sum, scap;
    if (a->nj + 1 > scap) { scap = (a->nj + 1) * 2; sum = realloc(sum, scap * 4); if (!sum) { perror("gen"); exit(1); } }
    memset(sum, 0, (a->nj + 1) * 4);
    for (int changed = 1, round = 0; changed && round < 12; round++) {
        changed = 0;
        for (u32 k = 0; k < a->nj; k++) {
            Jump *j = &a->j[k]; if (j->len < 5) continue;
            u32 full = j->cc == CC_JMP ? 5 : 6, t = a->lab[j->lab]; if (t == ~0u) { fprintf(stderr, "gen: jump to a label that is nowhere\n"); exit(1); }
            if (j->cc == CC_JMP && t == j->at + full) { j->len = 0; changed = 1; continue; }
            s32 d = (s32)(t - lost(a, sum, t)) - (s32)(j->at - sum[k] + 2);		/* forward ones are even closer: what lies between can only shrink */
            if (t > j->at) d -= (s32)full - 2;
            if (d >= -128 && d < 128) { j->len = 2; changed = 1; }
        }
        for (u32 k = 0; k < a->nj; k++) sum[k + 1] = sum[k] + (a->j[k].cc == CC_JMP ? 5 : 6) - a->j[k].len;
    }
    u32 need = o->len + a->n + 16;
    if (need > o->cap) { o->cap = need * 3 / 2; o->code = realloc(o->code, o->cap); if (!o->code) { perror("gen"); exit(1); } }
    u32 base = o->len, p = 0; u8 *w = o->code + base;
    for (u32 k = 0; k < a->nj; k++) {
        Jump *j = &a->j[k]; u32 full = j->cc == CC_JMP ? 5 : 6;
        memcpy(w, a->b + p, j->at - p); w += j->at - p; p = j->at + full;
        s32 d = (s32)(a->lab[j->lab] - lost(a, sum, a->lab[j->lab])) - (s32)((u32)(w - (o->code + base)) + j->len);
        if (j->len == 2) { *w++ = j->cc == CC_JMP ? 0xEB : 0x70 + j->cc; *w++ = (u8)d; if (d < -128 || d > 127) { fprintf(stderr, "gen: short jump too far\n"); exit(1); } }
        else if (j->len) { if (j->cc == CC_JMP) *w++ = 0xE9; else { *w++ = 0x0F; *w++ = 0x80 + j->cc; } memcpy(w, &d, 4); w += 4; }
    }
    memcpy(w, a->b + p, a->n - p); w += a->n - p; o->len = (u32)(w - o->code);
    for (u32 k = 0; k < a->nr; k++) {
        GROW(o->rel, o->nrel, o->relcap, Rel); Rel r = a->r[k]; r.off = base + r.off - lost(a, sum, r.off); o->rel[o->nrel++] = r;
    }
    for (u32 k = 0; k < a->nlab; k++) if (a->lab[k] != ~0u) a->lab[k] = base + a->lab[k] - lost(a, sum, a->lab[k]);
}
