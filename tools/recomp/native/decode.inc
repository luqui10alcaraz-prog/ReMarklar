/* decode.inc: what a PowerPC instruction reads and writes. The meaning of every instruction is that of tools/recomp/ppc.py. */
#define LR 32
#define CTR 33
#define NG 34					/* r0-r31, lr, ctr */
#define G1(n) (1ull << (n))
#define ALLG ((1ull << NG) - 1)
#define FLD(n) (0xF0000000u >> 4 * (n))
#define CRB(bi) (0x80000000u >> (bi))
#define CR_SAVED 0x00FFF000u			/* cr2-cr4 belong to the caller; the other fields mean nothing after a call or a return */
enum { K_OP, K_B, K_BC, K_BCLR, K_BCCTR, K_SC, K_BAD, K_TRAP, K_INTERP };	/* K_INTERP: rare ones, done by the runtime's interpreter (rt_interp_op) */
enum { CA_USE = 1, CA_DEF = 2 };

typedef struct {
    u64 ug, dg;					/* registers read / written */
    u32 uf, df, uc, dc;				/* floating point registers, condition register bits */
    u8 kind, ca, spill;				/* spill: everything has to be in the CPU state, and is read from there again afterwards */
} Inf;

#define rD(w) ((w) >> 21 & 31)
#define rA(w) ((w) >> 16 & 31)
#define rB(w) ((w) >> 11 & 31)
#define rC(w) ((w) >> 6 & 31)
#define SIMM(w) ((s32)(int16_t)(w))
#define UIMM(w) ((w) & 0xFFFF)
#define XO(w) ((w) >> 1 & 0x3FF)
#define RC(w) ((w) & 1)
static inline u32 mask32(u32 mb, u32 me) { u32 a = 0xFFFFFFFFu >> mb, b = 0xFFFFFFFFu << (31 - me); return mb <= me ? a & b : a | b; }
static inline u32 b_target(u32 pc, u32 w) { s32 d = w >> 26 == 18 ? (s32)(w << 6) >> 6 & ~3 : (int16_t)(w & 0xFFFC); return (w & 2 ? 0 : pc) + (u32)d; }
static inline u32 spr_of(u32 w) { return (w >> 16 & 31) | (w >> 11 & 31) << 5; }
static inline u32 fxm_mask(u32 w) { u32 m = 0; for (int k = 0; k < 8; k++) if (w >> 12 & 0x80u >> k) m |= FLD(k); return m; }

#define G0(n) ((n) ? G1(n) : 0)
#define F1(n) (1u << (n))

static Inf interp(void) { return (Inf){ .kind = K_INTERP, .ug = ALLG, .uf = ~0u, .uc = ~0u, .ca = CA_USE | CA_DEF, .spill = 1 }; }
static Inf bad(void) { return (Inf){ .kind = K_BAD, .ug = ALLG, .uf = ~0u, .uc = ~0u, .ca = CA_USE, .spill = 1 }; }

static Inf info(u32 w) {
    Inf i = { .kind = K_OP };
    u32 op = w >> 26, d = rD(w), a = rA(w), b = rB(w), c = rC(w), xo;
#ifdef TL_PENTIUM3
    /* Spill the entire PPC state before calling rt_interp_op. Even dcbz
     * normally emits XORPD. No guest FPR may live in an XMM register. */
    if ((op >= 48 && op <= 55) || op == 59 || op == 63) return interp();
    if (op == 31) switch (XO(w)) {
        case 535: case 567: case 599: case 631:
        case 663: case 695: case 727: case 759: case 983:
        case 1014: return interp();
    }
#endif
    u64 D = G1(d), A = G1(a), B = G1(b), A0 = G0(a);
    switch (op) {
    case 18: i.kind = K_B; return i;
    case 16: i.kind = K_BC;
    bcond:
        if (!(d & 4)) { i.ug |= G1(CTR); i.dg |= G1(CTR); }
        if (!(d & 16)) i.uc |= CRB(a);
        return i;
    case 17: i = bad(); i.kind = K_SC; return i;
    case 19:
        xo = XO(w);
        switch (xo) {
        case 16: i.kind = K_BCLR; i.ug = G1(LR); goto bcond;
        case 528: i.kind = K_BCCTR; i.ug = G1(CTR); goto bcond;
        case 0: i.dc = FLD(d >> 2); i.uc = FLD(a >> 2); return i;
        case 257: case 129: case 289: case 225: case 33: case 449: case 417: case 193:
            i.dc = CRB(d); if (!(a == b && (xo == 193 || xo == 289 || xo == 129 || xo == 417))) i.uc = CRB(a) | CRB(b); return i;
        case 150: return i;
        }
        return bad();
    case 14: case 15: i.ug = A0; i.dg = D; return i;
    case 12: i.ug = A; i.dg = D; i.ca = CA_DEF; return i;
    case 13: i.ug = A; i.dg = D; i.ca = CA_DEF; i.dc = FLD(0); return i;
    case 8: i.ug = A; i.dg = D; i.ca = CA_DEF; return i;
    case 7: i.ug = A; i.dg = D; return i;
    case 10: case 11: i.ug = A; i.dc = FLD(d >> 2); return i;
    case 24: case 25: case 26: case 27: i.ug = D; i.dg = A; return i;
    case 28: case 29: i.ug = D; i.dg = A; i.dc = FLD(0); return i;
    case 3: i = bad(); i.kind = K_TRAP; return i;
    case 21: i.ug = D; i.dg = A; break;
    case 20: i.ug = D | A; i.dg = A; break;
    case 23: i.ug = D | B; i.dg = A; break;
    case 32: case 34: case 40: case 42: i.ug = A0; i.dg = D; return i;
    case 33: case 35: case 41: case 43: i.ug = A; i.dg = D | A; return i;
    case 36: case 38: case 44: i.ug = A0 | D; return i;
    case 37: case 39: case 45: i.ug = A | D; i.dg = A; return i;
    case 46: i.ug = A0; i.dg = 0xFFFFFFFFull & ~(D - 1); return i;
    case 47: i.ug = A0 | (0xFFFFFFFFull & ~(D - 1)); return i;
    case 48: case 50: i.ug = A0; i.df = F1(d); return i;
    case 49: case 51: i.ug = A; i.dg = A; i.df = F1(d); return i;
    case 52: case 54: i.ug = A0; i.uf = F1(d); return i;
    case 53: case 55: i.ug = A; i.dg = A; i.uf = F1(d); return i;
    case 4: return interp();
    case 59: case 63: {
        u32 x5 = w >> 1 & 31; xo = XO(w); i.df = F1(d); if (RC(w)) i.dc = FLD(1);
        if (!(op == 63 && (xo == 0 || xo == 32))) switch (x5) {
            case 18: case 20: case 21: i.uf = F1(a) | F1(b); return i;
            case 25: i.uf = F1(a) | F1(c); return i;
            case 28: case 29: case 30: case 31: i.uf = F1(a) | F1(b) | F1(c); return i;
            case 22: case 24: i.uf = F1(b); return i;
            case 23: if (op == 63) { i.uf = F1(a) | F1(b) | F1(c); return i; } break;
            case 26: if (op == 63) { i.uf = F1(b); return i; } break;
        }
        if (op == 59) return bad();
        switch (xo) {
        case 0: case 32: i.df = 0; i.uf = F1(a) | F1(b); i.dc |= FLD(d >> 2); return i;
        case 12: case 14: case 15: case 72: case 40: case 264: case 136: i.uf = F1(b); return i;
        case 583: return i;
        case 711: case 134: case 38: case 70: case 64: return interp();
        }
        return bad();
    }
    case 31: break;
    default: return bad();
    }
    if (op != 31) { if (RC(w)) i.dc = FLD(0); return i; }

    xo = XO(w);
    switch (xo & 0x1FF) {			/* the arithmetic ones, with or without overflow */
    case 266: case 40: case 235: i.ug = A | B; i.dg = D; goto arith;
    case 75: case 11: case 491: case 459: i.ug = A | B; i.dg = D; goto arith;
    case 10: case 8: i.ug = A | B; i.dg = D; i.ca = CA_DEF; goto arith;
    case 138: case 136: i.ug = A | B; i.dg = D; i.ca = CA_USE | CA_DEF; goto arith;
    case 104: i.ug = A; i.dg = D; goto arith;
    case 202: case 234: case 200: case 232: i.ug = A; i.dg = D; i.ca = CA_USE | CA_DEF;
    arith: if (xo >> 9) return interp(); if (RC(w)) i.dc = FLD(0); return i;
    }
    switch (xo) {
    case 28: case 60: case 444: case 412: case 316: case 476: case 124: case 284: case 24: case 536: i.ug = D | B; i.dg = A; goto rec;
    case 792: i.ug = D | B; i.dg = A; i.ca = CA_DEF; goto rec;
    case 954: case 922: case 26: i.ug = D; i.dg = A; goto rec;
    case 824: i.ug = D; i.dg = A; i.ca = CA_DEF; rec: if (RC(w)) i.dc = FLD(0); return i;
    case 0: case 32: i.ug = A | B; i.dc = FLD(d >> 2); return i;
    case 4: i = bad(); i.kind = K_TRAP; return i;
    case 19: i.dg = D; i.uc = ~0u; return i;
    case 144: i.ug = D; i.dc = fxm_mask(w); return i;
    case 512: return interp();
    case 371: i.dg = D; return i;
    case 339: switch (spr_of(w)) {
        case 1: i.dg = D; i.ca = CA_USE; return i;
        case 8: i.ug = G1(LR); i.dg = D; return i;
        case 9: i.ug = G1(CTR); i.dg = D; return i;
        case 256: case 259: case 268: case 269: i.dg = D; return i;
        } return interp();
    case 467: switch (spr_of(w)) {
        case 1: i.ug = D; i.ca = CA_DEF; return i;
        case 8: i.ug = D; i.dg = G1(LR); return i;
        case 9: i.ug = D; i.dg = G1(CTR); return i;
        case 256: i.ug = D; return i;
        } return interp();
    case 83: return interp();
    case 23: case 87: case 279: case 343: case 534: case 790: case 20: i.ug = A0 | B; i.dg = D; return i;
    case 55: case 119: case 311: case 375: i.ug = A | B; i.dg = D | A; return i;
    case 151: case 215: case 407: case 662: case 918: i.ug = A0 | B | D; return i;
    case 150: i.ug = A0 | B | D; i.dc = FLD(0); return i;
    case 183: case 247: case 439: i.ug = A | B | D; i.dg = A; return i;
    case 597: case 725: case 533: case 661: return interp();
    case 535: case 599: i.ug = A0 | B; i.df = F1(d); return i;
    case 567: case 631: i.ug = A | B; i.dg = A; i.df = F1(d); return i;
    case 663: case 727: case 983: i.ug = A0 | B; i.uf = F1(d); return i;
    case 695: case 759: i.ug = A | B; i.dg = A; i.uf = F1(d); return i;
    case 1014: i.ug = A0 | B; return i;
    case 54: case 86: case 246: case 278: case 470: case 982: case 598: case 854: case 758: case 822: case 342: case 374: return i;
    case 6: case 38: case 7: case 39: case 71: case 103: case 135: case 167: case 199: case 231: case 359: case 487: return interp();
    }
    return bad();
}
static inline int is_trap_always(u32 w) { return (w >> 26 == 3 || (w >> 26 == 31 && XO(w) == 4)) && rD(w) == 31; }
