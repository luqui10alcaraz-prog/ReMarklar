/* insn.inc: one PowerPC instruction as i386 instructions (everything that is not a jump). */
#define NOT(h) (ALLOC & ~(1u << (h)))
#define SYM(rt) ((u32)(rt) << 2 | SK_RT)
#define LOCAL(what) ((u32)(what) << 2 | SK_LOCAL)

/* ---- addresses ---- */
static EA ea_d(G *g, u32 w, int load) {
    int a = rA(w); s32 d = SIMM(w);
    if (!a) return (EA){ -1, -1, load && d < 0 ? (s32)((u32)d - 0xFFFF8000u + 0x8DFF8000u) : d };	/* the comm page (rt.h COMMPAGE_EA) */
    if (is_known(g, a) && g->at[a] < 0) return (EA){ -1, -1, (s32)(g->cv[a] + (u32)d) };
    return at(R(g, a), d);
}
static EA ea_x(G *g, u32 w) {
    int a = rA(w), b = rB(w); EA e = { -1, -1, 0 };
    if (a) { if (is_known(g, a) && g->at[a] < 0) e.disp = (s32)g->cv[a]; else e.base = R(g, a); }
    if (is_known(g, b) && g->at[b] < 0) e.disp += (s32)g->cv[b]; else if (e.base < 0) e.base = R(g, b); else e.index = R(g, b);
    return e;
}
static inline EA plus(EA e, s32 d) { e.disp += d; return e; }
static inline u32 regs_of(EA e) { return (e.base >= 0 ? 1u << e.base : 0) | (e.index >= 0 ? 1u << e.index : 0); }
/* ..u forms: the address goes into rA; as a register, after the access has used it */
static void update(G *g, u32 w, EA e) {
    int a = rA(w);
    if (e.base < 0) { set_const(g, a, (u32)e.disp); return; }
    int d = dst(g, a, ALLOC, regs_of(e)); lea(&g->a, d, e); set(g, a, d);
}

/* ---- loads and stores of 1, 2, 4 bytes ---- */
enum { S_8, S_16, S_16S, S_32, S_16R, S_32R };
static void load(G *g, int d, int size, EA e, u32 reuse) {
    Asm *a = &g->a; int h = dst(g, d, ALLOC, reuse);
    switch (size) {
    case S_32: mov_rm(a, h, e); bswap(a, h); break;
    case S_32R: mov_rm(a, h, e); break;
    case S_16R: movx_rm(a, 0xB7, h, e); break;
    case S_8: movx_rm(a, 0xB6, h, e); break;
    case S_16: movx_rm(a, 0xB7, h, e); bswap(a, h); shift_ri(a, SHR, h, 16); break;
    case S_16S: movx_rm(a, 0xB7, h, e); bswap(a, h); shift_ri(a, SAR, h, 16); break;
    }
    set(g, d, h);
}
static void store(G *g, int s, int size, EA e) {
    Asm *a = &g->a;
    if (is_known(g, s) && g->at[s] < 0) {
        u32 v = g->cv[s];
        if (size == S_32) mov_mi(a, e, __builtin_bswap32(v)); else if (size == S_32R) mov_mi(a, e, v);
        else if (size == S_16) mov_m16i(a, e, __builtin_bswap16((uint16_t)v)); else if (size == S_16R) mov_m16i(a, e, v); else mov_m8i(a, e, v);
        return;
    }
    if (size == S_8) { mov_m8r(a, e, R_in(g, s, BYTEREG)); return; }
    if (size == S_32R) { mov_mr(a, e, R(g, s)); return; }
    if (size == S_16R) { mov_m16r(a, e, R(g, s)); return; }
    int h = g->at[s], v;
    if (h >= 0 && !(regs_of(e) >> h & 1) && !can_have(g, h) && size == S_32) {	/* turn it round, store it, turn it back: no second register needed */
        bswap(a, h); mov_mr(a, e, h); bswap(a, h); return;
    }
    if (h >= 0 && regs_of(e) >> h & 1) { v = temp(g); mov_rr(a, v, h); }		/* "stw r3,0(r3)": the address must stay as it is */
    else v = take(g, s, ALLOC);
    if (size == S_32) { bswap(a, v); mov_mr(a, e, v); } else { rol16_8(a, v); mov_m16r(a, e, v); }
}

/* ---- condition register ---- */
static void result0(G *g, int h) {				/* "." forms: compare the result with 0 */
    if (!(g->lc[g->i] & FLD(0))) return;
    Pend *p = new_pend(g, 0, 0); p->a = ohost(g, h); p->b = oimm(0);
}
#define REC(h) do { if (RC(w)) result0(g, (h)); } while (0)
static void compare(G *g, u32 w, int sgn, int imm) {
    if (!(g->lc[g->i] & FLD(rD(w) >> 2))) return;
    int a = rA(w), b = rB(w); Pend *p = new_pend(g, rD(w) >> 2, !sgn);
    p->a = g->at[a] < 0 && !is_known(g, a) && next_use(g, a) > 20 ? (Opnd){ O_GUEST, 0, (u8)a, 0 } : ohost(g, R(g, a));
    if (imm) p->b = oimm(sgn ? (u32)SIMM(w) : UIMM(w));
    else if (is_known(g, b)) p->b = oimm(g->cv[b]);
    else p->b = g->at[b] < 0 && p->a.kind == O_HOST && next_use(g, b) > 20 ? (Opnd){ O_GUEST, 0, (u8)b, 0 } : ohost(g, R(g, b));
}
static void crop(G *g, u32 w) {
    Asm *a = &g->a; u32 D = rD(w), A = rA(w), B = rB(w), xo = XO(w);
    if (!(g->lc[g->i] & CRB(D))) return;
    Pend *p = pend_of(g, D >> 2);
    if (p && xo == 449 && (D & 3) == 2 && !p->eqmod && A >> 2 == D >> 2 && B >> 2 == D >> 2) {		/* "less or equal", "greater or equal" */
        u32 other = (A & 3) == 2 ? B & 3 : (B & 3) == 2 ? A & 3 : 9;
        if (other < 2) { p->eqmod = other ? 1 : 2; p->saved = 0; return; }
    }
    mat_all(g, g->inf[g->i].uc);
    p = pend_of(g, D >> 2); if (p) { materialize(g, p, g->lc[g->i] & ~CRB(D)); punref(g, p); }
    if (A == B && (xo == 193 || xo == 129)) { alu_mi(a, AND, cpu(O_CR), ~CRB(D)); return; }
    if (A == B && (xo == 289 || xo == 417)) { alu_mi(a, OR, cpu(O_CR), CRB(D)); return; }
    int t = temp(g), u = temp(g); mov_rm(a, t, cpu(O_CR)); mov_rr(a, u, t); shift_ri(a, SHR, t, 31 - (int)A); shift_ri(a, SHR, u, 31 - (int)B);
    if (xo == 129 || xo == 417) not_r(a, u);
    alu_rr(a, xo == 257 || xo == 129 || xo == 225 ? AND : xo == 449 || xo == 417 || xo == 33 ? OR : XOR, t, u);
    if (xo == 225 || xo == 33 || xo == 289) not_r(a, t);
    alu_ri(a, AND, t, 1); shift_ri(a, SHL, t, 31 - (int)D); alu_mi(a, AND, cpu(O_CR), ~CRB(D)); alu_mr(a, OR, cpu(O_CR), t);
}

/* ---- integer arithmetic ---- */
static void op_with(G *g, int op, int h, int r) {			/* h = h op guest register r */
    if (is_known(g, r)) alu_ri(&g->a, op, h, g->cv[r]);
    else if (g->at[r] < 0 && next_use(g, r) > 20) alu_rm(&g->a, op, h, gmem(r));
    else alu_rr(&g->a, op, h, R(g, r));
}
static void add_imm(G *g, int d, int a, u32 v) {
    if (!v) { set_copy(g, d, a); return; }
    if (is_known(g, a)) { set_const(g, d, g->cv[a] + v); return; }
    int s = R(g, a), h = dst(g, d, ALLOC, 1u << s); lea(&g->a, h, at(s, (s32)v)); set(g, d, h);
}
static void load_ecx(G *g, int r) {					/* a shift count: r in ecx */
    if (g->at[r] == ECX) { g->pin |= 1 << ECX; return; }
    vacate(g, ECX);
    if (is_known(g, r)) mov_ri(&g->a, ECX, g->cv[r]); else if (g->at[r] >= 0) mov_rr(&g->a, ECX, g->at[r]); else mov_rm(&g->a, ECX, gmem(r));
}
static void load_fixed(G *g, int h, int r) { if (is_known(g, r)) mov_ri(&g->a, h, g->cv[r]); else if (g->at[r] >= 0) mov_rr(&g->a, h, g->at[r]); else mov_rm(&g->a, h, gmem(r)); }

static void rotate(G *g, u32 w) {
    Asm *a = &g->a; u32 op = w >> 26, s = rD(w), d = rA(w), sh = rB(w), m = mask32(rC(w), w >> 1 & 31); int h;
    if (op == 20) {							/* rlwimi: put bits of rS into rA */
        if (!m) { if (RC(w)) result0(g, R(g, (int)d)); return; }
        int k = R(g, (int)d), v = take(g, (int)s, ALLOC); shift_ri(a, ROL, v, (int)sh); alu_ri(a, AND, v, m);	/* rA is pinned: rS gets a copy if it is the same one */
        let_go(g, k); h = take(g, (int)d, ALLOC);
        alu_ri(a, AND, h, ~m); alu_rr(a, OR, h, v); set(g, (int)d, h); REC(h); return;
    }
    if (op == 23) {
        load_ecx(g, (int)sh); h = take(g, (int)s, NOT(ECX)); shift_rcl(a, ROL, h); if (m != ~0u) alu_ri(a, AND, h, m);
        set(g, (int)d, h); REC(h); return;
    }
    if (is_known(g, (int)s)) { u32 v = g->cv[s]; v = (sh ? v << sh | v >> (32 - sh) : v) & m; set_const(g, (int)d, v); if (RC(w)) result0(g, R(g, (int)d)); return; }
    if (!sh && (m == 0xFF || m == 0xFFFF)) {				/* the low byte, the low half */
        int v = R_in(g, (int)s, m == 0xFF ? BYTEREG : ALLOC); h = dst(g, (int)d, ALLOC, 1u << v); movx_rr(a, m == 0xFF ? 0xB6 : 0xB7, h, v); set(g, (int)d, h); REC(h); return;
    }
    h = take(g, (int)s, ALLOC);
    u32 low = sh ? (1u << sh) - 1 : 0;					/* bits that come round from the top */
    if (sh && !(m & low)) { shift_ri(a, SHL, h, (int)sh); if (m != ~low) alu_ri(a, AND, h, m); }
    else if (sh && !(m & ~low)) { shift_ri(a, SHR, h, 32 - (int)sh); if (m != low) alu_ri(a, AND, h, m); }
    else { shift_ri(a, ROL, h, (int)sh); if (m != ~0u) alu_ri(a, AND, h, m); }
    set(g, (int)d, h); REC(h);
}
static void shift(G *g, u32 w, int op) {				/* slw srw sraw: a count of 32 to 63 takes every bit out */
    Asm *a = &g->a; int s = rD(w), d = rA(w), b = rB(w); u32 l;
    if (is_known(g, b) && op != SAR) {
        u32 n = g->cv[b] & 63; if (n > 31) { set_const(g, d, 0); if (RC(w)) result0(g, R(g, d)); return; }
        int h = take(g, s, ALLOC); shift_ri(a, op, h, (int)n); set(g, d, h); REC(h); return;
    }
    load_ecx(g, b); int ca = op == SAR && g->lca[g->i];
    int h = take(g, s, NOT(ECX)), v = -1, u = -1;
    if (ca) { v = temp(g); u = temp(g); mov_rr(a, v, h); }
    l = newlabel(a); test_ri(a, ECX, 32);
    if (op == SAR) {
        if (ca) {
            u32 done = newlabel(a), yes = newlabel(a), no32 = newlabel(a);
            mov_m8i(a, slot(CA_SLOT), 0); jump(a, CC_E, no32); shift_ri(a, SAR, h, 31); alu_rr(a, OR, v, v); jump(a, CC_NS, done); jump(a, CC_JMP, yes);
            place(a, no32); mov_ri(a, u, 1); shift_rcl(a, SHL, u); inc_dec(a, 1, u); alu_rr(a, AND, u, v); jump(a, CC_E, done); alu_rr(a, OR, v, v); jump(a, CC_NS, done);
            place(a, yes); mov_m8i(a, slot(CA_SLOT), 1); place(a, done); shift_rcl(a, SAR, h); place(a, l);
        } else { jump(a, CC_E, l); shift_ri(a, SAR, h, 31); place(a, l); shift_rcl(a, SAR, h); nofl(a); }
    } else {
        u32 z = newlabel(a); jump(a, CC_E, z); alu_rr(a, XOR, h, h); place(a, z); shift_rcl(a, op, h); place(a, l);
    }
    set(g, d, h); REC(h);
}
static void divide(G *g, u32 w, int sgn) {
    Asm *a = &g->a; int d = rD(w), x = rA(w), y = rB(w);
    vacate(g, EAX); vacate(g, EDX);
    int v = R_in(g, y, NOT(EAX) & NOT(EDX)); load_fixed(g, EAX, x);
    int known = is_known(g, y); u32 c = g->cv[y], back = newlabel(a);
    if (!known || !c || (sgn && c == ~0u)) {
        u32 in = newlabel(a);
        if (sgn) { lea(a, EDX, at(v, 1)); alu_ri(a, CMP, EDX, 1); jump(a, CC_BE, in); } else { test_rr(a, v, v); jump(a, CC_E, in); }
        GROW(g->cold, g->ncold, g->coldcap, Cold); g->cold[g->ncold++] = (Cold){ .kind = COLD_DIV, .in = in, .back = back, .x = (u32)v, .y = (u32)sgn };
    }
    if (sgn) { cdq(a); muldiv(a, 7, v); } else { alu_rr(a, XOR, EDX, EDX); muldiv(a, 6, v); }
    place(a, back); set(g, d, EAX); REC(EAX);
}

static void op31(G *g, u32 w) {
    Asm *a = &g->a; int d = rD(w), ra = rA(w), b = rB(w), h; u32 xo = XO(w);
    switch (xo) {
    case 266:								/* add */
        if (is_known(g, b)) { add_imm(g, d, ra, g->cv[b]); if (RC(w)) result0(g, R(g, d)); return; }
        if (is_known(g, ra)) { add_imm(g, d, b, g->cv[ra]); if (RC(w)) result0(g, R(g, d)); return; }
        { int x = R(g, ra);
          if (g->at[b] < 0 && next_use(g, b) > 20) { let_go(g, x); h = take(g, ra, ALLOC); alu_rm(a, ADD, h, gmem(b)); }
          else { int y = R(g, b); h = dst(g, d, ALLOC, 1u << x | 1u << y); if (h == x) alu_rr(a, ADD, x, y); else if (h == y) alu_rr(a, ADD, y, x); else lea(a, h, (EA){ x, y, 0 }); } }
        set(g, d, h); REC(h); return;
    case 40:								/* subf: rB - rA */
        if (is_known(g, ra)) { add_imm(g, d, b, 0u - g->cv[ra]); if (RC(w)) result0(g, R(g, d)); return; }
        if (ra != b && g->at[ra] >= 0) g->pin |= 1 << g->at[ra];
        h = take(g, b, ALLOC); if (ra == b) alu_rr(a, XOR, h, h); else op_with(g, SUB, h, ra); set(g, d, h); REC(h); return;
    case 104: h = take(g, ra, ALLOC); neg_r(a, h); set(g, d, h); REC(h); return;
    case 235:								/* mullw */
        if (is_known(g, b)) { int x = R(g, ra); h = dst(g, d, ALLOC, 1u << x); imul_rri(a, h, x, (s32)g->cv[b]); set(g, d, h); REC(h); return; }
        if (ra != b && g->at[b] >= 0) g->pin |= 1 << g->at[b];
        h = take(g, ra, ALLOC); if (ra == b) imul_rr(a, h, h); else if (g->at[b] >= 0) imul_rr(a, h, g->at[b]); else imul_rm(a, h, gmem(b)); set(g, d, h); REC(h); return;
    case 75: case 11: { vacate(g, EAX); vacate(g, EDX); int y = R_in(g, b, NOT(EAX) & NOT(EDX)); load_fixed(g, EAX, ra); muldiv(a, xo == 75 ? 5 : 4, y); set(g, d, EDX); REC(EDX); return; }
    case 491: divide(g, w, 1); return;
    case 459: divide(g, w, 0); return;
    case 10: if (ra != b && g->at[b] >= 0) g->pin |= 1 << g->at[b];
        h = take(g, ra, ALLOC); if (ra == b) alu_rr(a, ADD, h, h); else op_with(g, ADD, h, b); a->cf = 1; set(g, d, h); goto ca;
    case 8: if (ra != b && g->at[ra] >= 0) g->pin |= 1 << g->at[ra];
        h = take(g, b, ALLOC); if (ra == b) alu_rr(a, SUB, h, h); else op_with(g, SUB, h, ra); a->cf = 2; set(g, d, h); goto ca;
    case 138: { int y = R(g, b); h = ra == b ? temp(g) : take(g, ra, ALLOC); if (ra == b) mov_rr(a, h, y); ca_to_cf(g, 0); alu_rr(a, ADC, h, y); a->cf = 1; set(g, d, h); goto ca; }
    case 136: { int y = R(g, ra); h = ra == b ? temp(g) : take(g, b, ALLOC); if (ra == b) mov_rr(a, h, y); ca_to_cf(g, 1); alu_rr(a, SBB, h, y); a->cf = 2; set(g, d, h); goto ca; }
    case 202: case 234: h = take(g, ra, ALLOC); ca_to_cf(g, 0); alu_ri(a, ADC, h, xo == 202 ? 0 : ~0u); a->cf = 1; set(g, d, h); goto ca;
    case 200: case 232: h = take(g, ra, ALLOC); not_r(a, h); ca_to_cf(g, 0); alu_ri(a, ADC, h, xo == 200 ? 0 : ~0u); a->cf = 1; set(g, d, h);
    ca: if (!g->lca[g->i]) a->cf = 0; a->flags_host = -1; REC(h); return;

    case 444:								/* or, and mr */
        if (d == b) { set_copy(g, ra, d); if (RC(w)) result0(g, R(g, ra)); return; }
    case 28: case 316: {
        int op = xo == 444 ? OR : xo == 28 ? AND : XOR;
        if (d == b) { if (op == XOR) { set_const(g, ra, 0); if (RC(w)) result0(g, R(g, ra)); return; } set_copy(g, ra, d); if (RC(w)) result0(g, R(g, ra)); return; }
        int s = d, o = b; if (g->at[s] < 0 || !can_have(g, g->at[s])) if (g->at[b] >= 0 && can_have(g, g->at[b])) { s = b; o = d; }
        if (g->at[o] >= 0) g->pin |= 1 << g->at[o];
        h = take(g, s, ALLOC); op_with(g, op, h, o); set(g, ra, h); REC(h); return; }
    case 476: case 124: case 284: {
        if (d == b && xo != 284) { h = take(g, d, ALLOC); not_r(a, h); set(g, ra, h); REC(h); return; }
        if (d == b) { set_const(g, ra, ~0u); if (RC(w)) result0(g, R(g, ra)); return; }
        if (g->at[b] >= 0) g->pin |= 1 << g->at[b];
        h = take(g, d, ALLOC); op_with(g, xo == 476 ? AND : xo == 124 ? OR : XOR, h, b); not_r(a, h); set(g, ra, h); REC(h); return; }
    case 60: case 412: {						/* andc, orc */
        if (d == b) { set_const(g, ra, xo == 60 ? 0 : ~0u); if (RC(w)) result0(g, R(g, ra)); return; }
        if (g->at[d] >= 0) g->pin |= 1 << g->at[d];
        h = take(g, b, ALLOC); not_r(a, h); op_with(g, xo == 60 ? AND : OR, h, d); set(g, ra, h); REC(h); return; }
    case 954: { int v = R_in(g, d, BYTEREG); h = dst(g, ra, ALLOC, 1u << v); movx_rr(a, 0xBE, h, v); set(g, ra, h); REC(h); return; }
    case 922: { int v = R(g, d); h = dst(g, ra, ALLOC, 1u << v); movx_rr(a, 0xBF, h, v); set(g, ra, h); REC(h); return; }
    case 26: { int v = R(g, d), t = temp(g); h = temp(g); mov_ri(a, t, 63); bsr(a, h, v); cmov(a, CC_E, h, t); alu_ri(a, XOR, h, 31); set(g, ra, h); REC(h); return; }
    case 24: shift(g, w, SHL); return;
    case 536: shift(g, w, SHR); return;
    case 792: shift(g, w, SAR); return;
    case 824: {								/* srawi: b is the count */
        if (g->lca[g->i]) {
            if (!b) mov_m8i(a, slot(CA_SLOT), 0);
            else { int v = R(g, d), t = temp(g); mov_rr(a, t, v); shift_ri(a, SAR, t, 31); alu_ri(a, AND, t, (1u << b) - 1); alu_rr(a, AND, t, v); setcc_m(a, CC_NE, slot(CA_SLOT)); let_go(g, t); let_go(g, v); }
        }
        h = take(g, d, ALLOC); shift_ri(a, SAR, h, b); set(g, ra, h); REC(h); return; }

    case 0: compare(g, w, 1, 0); return;
    case 32: compare(g, w, 0, 0); return;
    case 19: mat_all(g, ~0u); h = alloc(g, ALLOC); mov_rm(a, h, cpu(O_CR)); set(g, d, h); return;
    case 144: {
        u32 m = fxm_mask(w); if (m == ~0u) { mov_mr(a, cpu(O_CR), R(g, d)); return; }
        if (!(m & g->lc[g->i])) return;
        h = take(g, d, ALLOC); alu_ri(a, AND, h, m); alu_mi(a, AND, cpu(O_CR), ~m); alu_mr(a, OR, cpu(O_CR), h); return; }
    case 339: switch (spr_of(w)) {
        case 1: { h = temp(g); int t = temp(g); save_ca(g); mov_rm(a, h, cpu(O_XER)); alu_ri(a, AND, h, ~0x20000000u); movx_rm(a, 0xB6, t, slot(CA_SLOT)); shift_ri(a, SHL, t, 29); alu_rr(a, OR, h, t); set(g, d, h); return; }
        case 8: set_copy(g, d, LR); return;
        case 9: set_copy(g, d, CTR); return;
        case 256: h = temp(g); mov_rm(a, h, cpu(O_VRSAVE)); set(g, d, h); return;
        case 259: h = temp(g); mov_rm(a, h, cpu(O_SELF)); set(g, d, h); return;
        } /* the clock: a call, see step() */
        die(g, "mfspr"); return;
    case 467: switch (spr_of(w)) {
        case 1: { int v = R(g, d); mov_mr(a, cpu(O_XER), v); if (g->lca[g->i]) { test_ri(a, v, 0x20000000u); setcc_m(a, CC_NE, slot(CA_SLOT)); } return; }
        case 8: set_copy(g, LR, d); return;
        case 9: set_copy(g, CTR, d); return;
        case 256: mov_mr(a, cpu(O_VRSAVE), R(g, d)); return;
        } die(g, "mtspr"); return;

    case 23: case 87: case 279: case 343: case 534: case 790: {
        EA e = ea_x(g, w); load(g, d, xo == 23 ? S_32 : xo == 87 ? S_8 : xo == 279 ? S_16 : xo == 343 ? S_16S : xo == 534 ? S_32R : S_16R, e, regs_of(e)); return; }
    case 55: case 119: case 311: case 375: {
        EA e = ea_x(g, w); int z = temp(g); lea(a, z, e); load(g, d, xo == 55 ? S_32 : xo == 119 ? S_8 : xo == 311 ? S_16 : S_16S, at(z, 0), 0); set(g, ra, z); return; }
    case 151: case 215: case 407: case 662: case 918: store(g, d, xo == 151 ? S_32 : xo == 215 ? S_8 : xo == 407 ? S_16 : xo == 662 ? S_32R : S_16R, ea_x(g, w)); return;
    case 183: case 247: case 439: { EA e = ea_x(g, w); store(g, d, xo == 183 ? S_32 : xo == 247 ? S_8 : S_16, e); update(g, w, e); return; }
    case 1014: { EA e = ea_x(g, w); int t = temp(g); lea(a, t, e); alu_ri(a, AND, t, ~31u); sse_rr(a, 0x66, 0x57, XT, XT); sse_rm(a, 0, 0x29, XT, at(t, 0)); sse_rm(a, 0, 0x29, XT, at(t, 16)); return; }
    }
}

/* ---- floating point ---- */
static void sse_k(G *g, int pre, int op, int x, u32 k) {	/* with a number from the table in front of the code */
    CHECK_SSE(pre);
    Asm *a = &g->a; if (pre) b1(a, (u32)pre); b1(a, 0x0F); b1(a, (u32)op); b1(a, (u32)x << 3 | 5); rel(a, R_ABS, LOCAL(L_K)); b4(a, k);
}
static void to_single(Asm *a, int x) { sse_rr(a, 0xF2, F_CVT, x, x); sse_rr(a, 0xF3, F_CVT, x, x); }
static void fload(G *g, int d, int dbl, EA e) {
    Asm *a = &g->a; int t = temp(g), x = xdst(g, 0);
    if (dbl) { mov_rm(a, t, e); bswap(a, t); movd_xr(a, XT, t); mov_rm(a, t, plus(e, 4)); bswap(a, t); movd_xr(a, x, t); sse_rr(a, 0x66, 0x62, x, XT); }
    else { mov_rm(a, t, e); bswap(a, t); movd_xr(a, x, t); sse_rr(a, 0xF3, F_CVT, x, x); }
    let_go(g, t); xset(g, d, x);
}
static void fstore(G *g, int s, int dbl, EA e) {
    Asm *a = &g->a; int t = temp(g), x = g->fat[s];
    if (dbl && x < 0) { mov_rm(a, t, plus(fmem(s), 4)); bswap(a, t); mov_mr(a, e, t); mov_rm(a, t, fmem(s)); bswap(a, t); mov_mr(a, plus(e, 4), t); }
    else if (dbl) { sse_rr(a, 0x66, 0x70, XT, x); b1(a, 1); movd_rx(a, t, XT); bswap(a, t); mov_mr(a, e, t); movd_rx(a, t, x); bswap(a, t); mov_mr(a, plus(e, 4), t); }
    else { if (x >= 0) sse_rr(a, 0xF2, F_CVT, XT, x); else sse_rm(a, 0xF2, F_CVT, XT, fmem(s)); movd_rx(a, t, XT); bswap(a, t); mov_mr(a, e, t); }
    let_go(g, t);
}
static void fop(G *g, int op, int x, int f) { int y = g->fat[f]; if (y < 0 && fnext_use(g, f) < 80) y = X(g, f); if (y >= 0) sse_rr(&g->a, 0xF2, op, x, y); else sse_rm(&g->a, 0xF2, op, x, fmem(f)); }
static void fma_(G *g, u32 w, int op, int x5) {			/* a*c +- b with one rounding: a routine in front of the code; it uses every xmm register but the last */
    Asm *a = &g->a; int d = rD(w), y;
    for (int k = 0; k < NPEND; k++) if (g->p[k].on && g->p[k].kind == 2) { materialize(g, &g->p[k], g->lc[g->i]); punref(g, &g->p[k]); }
    vacate(g, EAX); fflush_(g, ~0u);
    movsd_rm(a, 0, fmem(rA(w))); movsd_rm(a, 1, fmem(rC(w))); movsd_rm(a, 2, fmem(rB(w)));
    if (x5 == 28 || x5 == 30) sse_k(g, 0x66, 0x57, 2, K_SIGN);
    call_sym(a, LOCAL(L_FMA));
    memset(g->fat, -1, sizeof g->fat); memset(g->xhold, 0, sizeof g->xhold); g->xpin = 1; y = 0;
    if (x5 >= 30) sse_k(g, 0x66, 0x57, y, K_SIGN);
    if (op == 59) to_single(a, y);
    xset(g, d, y);
}
static void fp(G *g, u32 w, int op) {
    Asm *a = &g->a; int d = rD(w), fa = rA(w), fb = rB(w), fc = rC(w), x5 = w >> 1 & 31, x; u32 xo = XO(w);
    if (op == 63 && (xo == 0 || xo == 32)) {
        if (g->lc[g->i] & FLD(d >> 2)) {
            Pend *p = new_pend(g, (u32)d >> 2, 2);
            p->a = g->fat[fa] < 0 && fnext_use(g, fa) > 20 ? (Opnd){ O_GUEST, 0, (u8)fa, 0 } : xhost(g, X(g, fa));
            p->b = g->fat[fb] < 0 && fnext_use(g, fb) > 20 ? (Opnd){ O_GUEST, 0, (u8)fb, 0 } : xhost(g, X(g, fb));
        }
        if (RC(w)) goto cr1; return;
    }
    switch (x5) {
    case 18: case 20: case 21: case 25: {
        int s2 = x5 == 25 ? fc : fb, o = x5 == 18 ? F_DIV : x5 == 20 ? F_SUB : x5 == 21 ? F_ADD : F_MUL;
        if (g->fat[s2] >= 0) g->xpin |= 1 << g->fat[s2];
        x = xtake(g, fa); if (fa == s2) sse_rr(a, 0xF2, o, x, x); else fop(g, o, x, s2);
        if (op == 59) to_single(a, x); xset(g, d, x); goto cr1; }
    case 28: case 29: case 30: case 31: fma_(g, w, op, x5); goto cr1;
    case 22: { x = xdst(g, 0); int y = g->fat[fb]; if (y >= 0) sse_rr(a, 0xF2, F_SQRT, x, y); else sse_rm(a, 0xF2, F_SQRT, x, fmem(fb)); if (op == 59) to_single(a, x); xset(g, d, x); goto cr1; }
    case 24: if (g->fat[fb] >= 0) g->xpin |= 1 << g->fat[fb];
        x = xdst(g, 0); sse_k(g, 0xF2, 0x10, x, K_ONE); fop(g, F_DIV, x, fb); to_single(a, x); xset(g, d, x); goto cr1;
    case 26: if (op == 63) { if (g->fat[fb] >= 0) sse_rr(a, 0xF2, F_SQRT, XT, g->fat[fb]); else sse_rm(a, 0xF2, F_SQRT, XT, fmem(fb));
        x = xdst(g, 0); sse_k(g, 0xF2, 0x10, x, K_ONE); sse_rr(a, 0xF2, F_DIV, x, XT); xset(g, d, x); goto cr1; } break;
    case 23: if (op == 63) {						/* fsel: a >= 0 ? c : b */
        int xa = X(g, fa), xc = X(g, fc), xb = X(g, fb); u32 l = newlabel(a); x = xalloc(g); movapd(a, x, xc);
        save_ca(g); sse_rr(a, 0x66, 0x57, XT, XT); ucomisd(a, xa, XT); jump(a, CC_AE, l); movapd(a, x, xb); place(a, l); xset(g, d, x); goto cr1; } break;
    }
    switch (xo) {
    case 12: x = xtake(g, fb); to_single(a, x); xset(g, d, x); break;
    case 14: case 15: {
        int s = X(g, fb), t = temp(g); u32 in = newlabel(a), back = newlabel(a);
        sse_rr(a, 0xF2, xo == 15 ? 0x2C : 0x2D, t, s); wrote(a, t); save_ca(g); alu_ri(a, CMP, t, 0x80000000u); jump(a, CC_E, in);
        GROW(g->cold, g->ncold, g->coldcap, Cold); g->cold[g->ncold++] = (Cold){ .kind = COLD_FCTIW, .in = in, .back = back, .x = (u32)t, .y = (u32)s };
        place(a, back); x = xdst(g, 0); movd_xr(a, x, t); sse_k(g, 0x66, 0x62, x, K_NAN); let_go(g, t); xset(g, d, x); break; }
    case 72: if (d == fb) break; { int y = X(g, fb); if (xcan_have(g, y)) { xhave(g, y); x = y; } else { x = xalloc(g); movapd(a, x, y); } xset(g, d, x); } break;
    case 40: x = xtake(g, fb); sse_k(g, 0x66, 0x57, x, K_SIGN); xset(g, d, x); break;
    case 136: x = xtake(g, fb); sse_k(g, 0x66, 0x56, x, K_SIGN); xset(g, d, x); break;
    case 264: x = xtake(g, fb); sse_k(g, 0x66, 0x54, x, K_ABS); xset(g, d, x); break;
    case 583: { int t = temp(g); x = xdst(g, 0); mov_rm(a, t, cpu(O_FPSCR)); movd_xr(a, x, t); sse_k(g, 0x66, 0x62, x, K_NAN); xset(g, d, x); break; }
    }
cr1: if (RC(w) && g->lc[g->i] & FLD(1)) { save_ca(g); alu_mi(a, AND, cpu(O_CR), ~FLD(1)); }
}

static void sp_check(G *g, int ea) {				/* stwu r1: a stack pointer outside the thread's stack is reported once */
    Asm *a = &g->a; int t = temp(g); u32 in = newlabel(a), back = newlabel(a);
    mov_rm(a, t, cpu(O_STACK_TOP)); alu_rr(a, SUB, t, ea); alu_rm(a, CMP, t, cpu(O_STACK_SIZE)); jump(a, CC_A, in); place(a, back);
    GROW(g->cold, g->ncold, g->coldcap, Cold); g->cold[g->ncold++] = (Cold){ .kind = COLD_SP, .in = in, .back = back, .x = (u32)ea, .y = g->f->pc[g->i] }; let_go(g, t);
}

static void plain(G *g, u32 w) {
    Asm *a = &g->a; int op = (int)(w >> 26), d = rD(w), ra = rA(w), h;
    switch (op) {
    case 19: if (XO(w) == 150) return;
        if (!XO(w)) {							/* mcrf */
            int fd = d >> 2, fs = ra >> 2; if (!(g->lc[g->i] & FLD(fd)) || fd == fs) return;
            mat_all(g, FLD(fs)); h = temp(g); mov_rm(a, h, cpu(O_CR)); if (fs < fd) shift_ri(a, SHR, h, 4 * (fd - fs)); else shift_ri(a, SHL, h, 4 * (fs - fd));
            alu_ri(a, AND, h, FLD(fd)); alu_mi(a, AND, cpu(O_CR), ~FLD(fd)); alu_mr(a, OR, cpu(O_CR), h); return;
        }
        crop(g, w); return;
    case 14: case 15: { u32 v = op == 14 ? (u32)SIMM(w) : UIMM(w) << 16; if (!ra) set_const(g, d, v); else add_imm(g, d, ra, v); return; }
    case 12: case 13: h = take(g, ra, ALLOC); alu_ri(a, ADD, h, (u32)SIMM(w)); a->cf = g->lca[g->i] ? 1 : 0; set(g, d, h); if (op == 13) result0(g, h); return;
    case 8: if (g->at[ra] >= 0) g->pin |= 1 << g->at[ra]; h = temp(g); mov_ri(a, h, (u32)SIMM(w)); op_with(g, SUB, h, ra); a->cf = g->lca[g->i] ? 2 : 0; set(g, d, h); return;
    case 7: { int s = R(g, ra); h = dst(g, d, ALLOC, 1u << s); imul_rri(a, h, s, SIMM(w)); set(g, d, h); return; }
    case 11: compare(g, w, 1, 1); return;
    case 10: compare(g, w, 0, 1); return;
    case 24: case 25: case 26: case 27: {
        u32 v = op & 1 ? UIMM(w) << 16 : UIMM(w); if (!v) { set_copy(g, ra, d); return; }
        if (is_known(g, d)) { set_const(g, ra, op < 26 ? g->cv[d] | v : g->cv[d] ^ v); return; }
        h = take(g, d, ALLOC); alu_ri(a, op < 26 ? OR : XOR, h, v); set(g, ra, h); return; }
    case 28: case 29: h = take(g, d, ALLOC); alu_ri(a, AND, h, op == 28 ? UIMM(w) : UIMM(w) << 16); set(g, ra, h); result0(g, h); return;
    case 20: case 21: case 23: rotate(g, w); return;
    case 32: case 34: case 40: case 42: { EA e = ea_d(g, w, 1); load(g, d, op == 32 ? S_32 : op == 34 ? S_8 : op == 40 ? S_16 : S_16S, e, regs_of(e)); return; }
    case 33: case 35: case 41: case 43: {
        EA e = ea_d(g, w, 0);
        if (d == ra) { load(g, d, op == 33 ? S_32 : op == 35 ? S_8 : op == 41 ? S_16 : S_16S, e, 0); h = temp(g); if (e.base >= 0) lea(a, h, e); else mov_ri(a, h, (u32)e.disp); set(g, ra, h); return; }
        load(g, d, op == 33 ? S_32 : op == 35 ? S_8 : op == 41 ? S_16 : S_16S, e, 0); update(g, w, e); return; }
    case 36: case 38: case 44: store(g, d, op == 36 ? S_32 : op == 38 ? S_8 : S_16, ea_d(g, w, 0)); return;
    case 37: case 39: case 45: {
        EA e = ea_d(g, w, 0);
        if (op == 37 && ra == 1 && d == 1) { int z = temp(g); lea(a, z, e); sp_check(g, z); store(g, 1, S_32, at(z, 0)); set(g, 1, z); return; }
        store(g, d, op == 37 ? S_32 : op == 39 ? S_8 : S_16, e); update(g, w, e); return; }
    case 46: {								/* lmw */
        EA e = ea_d(g, w, 0); int t = -1;
        for (int k = d; k < 32; k++, e.disp += 4) {
            unmap(g, k);
            if (g->lg[g->i] & G1(k) && next_use(g, k) < 12) { load(g, k, S_32, e, 0); let_go(g, g->at[k]); continue; }
            if (t < 0) t = temp(g);
            mov_rm(a, t, e); bswap(a, t); mov_mr(a, gmem(k), t);
        } return; }
    case 47: {								/* stmw */
        EA e = ea_d(g, w, 0); int t = -1;
        for (int k = d; k < 32; k++, e.disp += 4) {
            if (is_known(g, k)) { mov_mi(a, e, __builtin_bswap32(g->cv[k])); continue; }
            if (t < 0) t = temp(g);
            if (g->at[k] >= 0) mov_rr(a, t, g->at[k]); else mov_rm(a, t, gmem(k));
            bswap(a, t); mov_mr(a, e, t);
        } return; }
    case 48: case 50: fload(g, d, op == 50, ea_d(g, w, 0)); return;
    case 49: case 51: { EA e = ea_d(g, w, 0); fload(g, d, op == 51, e); update(g, w, e); return; }
    case 52: case 54: fstore(g, d, op == 54, ea_d(g, w, 0)); return;
    case 53: case 55: { EA e = ea_d(g, w, 0); fstore(g, d, op == 55, e); update(g, w, e); return; }
    case 59: case 63: fp(g, w, op); return;
    case 31: {
        u32 xo = XO(w);
        if (xo == 535 || xo == 599) { fload(g, d, xo == 599, ea_x(g, w)); return; }
        if (xo == 567 || xo == 631) { EA e = ea_x(g, w); fload(g, d, xo == 631, e); update(g, w, e); return; }
        if (xo == 663 || xo == 727) { fstore(g, d, xo == 727, ea_x(g, w)); return; }
        if (xo == 695 || xo == 759) { EA e = ea_x(g, w); fstore(g, d, xo == 759, e); update(g, w, e); return; }
        if (xo == 983) { EA e = ea_x(g, w); int t = temp(g); if (g->fat[d] >= 0) movd_rx(a, t, g->fat[d]); else mov_rm(a, t, fmem(d)); bswap(a, t); mov_mr(a, e, t); return; }
        op31(g, w); return; }
    }
    die(g, "an instruction nobody wrote down");
}
