/* gen.c: one PowerPC function -> i386 code. See gen.h; the pieces are x86.inc (writing instructions), decode.inc (what an instruction reads and
 * writes), cache.inc (registers), insn.inc (the instructions), and here: jumps, calls, returns, and the order of things.
 *
 * A generated function is called with ebp = CPU state + 128 and may use every other register: rt_call (runtime/rt_core.c) enters through
 * tx_enter, which sets that up. Its frame is 12 bytes: two arguments for helpers and the carry bit. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "gen.h"
#include "x86.inc"
#include "decode.inc"
#include "cache.inc"
#include "insn.inc"

const char *const rt_names[RT_NAMES] = {
    "_rt_call", "_rt_badret", "_rt_badjump", "_rt_illegal", "_rt_altivec", "_rt_trap", "_rt_sc", "_rt_fctiw", "_rt_jmpslot", "__setjmp", "_rt_do_longjmp", "_rt_sp_bad",
    "_rt_lwarx", "_rt_stwcx", "_rt_mftb", "_rt_set_fpscr", "_rt_dcbz", "_rt_lswi", "_rt_stswi", "_rt_same", "_rt_eh_frags", "_rt_eh_frag_list", "_rt_interp_op" };

void u32_add(U32s *a, u32 v) { GROW(a->v, a->n, a->cap, u32); a->v[a->n++] = v; }

#define COMMPAGE_LO 0xFFFF8000u
#define COMMPAGE_HI 0xFFFFF000u
#define HOSTCALL_BASE 0xFFFE0000u
#define PATCHED 2					/* Inf.spill: a .cpatch stands in front */
#define SPILLS 1
#define TO_RETURN (-2)				/* instead of an instruction's index: the function's return */

static s32 index_of(const Fn *f, u32 pc) {
    u32 lo = 0, hi = f->n; if (!f->n || pc < f->pc[0]) return -1;
    u32 guess = (pc - f->pc[0]) / 4; if (guess < f->n && f->pc[guess] == pc) return (s32)guess;
    while (lo < hi) { u32 m = (lo + hi) / 2; if (f->pc[m] < pc) lo = m + 1; else hi = m; }
    return lo < f->n && f->pc[lo] == pc ? (s32)lo : -1;
}
/* where a jump to t goes: inside this function, to another one, or nowhere known (translate.py edge()) */
static int edge(G *g, u32 t, s32 *ix) {
    *ix = index_of(g->f, t);
    if (*ix >= 0 && (g->region || t == g->f->entry[0] || !g->W->strong(g->W->ctx, t))) return E_GOTO;
    *ix = -1;
    if (g->W->known(g->W->ctx, t)) return E_TAIL;
    if ((t >= COMMPAGE_LO && t < COMMPAGE_HI) || t >= HOSTCALL_BASE) return E_RTCALL;
    return E_BADJUMP;
}
static inline u32 cr_out(G *g, u32 t) { return g->exact || !g->W->strong(g->W->ctx, t) ? ~0u : CR_SAVED; }	/* a guessed entry may be the middle of a routine: exact */
static inline int ca_out(G *g, u32 t) { return g->exact || !g->W->strong(g->W->ctx, t); }

/* ---- what is still needed after each instruction ---- */
static void grow_arrays(G *g, u32 n) {
    if (n <= g->cap) return;
    g->cap = n + n / 2 + 64;
#define A_(p) do { g->p = realloc(g->p, g->cap * sizeof *g->p); if (!g->p) { perror("gen"); exit(1); } } while (0)
    A_(w); A_(inf); A_(tix); A_(leader); A_(lca); A_(lg); A_(lf); A_(lc); A_(st);
}
static void prepare(G *g) {
    const Fn *f = g->f; u32 n = f->n; const World *W = g->W;
    memset(g->leader, 0, n); g->fpcc = 0;
    for (u32 k = 0; k < n; k++) {
        u32 pc = f->pc[k], w = g->w[k] = W->word(W->ctx, pc), to; Inf i = info(w); g->tix[k] = -1; g->st[k].valid = 0;
        u32 saved = g->exact ? ~0u : CR_SAVED;
        switch (i.kind) {
        case K_B: case K_BC: {
            u32 t = b_target(pc, w);
            if (w & 1) {
                if (t == pc + 4) { if (i.kind == K_BC && !(rD(w) & 16)) i.uc |= CRB(rA(w)); i.dg |= G1(LR); }
                else {
                    int always = i.kind == K_B || (rD(w) & 20) == 20;
                    i.ug = always ? ALLG & ~G1(LR) : ALLG; i.uf = ~0u; i.uc |= saved; i.spill = 1; i.dc = always ? ~saved : 0; i.ca = g->exact ? CA_USE | CA_DEF : always ? CA_DEF : 0; if (always) i.dg |= G1(LR);
                }
            } else if (edge(g, t, &g->tix[k]) == E_GOTO) g->leader[g->tix[k]] = 1;
            break; }
        case K_BCLR: case K_BCCTR:
            i.uc |= saved;
            if (w & 1) { i.ug = ALLG; i.uf = ~0u; i.spill = 1; i.dc = (rD(w) & 20) == 20 ? ~saved : 0; i.ca = g->exact ? CA_USE | CA_DEF : CA_DEF; }
            else { i.ug = ALLG; i.uf = ~0u; if (i.kind == K_BCCTR) { i.uc = ~0u; i.ca = CA_USE; } else i.ca = g->exact ? CA_USE : 0; i.spill = 1; }
            break;
        case K_SC: if (edge(g, pc + 8, &g->tix[k]) == E_GOTO) g->leader[g->tix[k]] = 1; break;
        case K_OP:
            if (w >> 26 == 31) { u32 xo = XO(w); if (xo == 20 || xo == 150 || xo == 371 || (xo == 339 && (spr_of(w) == 268 || spr_of(w) == 269))) { i.ug = ALLG; i.uf = ~0u; i.spill = SPILLS; } }
            if (w >> 26 == 63 && XO(w) == 583) g->fpcc = 1;
            break;
        }
        if (w >> 26 == 63 && XO(w) == 64) g->fpcc = 1;
        if (W->patch && W->patch(W->ctx, pc, &to)) { i.ug = ALLG; i.uf = i.uc = ~0u; i.spill |= PATCHED; i.ca |= CA_USE; }
        g->inf[k] = i;
    }
    for (u32 k = 0; k < f->ntab; k++) for (u32 j = 0; j < f->tab[k].n; j++) { s32 ix; if (edge(g, f->tabv[f->tab[k].first + j], &ix) == E_GOTO) g->leader[ix] = 1; }
    for (u32 k = 0; k < f->ne; k++) { s32 ix = index_of(f, f->entry[k]); if (ix < 0) { fprintf(stderr, "gen: entry %08x has no code\n", f->entry[k]); exit(1); } g->leader[ix] = 1; }
}
static inline int falls_inside(G *g, u32 k) { u32 nx = g->f->pc[k] + 4; return k + 1 < g->n && g->f->pc[k + 1] == nx && (g->region || nx == g->f->entry[0] || !g->W->strong(g->W->ctx, nx)); }
static const struct tx_table *table_at(G *g, u32 pc) {
    u32 lo = 0, hi = g->f->ntab; while (lo < hi) { u32 m = (lo + hi) / 2; if (g->f->tab[m].at < pc) lo = m + 1; else hi = m; }
    return lo < g->f->ntab && g->f->tab[lo].at == pc ? &g->f->tab[lo] : NULL;
}
static void liveness(G *g) {
    u32 n = g->n; const Fn *f = g->f;
    memset(g->lg, 0, n * sizeof *g->lg); memset(g->lf, 0, n * 4); memset(g->lc, 0, n * 4); memset(g->lca, 0, n);
    for (int again = 1, round = 0; again; round++) {
        again = 0;
        for (u32 k = n; k-- > 0;) {
            u32 w = g->w[k], pc = f->pc[k]; int kind = g->inf[k].kind, fall = 1; u64 G_ = 0; u32 F_ = 0, C_ = 0; int ca = 0;
#define FROM(ix) do { u32 q_ = (u32)(ix); G_ |= live_in(g, q_); F_ |= flive_in(g, q_); C_ |= clive_in(g, q_); ca |= calive_in(g, q_); } while (0)
#define LEAVES(t) do { G_ = ALLG; F_ = ~0u; C_ |= cr_out(g, t); ca |= ca_out(g, t); } while (0)
            if ((kind == K_B || kind == K_BC) && !(w & 1)) { u32 t = b_target(pc, w); if (g->tix[k] >= 0) FROM(g->tix[k]); else LEAVES(t); if (kind == K_B || (rD(w) & 20) == 20) fall = 0; }
            else if (kind == K_BCLR && !(w & 1)) fall = (rD(w) & 20) != 20;
            else if (kind == K_BCCTR && !(w & 1)) {
                fall = (rD(w) & 20) != 20; const struct tx_table *t = table_at(g, pc);
                if (t) for (u32 j = 0; j < t->n; j++) { s32 ix; u32 to = f->tabv[t->first + j]; if (edge(g, to, &ix) == E_GOTO) FROM(ix); else LEAVES(to); }
                if (g->region) for (u32 j = 0; j < f->ne; j++) FROM(index_of(f, f->entry[j]));
            } else if (kind == K_BAD) fall = 0;
            else if (kind == K_TRAP && is_trap_always(w)) fall = 0;
            else if (kind == K_SC) { if (g->tix[k] >= 0) FROM(g->tix[k]); else LEAVES(pc + 8); }
            if (fall) { if (falls_inside(g, k)) FROM(k + 1); else LEAVES(pc + 4); }
            if (g->inf[k].spill & PATCHED && 0) G_ = ALLG;
            if (G_ != g->lg[k] || F_ != g->lf[k] || C_ != g->lc[k] || ca != g->lca[k]) { again = 1; g->lg[k] = G_; g->lf[k] = F_; g->lc[k] = C_; g->lca[k] = (u8)ca; }
        }
        if (round > 200) die(g, "liveness does not settle");
    }
}

/* ---- labels: what is in registers there ---- */
static int wanted(G *g, u32 L, int r, int f) {			/* is it read soon after label L? */
    u32 e = L + 16 < g->n ? L + 16 : g->n;
    for (u32 k = L; k < e; k++) {
        const Inf *i = &g->inf[k]; if (k > L && !falls_inside(g, k - 1)) return 0;
        if (f ? i->uf >> r & 1 : !!(i->ug & G1(r))) return !i->spill; if (f ? i->df >> r & 1 : !!(i->dg & G1(r))) return 0; if (i->spill) return 0;
        if (k > L && ((i->kind == K_B && !(g->w[k] & 1)))) return 0;
    }
    return 0;
}
/* the last jump back to L if nothing between makes a call: the end of a loop worth keeping values in registers for */
static u32 loop_end(G *g, u32 L) {
    u32 last = 0; for (u32 k = L; k < g->n && k < L + 80; k++) { if (g->inf[k].spill) break; if (g->tix[k] == (s32)L) last = k; }
    return last;
}
static void record(G *g, u32 L, int fallthrough) {
    LState *s = &g->st[L]; memset(s, -1, sizeof *s); s->valid = 1;
    u64 in = live_in(g, L); u32 fin = flive_in(g, L); int k = 0;
#ifdef TL_PENTIUM3
    fin = 0;
#endif
    u32 e = loop_end(g, L);
    if (e && fallthrough) {					/* a loop that is entered from above: the registers it uses most, wherever they are now */
        int uses[NG] = { 0 }, fu[32] = { 0 };
        for (u32 q = L; q <= e; q++) { for (u64 m = g->inf[q].ug & in; m; m &= m - 1) uses[__builtin_ctzll(m)]++; for (u32 m = g->inf[q].uf & fin; m; m &= m - 1) fu[__builtin_ctz(m)]++; }
        u32 busy = 0; int got[4], ng = 0;
        for (; ng < 4; ng++) { int b = -1; for (int r = 0; r < NG; r++) if (uses[r] && (b < 0 || uses[r] > uses[b])) b = r; if (b < 0) break; uses[b] = 0; got[ng] = b; if (g->at[b] >= 0 && s->g[g->at[b]] < 0) { s->g[g->at[b]] = (int8_t)b; busy |= 1u << g->at[b]; got[ng] = -1; } }
        for (k = 0; k < ng; k++) if (got[k] >= 0) for (int q = 5; q >= 0; q--) if (!(busy >> order[q] & 1)) { busy |= 1u << order[q]; s->g[order[q]] = (int8_t)got[k]; break; }
        busy = 0; ng = 0; int fgot[5];
        for (; ng < 5; ng++) { int b = -1; for (int r = 0; r < 32; r++) if (fu[r] && (b < 0 || fu[r] > fu[b])) b = r; if (b < 0) break; fu[b] = 0; fgot[ng] = b; if (g->fat[b] >= 0 && s->f[g->fat[b]] < 0) { s->f[g->fat[b]] = (int8_t)b; busy |= 1u << g->fat[b]; fgot[ng] = -1; } }
        for (k = 0; k < ng; k++) if (fgot[k] >= 0) for (int q = 6; q >= 0; q--) if (!(busy >> q & 1)) { busy |= 1u << q; s->f[q] = (int8_t)fgot[k]; break; }
        return;
    }
    if (e) return;							/* a loop first reached by a jump: nothing in registers */
    for (int h = 0; h < 8; h++) for (u64 m = g->hold[h] & in; m; m &= m - 1) { int r = __builtin_ctzll(m); if (k < 4 && wanted(g, L, r, 0)) { s->g[h] = (int8_t)r; k++; break; } }
    for (int x = 0; x < 7; x++) for (u32 m = g->xhold[x] & fin; m; m &= m - 1) { int f = __builtin_ctz(m); if (wanted(g, L, f, 1)) { s->f[x] = (int8_t)f; break; } }
}
static void now(G *g, LState *s) {					/* where things are at this moment */
    memset(s, -1, sizeof *s); s->valid = 1; for (int h = 0; h < 8; h++) { if (g->hold[h]) s->g[h] = (int8_t)__builtin_ctzll(g->hold[h]); if (g->xhold[h]) s->f[h] = (int8_t)__builtin_ctz(g->xhold[h]); }
}
static int fits(G *g, u32 L) {
    const LState *s = &g->st[L];
    for (int h = 0; h < 8; h++) { if (s->g[h] >= 0 && g->at[s->g[h]] != h) return 0; if (s->f[h] >= 0 && g->fat[s->f[h]] != h) return 0; }
    return 1;
}
/* bring the registers from the arrangement "at / fat" into that of label L; every value is in the CPU state as well. Only moves: the flags stay */
static void conform(G *g, u32 L, const int8_t *gat, const int8_t *xat) {
    Asm *a = &g->a; const LState *s = &g->st[L]; int8_t from[8], xf[8];
    for (int h = 0; h < 8; h++) { from[h] = s->g[h] >= 0 ? (gat ? gat[s->g[h]] : -1) : -2; xf[h] = s->f[h] >= 0 ? (xat ? xat[s->f[h]] : -1) : -2; }	/* -2: nothing to do, -1: from the CPU state */
    for (int h = 0; h < 8; h++) { if (from[h] == h) from[h] = -2; if (xf[h] == h) xf[h] = -2; }
    for (int more = 1; more;) {
        more = 0;
        for (int h = 0; h < 8; h++) if (from[h] >= 0) { int used = 0; for (int q = 0; q < 8; q++) used |= q != h && from[q] == h; if (!used) { mov_rr(a, h, from[h]); from[h] = -2; more = 1; } }
        for (int h = 0; h < 8; h++) if (xf[h] >= 0) { int used = 0; for (int q = 0; q < 8; q++) used |= q != h && xf[q] == h; if (!used) { movapd(a, h, xf[h]); xf[h] = -2; more = 1; } }
    }
    for (int h = 0; h < 8; h++) {						/* what is left goes round in circles, or is in the CPU state: load it from there */
        if (from[h] >= -1) { mov_rm(a, h, gmem(s->g[h])); } if (xf[h] >= -1) movsd_rm(a, h, fmem(s->f[h]));
    }
}
static void start_at(G *g, u32 L) {
    const LState *s = &g->st[L]; drop_all(g); if (!s->valid) return;
    for (int h = 0; h < 8; h++) { if (s->g[h] >= 0) { g->at[s->g[h]] = (int8_t)h; g->hold[h] = G1(s->g[h]); } if (s->f[h] >= 0) { g->fat[s->f[h]] = (int8_t)h; g->xhold[h] = F1(s->f[h]); } }
}

/* ---- leaving a stretch of code ---- */
static void cold(G *g, Cold c) { GROW(g->cold, g->ncold, g->coldcap, Cold); g->cold[g->ncold++] = c; }
static void sync(G *g, u64 G_, u32 F_, u32 C_, int ca) { mat_all(g, C_); if (ca) save_ca(g); flush(g, G_); fflush_(g, F_); }	/* all of it back in the CPU state (ca: the function's own byte) */
static void leave(G *g) { alu_ri(&g->a, ADD, ESP, 12); b1(&g->a, 0xC3); }
static void put_arg(G *g, int k, u32 v) { mov_mi(&g->a, slot(4 * k), v); }
static void go_edge(G *g, u32 t) {					/* everything is in the CPU state: jump to another function */
    s32 ix; int e = edge(g, t, &ix);
    if (e == E_TAIL) { alu_ri(&g->a, ADD, ESP, 12); jmp_sym(&g->a, t | SK_FN); return; }
    put_arg(g, 0, t); if (e == E_BADJUMP) put_arg(g, 1, g->f->entry[0]);
    call_sym(&g->a, SYM(e == E_BADJUMP ? RT_BADJUMP : RT_CALL)); leave(g);
}
static int ca_known(G *g) { (void)g; return 1; }
/* before a jump to t: whatever is needed there back into the CPU state */
static void sync_for(G *g, u32 t, s32 ix) {
    if (ix >= 0) sync(g, live_in(g, (u32)ix), flive_in(g, (u32)ix), clive_in(g, (u32)ix), calive_in(g, (u32)ix));
    else { int ca = ca_out(g, t) && ca_known(g); sync(g, ALLG, ~0u, cr_out(g, t), ca); if (ca) { u8 k = g->pin; int h = temp(g); ca_to_xer(g, h); g->pin = k; } }
}
/* the jump itself; cc: a condition, or always */
static void go(G *g, int cc, u32 t, s32 ix) {
    Asm *a = &g->a;
    if (ix == TO_RETURN) { jump(a, cc, g->ret_lab); return; }
    if (ix < 0) { if (cc == CC_JMP) { go_edge(g, t); return; } u32 in = newlabel(a); jump(a, cc, in); cold(g, (Cold){ .kind = COLD_EDGE, .in = in, .x = t }); return; }
    if (!g->st[ix].valid) record(g, (u32)ix, 0);
    if (fits(g, (u32)ix)) { jump(a, cc, (u32)ix); return; }
    if (cc == CC_JMP) { conform(g, (u32)ix, g->at, g->fat); jump(a, CC_JMP, (u32)ix); return; }
    u32 in = newlabel(a); Cold c = { .kind = COLD_CONFORM, .in = in, .x = (u32)ix }; now(g, &c.from); jump(a, cc, in);
    /* registers that hold several guest registers: remember the one the label wants */
    for (int h = 0; h < 8; h++) { int r = g->st[ix].g[h]; if (r >= 0 && g->at[r] >= 0) c.from.g[g->at[r]] = (int8_t)r; int f = g->st[ix].f[h]; if (f >= 0 && g->fat[f] >= 0) c.from.f[g->fat[f]] = (int8_t)f; }
    cold(g, c);
}
/* a loop's jump back: arrange the registers before the compare, so that it can go straight to the top */
static void arrange(G *g, u32 L) {
    const LState *s = &g->st[L]; if (!s->valid) return;
    for (int round = 0; round < 2; round++) for (int h = 0; h < 8; h++) {
        int r = s->g[h];
        if (r >= 0 && g->at[r] != h && !g->ref[h] && !(g->dirty & g->hold[h])) {
            int other = 0; for (int q = 0; q < 8; q++) if (s->g[q] >= 0 && q != h && g->hold[h] & G1(s->g[q])) other = 1;	/* something else the label wants is still in there */
            if (other && round == 0) continue; if (other) continue;
            int from = g->at[r]; for (u64 m = g->hold[h]; m; m &= m - 1) { int x = __builtin_ctzll(m); g->at[x] = -1; } g->hold[h] = 0;
            if (from >= 0) { mov_rr(&g->a, h, from); g->hold[from] &= ~G1(r); } else mov_rm(&g->a, h, gmem(r));
            g->at[r] = (int8_t)h; g->hold[h] = G1(r);
        }
        int f = s->f[h];
        if (f >= 0 && g->fat[f] != h && !g->xref[h] && !(g->fdirty & g->xhold[h])) {
            int other = 0; for (int q = 0; q < 8; q++) if (s->f[q] >= 0 && q != h && g->xhold[h] & F1(s->f[q])) other = 1;
            if (other) continue;
            int from = g->fat[f]; for (u32 m = g->xhold[h]; m; m &= m - 1) g->fat[__builtin_ctz(m)] = -1; g->xhold[h] = 0;
            if (from >= 0) { movapd(&g->a, h, from); g->xhold[from] &= ~F1(f); } else movsd_rm(&g->a, h, fmem(f));
            g->fat[f] = (int8_t)h; g->xhold[h] = F1(f);
        }
    }
}

/* the condition of a bc on bit bi (want: 1 set, 0 clear) as a jump to t; everything needed there is in place */
static void branch_on(G *g, u32 bi, int want, u32 t, s32 ix) {
    Asm *a = &g->a; Pend *p = pend_of(g, bi >> 2); int b = bi & 3;
    if (p && b == 3 && p->kind < 2) p = NULL;			/* summary overflow: from the CPU state (materialized by the caller) */
    if (!p) { test_m8i(a, cpu(O_CR + 3 - bi / 8), 0x80u >> (bi & 7)); go(g, want ? CC_NE : CC_E, t, ix); return; }
    if (p->kind < 2) {
        static const u8 cs[3] = { CC_L, CC_G, CC_E }, cu[3] = { CC_B, CC_A, CC_E }; int cc = p->kind ? cu[b] : cs[b];
        if (b == 2 && p->eqmod) cc = p->kind ? (p->eqmod == 1 ? CC_AE : CC_BE) : (p->eqmod == 1 ? CC_GE : CC_LE);
        emit_cmp(g, p, 0); go(g, want ? cc : cc ^ 1, t, ix); return;
    }
    if (b == 0) { emit_cmp(g, p, 1); go(g, want ? CC_A : CC_BE, t, ix); return; }
    if (b == 1) { emit_cmp(g, p, 0); go(g, want ? CC_A : CC_BE, t, ix); return; }
    if (b == 3) { emit_cmp(g, p, 0); go(g, want ? CC_P : CC_NP, t, ix); return; }
    if (p->eqmod) { emit_cmp(g, p, p->eqmod == 2); go(g, want ? CC_AE : CC_B, t, ix); return; }
    emit_cmp(g, p, 0);
    if (want) { u32 l = newlabel(a); jump(a, CC_P, l); go(g, CC_E, t, ix); place(a, l); } else { go(g, CC_P, t, ix); go(g, CC_NE, t, ix); }
}

/* ---- calls ---- */
static void check_return(G *g, u32 ret) {				/* the callee came back somewhere else: an exception or longjmp */
    Asm *a = &g->a; u32 in = newlabel(a), back = newlabel(a);
    alu_mi(a, CMP, cpu(O_RET), ret); jump(a, CC_NE, in); place(a, back); cold(g, (Cold){ .kind = COLD_BADRET, .in = in, .back = back, .x = ret });
}
static int outside_jmp(G *g) { return !g->W->near_jmp(g->W->ctx, g->f->entry[0]); }
static void call_known(G *g, u32 tgt) { if (g->W->known(g->W->ctx, tgt)) call_sym(&g->a, tgt | SK_FN); else { put_arg(g, 0, tgt); call_sym(&g->a, SYM(RT_CALL)); } }
static void call_to(G *g, u32 t, u32 ret) {				/* everything is in the CPU state */
    Asm *a = &g->a; const World *W = g->W; u32 tgt = W->stub(W->ctx, t); if (!W->known(W->ctx, tgt) && W->known(W->ctx, t)) tgt = t;
    int j = outside_jmp(g) ? W->jmpkind(W->ctx, tgt) : 0;
    if (j == 1) {
        u32 twice = newlabel(a), on = newlabel(a);
        mov_rm(a, EAX, gmem(3)); mov_mr(a, slot(0), EAX); call_sym(a, SYM(RT_JMPSLOT)); mov_mr(a, slot(0), EAX); call_sym(a, SYM(RT_SETJMP)); test_rr(a, EAX, EAX); jump(a, CC_NE, twice);
        call_known(g, tgt); check_return(g, ret); jump(a, CC_JMP, on); place(a, twice); mov_mi(a, cpu(O_RET), ret); place(a, on);
    } else if (j == 2) {
        mov_rm(a, EBX, gmem(3)); mov_mr(a, slot(4), EBX); call_known(g, tgt); mov_rm(a, EAX, slot(4)); mov_mr(a, slot(0), EAX); call_sym(a, SYM(RT_DOLONGJMP));
    } else { call_known(g, tgt); check_return(g, ret); }
}
static void full_sync(G *g, u32 cr) {					/* before a call */
    u32 at_ = g->i; mat_all(g, cr & (g->inf[at_].uc | (g->lc[at_] & ~g->inf[at_].dc)));
    if (g->a.cf && (g->lca[at_] || g->inf[at_].ca & CA_USE)) save_ca(g);
    flush(g, ALLG); fflush_(g, ~0u);
}
static void after_call(G *g) { drop_all(g); }

/* ---- one instruction; returns 0 when nothing can follow it ---- */
static int step(G *g) {
    Asm *a = &g->a; u32 k = g->i, w = g->w[k], pc = g->f->pc[k]; Inf *inf = &g->inf[k];
    g->pin = 0; g->xpin = 0;
    { /* what nobody needs any more */
        u64 live = live_in(g, k), m = g->dirty | g->known; for (int h = 0; h < 8; h++) m |= g->hold[h]; for (m &= ~live; m; m &= m - 1) unmap(g, __builtin_ctzll(m));
        u32 fl = flive_in(g, k), x = g->fdirty; for (int h = 0; h < 8; h++) x |= g->xhold[h]; for (x &= ~fl; x; x &= x - 1) funmap(g, __builtin_ctz(x));
        u32 cl = clive_in(g, k); for (int q = 0; q < NPEND; q++) if (g->p[q].on && !(cl & FLD(g->p[q].field))) punref(g, &g->p[q]);
    }
    if (a->cf && !(inf->ca & CA_USE)) { if (calive_in(g, k)) save_ca(g); else a->cf = 0; }
    if (inf->spill & PATCHED) {
        u32 to = 0; int kind = g->W->patch(g->W->ctx, pc, &to);
        sync(g, ALLG, ~0u, ~0u, 1); ca_to_xer(g, temp(g)); call_sym(a, pc | SK_PATCH);
        if (kind == 2) { s32 ix; edge(g, to, &ix); test_rr(a, EAX, EAX); drop_all(g); if (ix >= 0 && calive_in(g, (u32)ix)) { u32 l = newlabel(a); jump(a, CC_E, l); ca_from_xer(g); go(g, CC_JMP, to, ix); place(a, l); } else go(g, CC_NE, to, ix); }
        if (kind == 3) { u32 l = newlabel(a); test_rr(a, EAX, EAX); jump(a, CC_E, l); leave(g); place(a, l); }	/* (it has set C.ret) */
        drop_all(g); if (calive_in(g, k)) ca_from_xer(g);
    }
    switch (inf->kind) {
    case K_OP: {
        u32 op = w >> 26, xo = XO(w);
        if (inf->spill & SPILLS) {						/* lwarx, stwcx., the clock: helpers of the runtime */
            mat_all(g, g->lc[k] & ~inf->dc); drop_pend(g, ~0u); flush(g, ALLG); fflush_(g, ~0u); save_ca(g);
            if (xo == 20) { EA e = ea_x(g, w); int t = temp(g); lea(a, t, e); mov_mr(a, slot(0), t); call_sym(a, SYM(RT_LWARX)); drop_all(g); set(g, rD(w), EAX); }
            else if (xo == 150) {
                EA e = ea_x(g, w); int s = R(g, rD(w)), t = temp(g); mov_mr(a, slot(4), s); lea(a, t, e); mov_mr(a, slot(0), t); call_sym(a, SYM(RT_STWCX)); drop_all(g);
                if (g->lc[k] & FLD(0)) {
                    test_rr(a, EAX, EAX); setcc_r(a, CC_NE, EAX); movx_rr(a, 0xB6, EAX, EAX); shift_ri(a, SHL, EAX, 29);
                    mov_rm(a, ECX, cpu(O_XER)); alu_ri(a, AND, ECX, 0x80000000u); shift_ri(a, SHR, ECX, 3); alu_rr(a, OR, EAX, ECX);
                    alu_mi(a, AND, cpu(O_CR), ~FLD(0)); alu_mr(a, OR, cpu(O_CR), EAX);
                }
            } else { put_arg(g, 0, xo == 371 ? 0 + (spr_of(w) == 269) : spr_of(w) == 269); call_sym(a, SYM(RT_MFTB)); drop_all(g); set(g, rD(w), EAX); }
            return 1;
        }
        /* fields of the condition register it sets: a compare waiting for the same one is forgotten; the third compare in a row makes the oldest be written down */
        if (inf->dc && !(op == 19 && xo && xo != 150)) for (int q = 0; q < NPEND; q++) if (g->p[q].on && (inf->dc & FLD(g->p[q].field)) == FLD(g->p[q].field) && !(op == 19 && FLD(g->p[q].field) & inf->uc)) punref(g, &g->p[q]);
        int cmps = (op == 10 || op == 11 || op == 13 || op == 28 || op == 29 || (op == 63 && (xo == 0 || xo == 32)) || (op == 31 && inf->dc && xo != 144) || ((op == 20 || op == 21 || op == 23) && RC(w)));
        if (cmps && g->lc[k] & inf->dc && g->p[0].on && g->p[1].on) { materialize(g, &g->p[0], g->lc[k]); punref(g, &g->p[0]); g->pin = g->xpin = 0; }
        before_defs(g, inf->dg, inf->df); g->pin = g->xpin = 0;
        plain(g, w); return 1; }
    case K_B: {
        u32 t = b_target(pc, w);
        if (w & 1) {
            if (t == pc + 4) { set_const(g, LR, t); return 1; }
            set_const(g, LR, pc + 4); full_sync(g, ~0u); call_to(g, t, pc + 4); after_call(g); return 1;
        }
        s32 ix = g->tix[k]; sync_for(g, t, ix); go(g, CC_JMP, t, ix); return 0; }
    case K_BC: {
        u32 t = b_target(pc, w), bo = rD(w), bi = rA(w); s32 ix = g->tix[k]; int ctr = !(bo & 4), cond = !(bo & 16);
        if (w & 1) {
            if (t == pc + 4) { if (ctr) { int h = take(g, CTR, ALLOC); lea(a, h, at(h, -1)); set(g, CTR, h); } set_const(g, LR, t); return 1; }
            full_sync(g, ~0u); u32 skip = newlabel(a);
            if (cond) mat_all(g, CRB(bi));
            mov_mi(a, gmem(LR), pc + 4);
            if (ctr) { dec_m(a, gmem(CTR)); jump(a, bo & 2 ? CC_NE : CC_E, skip); }
            if (cond) { test_m8i(a, cpu(O_CR + 3 - bi / 8), 0x80u >> (bi & 7)); jump(a, bo >> 3 & 1 ? CC_E : CC_NE, skip); }
            call_to(g, t, pc + 4); place(a, skip); after_call(g); return 1;
        }
        int back = ix >= 0 && (u32)ix <= k;
        if (cond && ctr) mat_all(g, CRB(bi)); else if (cond && (bi & 3) == 3) mat_all(g, CRB(bi));
        sync_for(g, t, ix);
        if (ctr) {
            int alive = !!((ix >= 0 ? live_in(g, (u32)ix) : ALLG) & G1(CTR)) || g->lg[k] & G1(CTR); (void)alive;
            if (g->at[CTR] >= 0 || is_known(g, CTR)) { g->pin = 0; int h = take(g, CTR, ALLOC); inc_dec(a, 1, h); set(g, CTR, h); flush1(g, CTR); g->dirty &= ~G1(CTR); }
            else dec_m(a, gmem(CTR));
            if (cond) {
                u32 skip = newlabel(a); jump(a, bo & 2 ? CC_NE : CC_E, skip);
                test_m8i(a, cpu(O_CR + 3 - bi / 8), 0x80u >> (bi & 7)); go(g, bo >> 3 & 1 ? CC_NE : CC_E, t, ix); place(a, skip); return 1;
            }
            if (back) arrange(g, (u32)ix);
            go(g, bo & 2 ? CC_E : CC_NE, t, ix); return 1;
        }
        if (!cond) { go(g, CC_JMP, t, ix); return 0; }
        if (back) arrange(g, (u32)ix);
        g->pin = g->xpin = 0; branch_on(g, bi, bo >> 3 & 1, t, ix); return 1; }
    case K_BCLR: case K_BCCTR: {
        u32 bo = rD(w), bi = rA(w), skip = 0; int ctr = !(bo & 4), cond = !(bo & 16), viaCTR = inf->kind == K_BCCTR;
        if (w & 1) {
            int h = R(g, viaCTR ? CTR : LR); mov_mr(a, slot(0), h);
            if (ctr || cond) {
                full_sync(g, ~0u); skip = newlabel(a); if (cond) mat_all(g, CRB(bi));
                if (ctr) { dec_m(a, gmem(CTR)); jump(a, bo & 2 ? CC_NE : CC_E, skip); }
                if (cond) { test_m8i(a, cpu(O_CR + 3 - bi / 8), 0x80u >> (bi & 7)); jump(a, bo >> 3 & 1 ? CC_E : CC_NE, skip); }
                mov_mi(a, gmem(LR), pc + 4);
            } else { set_const(g, LR, pc + 4); full_sync(g, ~0u); }
            call_sym(a, SYM(RT_CALL)); check_return(g, pc + 4); if (skip) place(a, skip); after_call(g); return 1;
        }
        if (!viaCTR) {
            if (ctr || cond) {
                if (ctr || (bi & 3) == 3) mat_all(g, CRB(bi));
                sync(g, ALLG, ~0u, g->exact ? ~0u : CR_SAVED, 0); if (g->exact) { ca_to_xer(g, temp(g)); }
                if (g->ret_lab == ~0u) g->ret_lab = newlabel(a);
                if (ctr) {
                    if (g->at[CTR] >= 0) { have(g, g->at[CTR]); } g->known &= ~G1(CTR); skip = newlabel(a); dec_m(a, gmem(CTR));
                    if (!cond) { jump(a, bo & 2 ? CC_E : CC_NE, g->ret_lab); return 1; }
                    jump(a, bo & 2 ? CC_NE : CC_E, skip); test_m8i(a, cpu(O_CR + 3 - bi / 8), 0x80u >> (bi & 7)); jump(a, bo >> 3 & 1 ? CC_NE : CC_E, g->ret_lab); place(a, skip); return 1;
                }
                g->pin = g->xpin = 0; branch_on(g, bi, bo >> 3 & 1, 0, TO_RETURN); return 1;
            }
            sync(g, ALLG, ~0u, g->exact ? ~0u : CR_SAVED, 0); if (g->exact) ca_to_xer(g, temp(g));
            if (g->ret_lab != ~0u && a->lab[g->ret_lab] != ~0u && g->at[LR] < 0) { jump(a, CC_JMP, g->ret_lab); return 0; }
            int h = R(g, LR); mov_mr(a, cpu(O_RET), h); leave(g); return 0;
        }
        /* a computed jump */
        const struct tx_table *tab = table_at(g, pc);
        if (ctr || cond) { mat_all(g, ~0u); sync(g, ALLG, ~0u, ~0u, 1); ca_to_xer(g, temp(g)); skip = newlabel(a);
            if (cond) { test_m8i(a, cpu(O_CR + 3 - bi / 8), 0x80u >> (bi & 7)); jump(a, bo >> 3 & 1 ? CC_E : CC_NE, skip); }
            mov_rm(a, EAX, gmem(CTR)); mov_mr(a, slot(0), EAX); call_sym(a, SYM(RT_CALL)); leave(g); place(a, skip); after_call(g); if (g->lca[k]) ca_from_xer(g); return 1; }
        if (tab) {
            int h = R(g, CTR); u8 keep = g->pin; mat_all(g, g->lc[k]); g->pin = keep; save_ca(g); flush(g, ALLG); fflush_(g, ~0u);
            /* which one is it: halve the list until one is left */
            struct { u32 lo, hi, lab; } todo[40]; int n = 0; todo[n].lo = 0; todo[n].hi = tab->n; todo[n++].lab = ~0u; u32 none = newlabel(a);
            const u32 *v = g->f->tabv + tab->first;
            while (n) {
                u32 lo = todo[n - 1].lo, hi = todo[n - 1].hi, l = todo[n - 1].lab; n--; if (l != ~0u) place(a, l);
                while (lo < hi) {
                    u32 m = (lo + hi) / 2; s32 ix; edge(g, v[m], &ix); alu_ri(a, CMP, h, v[m]);
                    if (ix >= 0 && !g->st[ix].valid) { memset(&g->st[ix], -1, sizeof(LState)); g->st[ix].valid = 1; }	/* with nothing in registers */
                    go(g, CC_E, v[m], ix); if (hi - lo == 1) { lo = hi; break; }
                    if (m == lo) { lo = m + 1; continue; }
                    if (m + 1 < hi) { u32 up = newlabel(a); jump(a, CC_A, up); todo[n].lo = m + 1; todo[n].hi = hi; todo[n++].lab = up; }
                    hi = m;
                }
                jump(a, CC_JMP, none);
            }
            place(a, none); mov_mr(a, slot(0), h); put_arg(g, 1, g->f->entry[0]); call_sym(a, SYM(RT_BADJUMP)); leave(g); return 0;
        }
        { int h = R(g, CTR); mov_mr(a, slot(0), h); g->pin = 0; }
        mat_all(g, ~0u); save_ca(g); flush(g, ALLG); fflush_(g, ~0u); ca_to_xer(g, temp(g));
        if (g->region) { put_arg(g, 1, g->f->entry[0]); call_sym(a, SYM(RT_SAME)); jump(a, CC_JMP, g->n); }	/* one of its own entries? stay in the function (selfjump.py) */
        else { call_sym(a, SYM(RT_CALL)); leave(g); }
        return 0; }
    case K_SC: {
        s32 ix = g->tix[k]; sync(g, ALLG, ~0u, ~0u, 1); int ca = ix >= 0 ? calive_in(g, (u32)ix) : 0; (void)ca;
        put_arg(g, 0, pc); call_sym(a, SYM(RT_SC)); drop_all(g); test_rr(a, EAX, EAX); go(g, CC_NE, pc + 8, ix); return 1; }
    case K_TRAP: {
        sync(g, ALLG, ~0u, ~0u, 1); u32 to = rD(w), in = newlabel(a), back = newlabel(a);
        if (to == 31) { put_arg(g, 0, pc); call_sym(a, SYM(RT_TRAP)); leave(g); return 0; }
        if (to) {
            Pend t = { .on = 1 }; int x = R(g, rA(w)); if (w >> 26 == 3) alu_ri(a, CMP, x, (u32)SIMM(w)); else alu_rr(a, CMP, x, R(g, rB(w))); (void)t;
            if (to & 16) jump(a, CC_L, in); if (to & 8) jump(a, CC_G, in); if (to & 4) jump(a, CC_E, in); if (to & 2) jump(a, CC_B, in); if (to & 1) jump(a, CC_A, in);
            cold(g, (Cold){ .kind = COLD_TRAP, .in = in, .back = back, .x = pc });
        }
        place(a, back); drop_all(g); return 1; }
    case K_BAD: sync(g, ALLG, ~0u, ~0u, 1); ca_to_xer(g, temp(g)); put_arg(g, 0, pc); put_arg(g, 1, w); call_sym(a, SYM(RT_ILLEGAL)); leave(g); return 0;
    case K_INTERP: sync(g, ALLG, ~0u, ~0u, 1); ca_to_xer(g, temp(g)); put_arg(g, 0, pc); put_arg(g, 1, w); call_sym(a, SYM(RT_INTERP)); drop_all(g); if (g->lca[k]) ca_from_xer(g); return 1;
    }
    die(g, "kind"); return 0;
}

/* ---- what is rarely run, behind the function ---- */
static void write_cold(G *g) {
    Asm *a = &g->a;
    for (u32 q = 0; q < g->ncold; q++) {
        Cold c = g->cold[q]; if (c.kind != COLD_EDGE && c.kind != COLD_CONFORM) { place(a, c.in); }
        switch (c.kind) {
        case COLD_BADRET: mov_ri(a, EAX, c.x); call_sym(a, LOCAL(L_BADRET)); jump(a, CC_JMP, c.back); break;
        case COLD_EDGE: place(a, c.in); go_edge(g, c.x); break;
        case COLD_CONFORM: {
            int8_t ga[NG], xa[32]; memset(ga, -1, sizeof ga); memset(xa, -1, sizeof xa); for (int h = 0; h < 8; h++) { if (c.from.g[h] >= 0) ga[c.from.g[h]] = (int8_t)h; if (c.from.f[h] >= 0) xa[c.from.f[h]] = (int8_t)h; }
            place(a, c.in); conform(g, c.x, ga, xa); jump(a, CC_JMP, c.x); break; }
        case COLD_SP: b1(a, 0x68); b4(a, c.y); b1(a, 0x50 + c.x); call_sym(a, LOCAL(L_SP)); jump(a, CC_JMP, c.back); break;
        case COLD_DIV:
            if (c.y) { u32 z = newlabel(a); test_rr(a, (int)c.x, (int)c.x); jump(a, CC_E, z); neg_r(a, EAX); jump(a, CC_NO, c.back); place(a, z); }
            alu_rr(a, XOR, EAX, EAX); jump(a, CC_JMP, c.back); break;
        case COLD_FCTIW: sse_rr(a, 0x66, 0x57, XT, XT); ucomisd(a, (int)c.y, XT); jump(a, CC_BE, c.back); mov_ri(a, (int)c.x, 0x7FFFFFFF); jump(a, CC_JMP, c.back); break;
        case COLD_TRAP: put_arg(g, 0, c.x); call_sym(a, SYM(RT_TRAP)); jump(a, CC_JMP, c.back); break;
        }
    }
    if (g->ret_lab != ~0u && a->lab[g->ret_lab] == ~0u) { place(a, g->ret_lab); mov_rm(a, EAX, gmem(LR)); mov_mr(a, cpu(O_RET), EAX); leave(g); }
}

static void entry_code(G *g, u32 e, int jump_there) {			/* the frame is there: get the carry bit if it is wanted, then to the first instruction */
    s32 ix = index_of(g->f, g->f->entry[e]); Asm *a = &g->a; u32 off = 0;
    int eh = g->W->ehfrags ? g->W->ehfrags(g->W->ctx, g->f->entry[e], &off) : 0;
    if (eh) { mov_rm(a, EAX, gmem(2)); alu_ri(a, ADD, EAX, off); mov_mr(a, slot(0), EAX); call_sym(a, SYM(eh == 1 ? RT_EHFRAGS : RT_EHFRAGLIST)); }
    if (calive_in(g, (u32)ix)) ca_from_xer(g);
    if (!g->st[ix].valid) { memset(&g->st[ix], -1, sizeof(LState)); g->st[ix].valid = 1; }
    conform(g, (u32)ix, NULL, NULL); if (jump_there) jump(a, CC_JMP, (u32)ix);
}

static _Thread_local G scratch;
void gen_free_scratch(void) {
    G *g = &scratch; free(g->w); free(g->inf); free(g->tix); free(g->leader); free(g->lca); free(g->lg); free(g->lf); free(g->lc); free(g->st); free(g->cold); free(g->a.b); free(g->a.j); free(g->a.r); free(g->a.lab); memset(g, 0, sizeof *g);
}

static void add_sym(Out *o, u32 addr, u32 off) {
    if (o->nsym == o->symcap) { o->symcap = o->symcap ? o->symcap * 2 : 256; o->sym = realloc(o->sym, o->symcap * sizeof *o->sym); if (!o->sym) { perror("gen"); exit(1); } }
    o->sym[o->nsym].addr = addr; o->sym[o->nsym++].off = off;
}
void gen_fn(const World *W, const Fn *f, Out *o) {
    G *g = &scratch; Asm *a = &g->a; g->W = W; g->f = f; g->o = o; g->n = f->n; g->region = f->ne > 1; g->exact = W->exact; g->ncold = 0; g->ret_lab = ~0u; g->i = 0;
    a->n = a->nj = a->nr = a->nlab = 0;
    if (!f->n) { u32 l = newlabel(a); place(a, l); b1(a, 0xC3); for (int k = 0; k < 7; k++) b1(a, 0xCC); finish(a, o);	/* (room for a jump: link.c, detours) */
        for (u32 e = 0; e < f->ne; e++) add_sym(o, f->entry[e], a->lab[l]); return; }	/* an address someone calls where there is no code: translate.py's empty function */
    grow_arrays(g, f->n); prepare(g); liveness(g); drop_all(g);
    for (u32 k = 0; k < f->n + 1 + f->ne; k++) newlabel(a);		/* one for each instruction, n: the region's own computed jump, then the entries (with the frame there) */
    u32 F0 = a->n; alu_ri(a, SUB, ESP, 12); s32 first = index_of(f, f->entry[0]);
    place(a, f->n + 1); entry_code(g, 0, first != 0);
    int open = first == 0;						/* can the instruction before run on into this one? */
    if (!g->exact) for (u32 k = 0; k < f->n; k++) if (g->inf[k].spill && g->inf[k].dc && g->lc[k] & g->inf[k].dc && (g->inf[k].kind == K_B || g->inf[k].kind == K_BCLR || g->inf[k].kind == K_BCCTR || g->inf[k].kind == K_BC)) u32_add(&o->crsites, f->pc[k]);
    for (u32 k = 0; k < f->n; ) {
        g->i = k; u32 e = k + 1; while (e < f->n && !g->leader[e] && falls_inside(g, e - 1)) e++; g->end = e;
        if (k == 0 && open) start_at(g, 0);
        else if (g->leader[k]) {
            if (open) {
                g->i = k - 1; g->pin = g->xpin = 0; sync(g, live_in(g, k), flive_in(g, k), clive_in(g, k), calive_in(g, k));
                if (!g->st[k].valid) record(g, k, 1);
                conform(g, k, g->at, g->fat); g->i = k;
            } else if (!g->st[k].valid) { memset(&g->st[k], -1, sizeof(LState)); g->st[k].valid = 1; }
            start_at(g, k);
        } else if (!open) {							/* nothing leads here (after a trap or a call that never returns) */
            drop_all(g); g->st[k].valid = 1; memset(g->st[k].g, -1, 16);
        }
        place(a, k); int cont = 1;
        for (u32 q = k; q < e && cont; q++) { g->i = q; if (q > k) a->lab[q] = a->n; cont = step(g); }
        if (cont && !falls_inside(g, e - 1)) { g->i = e - 1; g->pin = g->xpin = 0; u32 t = f->pc[e - 1] + 4; s32 ix; edge(g, t, &ix); sync_for(g, t, ix); go(g, CC_JMP, t, ix); cont = 0; }
        open = cont; k = e;
    }
    if (g->region) {							/* "goto L_again": eax is where to go */
        int used = 0; for (u32 k = 0; k < a->nj; k++) used |= a->j[k].lab == f->n;
        if (used) {
            place(a, f->n); struct { u32 lo, hi, lab; } todo[40]; int n = 1; todo[0].lo = 0; todo[0].hi = f->ne; todo[0].lab = ~0u; u32 none = newlabel(a);
            while (n) {
                u32 lo = todo[n - 1].lo, hi = todo[n - 1].hi, l = todo[n - 1].lab; n--; if (l != ~0u) place(a, l);
                while (lo < hi) {
                    u32 m = (lo + hi) / 2; alu_ri(a, CMP, EAX, f->entry[m]); jump(a, CC_E, f->n + 1 + m); if (hi - lo == 1) break; if (m == lo) { lo = m + 1; continue; }
                    if (m + 1 < hi) { u32 up = newlabel(a); jump(a, CC_A, up); todo[n].lo = m + 1; todo[n].hi = hi; todo[n++].lab = up; }
                    hi = m;
                }
                jump(a, CC_JMP, none);
            }
            place(a, none); mov_rm(a, EAX, gmem(CTR)); mov_mr(a, slot(0), EAX); call_sym(a, SYM(RT_CALL)); leave(g);
        }
    }
    static _Thread_local U32s ents; ents.n = 0; u32_add(&ents, newlabel(a)); a->lab[ents.v[0]] = F0;
    for (u32 e = 1; e < f->ne; e++) { u32 l = newlabel(a); place(a, l); u32_add(&ents, l); alu_ri(a, SUB, ESP, 12); place(a, f->n + 1 + e); entry_code(g, e, 1); }
    write_cold(g);
    finish(a, o);
    for (u32 e = 0; e < f->ne; e++) {
        add_sym(o, f->entry[e], a->lab[ents.v[e]]);
    }
    o->insns += f->n;
}

/* what every object starts with: numbers for the floating point instructions, fmadd, the way out after an unexpected return, the stack check's report */
void gen_prelude(Out *o) {
    G *g = &scratch; Asm *a = &g->a; a->n = a->nj = a->nr = a->nlab = 0; drop_all(g); g->W = NULL;
    static const u32 k[K_BYTES / 4] = { 0, 0x80000000u, 0, 0x80000000u, ~0u, 0x7FFFFFFFu, ~0u, 0x7FFFFFFFu, 0xFFF80000u, 0xFFF80000u, 0xFFF80000u, 0xFFF80000u, 0, 0x3FF00000u, 0, 0, 0x02000000u, 0x41A00000u, 0, 0 };
    u32 lab[LOCALS]; for (int q = 0; q < LOCALS; q++) lab[q] = newlabel(a);
    place(a, lab[L_K]); for (int q = 0; q < K_BYTES / 4; q++) b4(a, k[q]);
#ifdef TL_PENTIUM3
    place(a, lab[L_FMA]); /* No calls here, even in cold paths. */
#else
    place(a, lab[L_FMA]); {							/* xmm0 * xmm1 + xmm2 -> xmm0, rounded once: rt_fma_sse of rt.h, the same steps in the same order; uses eax and xmm0-6 */
        u32 slow = newlabel(a);
#define S_(op, x, y) sse_rr(a, 0xF2, op, x, y)
#define EXPO(x) do { sse_rr(a, 0x66, 0xC5, EAX, x); b1(a, 3); alu_ri(a, AND, EAX, 0x7FF0); } while (0)
        movapd(a, 3, 0); S_(F_MUL, 3, 1);
        EXPO(0); alu_ri(a, SUB, EAX, 573 << 4); alu_ri(a, CMP, EAX, (1523 - 573) << 4); jump(a, CC_A, slow);
        EXPO(1); alu_ri(a, SUB, EAX, 573 << 4); alu_ri(a, CMP, EAX, (1523 - 573) << 4); jump(a, CC_A, slow);
        EXPO(3); alu_ri(a, SUB, EAX, 123 << 4); alu_ri(a, CMP, EAX, (0x7FE - 123) << 4); jump(a, CC_A, slow);
        EXPO(2); alu_ri(a, CMP, EAX, 0x7FF0); jump(a, CC_E, slow);
        sse_k(g, 0xF2, 0x10, 4, K_SPLIT); S_(F_MUL, 4, 0); movapd(a, 5, 4); S_(F_SUB, 5, 0); S_(F_SUB, 4, 5); S_(F_SUB, 0, 4);
        sse_k(g, 0xF2, 0x10, 5, K_SPLIT); S_(F_MUL, 5, 1); movapd(a, 6, 5); S_(F_SUB, 6, 1); S_(F_SUB, 5, 6); S_(F_SUB, 1, 5);
        movapd(a, 6, 4); S_(F_MUL, 6, 5); S_(F_SUB, 6, 3); S_(F_MUL, 4, 1); S_(F_ADD, 6, 4); S_(F_MUL, 5, 0); S_(F_ADD, 6, 5); S_(F_MUL, 0, 1); S_(F_ADD, 6, 0);
        movapd(a, 0, 3); S_(F_ADD, 0, 2); movapd(a, 1, 0); S_(F_SUB, 1, 3); movapd(a, 4, 0); S_(F_SUB, 4, 1); S_(F_SUB, 3, 4); S_(F_SUB, 2, 1); S_(F_ADD, 3, 2);
        S_(F_ADD, 3, 6); S_(F_ADD, 0, 3); b1(a, 0xC3);
        place(a, slow); S_(F_ADD, 3, 2); movapd(a, 0, 3); b1(a, 0xC3);
    }
#endif
    place(a, lab[L_BADRET]); {						/* eax: the address the call should have come back to. Returns, or leaves the function that called */
        u32 out = newlabel(a); alu_ri(a, SUB, ESP, 12); mov_mr(a, slot(0), EAX); call_sym(a, SYM(RT_BADRET)); test_rr(a, EAX, EAX); lea(a, ESP, at(ESP, 12)); jump(a, CC_NE, out); b1(a, 0xC3);
        place(a, out); alu_ri(a, ADD, ESP, 16); b1(a, 0xC3);
    }
    place(a, lab[L_SP]); {							/* (ea, pc) pushed: esp = 16n + 4. Threads whose stack is not known are not checked */
        u32 r = newlabel(a); alu_mi(a, CMP, cpu(O_STACK_TOP), 0); jump(a, CC_E, r);
        b1(a, 0x60); alu_ri(a, SUB, ESP, 132); for (int x = 0; x < 7; x++) sse_rm(a, 0, 0x11, x, slot(16 + 16 * x));
        mov_rm(a, EAX, slot(132 + 32 + 4)); mov_mr(a, slot(0), EAX); mov_rm(a, EAX, slot(132 + 32 + 8)); mov_mr(a, slot(4), EAX); call_sym(a, SYM(RT_SPBAD));
        for (int x = 0; x < 7; x++) sse_rm(a, 0, 0x10, x, slot(16 + 16 * x)); alu_ri(a, ADD, ESP, 132); b1(a, 0x61); place(a, r); b1(a, 0xC2); b1(a, 8); b1(a, 0);
    }
    finish(a, o); for (int q = 0; q < LOCALS; q++) o->local[q] = a->lab[lab[q]];
}

int ppc_kind(u32 w);
int ppc_kind(u32 w) { return info(w).kind; }	/* for prog.c */
