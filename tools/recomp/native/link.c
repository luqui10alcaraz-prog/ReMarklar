/* link.c: finished files. What clang (tables, patches), ld386.py, prelink_shared.py, guest_image.py, slim_image.py and detours.py did in turn.
 *
 * libs.img: page 0 is the header, then the libraries' translated code from LIB_BASE on (every library on its own pages), behind it their tables
 * (function -> code, exported name -> address), behind that their own memory (Apple's code and data, already bound). Every program maps this file.
 *
 * A program: header pages (struct rt_prog of runtime/shared/image_tx.h at 0x3000 in them), the jumps the libraries use to reach the runtime, the
 * runtime (the same bytes in every program), then what is its own: code, tables, and the memory that is not in libs.img. */
#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
#else
#include <openssl/sha.h>
#define CC_SHA1 SHA1
typedef unsigned int CC_LONG;
#endif
#include <fcntl.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "tx.h"
enum { LIB_BASE = 0xB0000000u, PROG_BASE = 0xB9800000u, CFM_BASE = 0x30000000u, INFO = 0x3000u, STUBS = 0x4000u };
static inline u32 le32(const void *p) { u32 v; memcpy(&v, p, 4); return v; }
static inline void put32(void *p, u32 v) { memcpy(p, &v, 4); }
u32 name_hash(const char *s) { u32 h = 2166136261u; for (; *s; s++) h = (h ^ (u8)*s) * 16777619u; return h; }	/* the same in rt_core.c */

/* ---- compiled files (the runtime, our patches) ---- */
typedef struct { char seg[17], name[17]; u32 addr, size, off, align, rel, nrel; u8 zero; } OSec;
typedef struct { const char *name; u32 value; u8 type, sect; } OSym;
typedef struct { char *path; const u8 *d; size_t n; OSec *sec; u32 nsec; OSym *sym; u32 nsym; u32 *at; u8 **buf; } Obj;	/* at, buf: where a section went */
static Obj *obj_open(const char *path) {
    int fd = open(path, O_RDONLY); struct stat st; if (fd < 0 || fstat(fd, &st) || st.st_size < 28) { if (fd >= 0) close(fd); return NULL; }
    Obj *o = xcalloc(1, sizeof *o); o->path = xstrdup(path); o->n = (size_t)st.st_size; u8 *d = xmalloc(o->n); if (pread(fd, d, o->n, 0) != (ssize_t)o->n) die("cannot read %s", path); close(fd); o->d = d;
    if (le32(d) != 0xFEEDFACE || le32(d + 4) != 7 || le32(d + 12) != 1) die("%s is not a compiled i386 file", path);
    for (u32 k = 0, off = 28; k < le32(d + 16); k++) {
        const u8 *c = d + off; u32 cmd = le32(c), size = le32(c + 4); if (off + size > o->n || size < 8) die("%s is damaged", path);
        if (cmd == 1) {
            o->nsec = le32(c + 48); o->sec = xcalloc(o->nsec, sizeof(OSec));
            for (u32 i = 0; i < o->nsec; i++) { const u8 *r = c + 56 + 68 * i; OSec *s = &o->sec[i]; memcpy(s->name, r, 16); memcpy(s->seg, r + 16, 16); s->addr = le32(r + 32); s->size = le32(r + 36); s->off = le32(r + 40); s->align = 1u << le32(r + 44); s->rel = le32(r + 48); s->nrel = le32(r + 52); s->zero = r[56] == 1; if ((!s->zero && (u64)s->off + s->size > o->n) || (u64)s->rel + 8ull * s->nrel > o->n) die("%s is damaged", path); }
        } else if (cmd == 2) {
            u32 so = le32(c + 8), sn = le32(c + 12), st_ = le32(c + 16); o->nsym = sn; o->sym = xcalloc(sn + 1, sizeof(OSym));
            for (u32 i = 0; i < sn; i++) { const u8 *r = d + so + 12 * i; o->sym[i] = (OSym){ (const char *)d + st_ + le32(r), le32(r + 8), r[4], r[5] }; }
        }
        off += size;
    }
    o->at = xcalloc(o->nsec + 1, 4); o->buf = xcalloc(o->nsec + 1, sizeof(u8 *)); return o;
}
static u32 moved(const Obj *o, u32 a) {				/* how far what stood at a has moved */
    int k = -1; for (u32 i = 0; i < o->nsec && k < 0; i++) if (o->sec[i].size && a >= o->sec[i].addr && a < o->sec[i].addr + o->sec[i].size) k = (int)i;
    for (u32 i = 0; i < o->nsec && k < 0; i++) if (o->sec[i].size && a == o->sec[i].addr + o->sec[i].size) k = (int)i;
    for (u32 i = 0; i < o->nsec && k < 0; i++) if (o->sec[i].addr == a) k = (int)i;
    if (k < 0 || !o->at[k]) die("%s: something at %#x is needed but was left out", o->path, a); return o->at[k] - o->sec[k].addr;
}
static void relocate(const Obj *o, u32 (*find)(void *, const Obj *, u32), void *ctx) {
    for (u32 i = 0; i < o->nsec; i++) {
        const OSec *s = &o->sec[i]; u8 *b = o->buf[i]; if (!b) continue;
        for (u32 k = 0; k < s->nrel; k++) {
            u32 w0 = le32(o->d + s->rel + 8 * k), w1 = le32(o->d + s->rel + 8 * k + 4);
            if (w0 >> 31) {
                u32 a = w0 & 0xFFFFFF, type = w0 >> 24 & 15, len = w0 >> 28 & 3, pc = w0 >> 30 & 1; if (type == 1) continue; if (len != 2) die("%s: relocation", o->path);
                u32 v = le32(b + a); if (type == 2 || type == 4) { u32 y = le32(o->d + s->rel + 8 * ++k + 4); v += moved(o, w1) - moved(o, y); } else { v += moved(o, w1); if (pc) v -= o->at[i] - s->addr; } put32(b + a, v); continue;
            }
            u32 num = w1 & 0xFFFFFF, pc = w1 >> 24 & 1, len = w1 >> 25 & 3, ext = w1 >> 27 & 1, type = w1 >> 28; if (type == 1) continue; if (len != 2 || type) die("%s: relocation of a kind nobody expected", o->path);
            u32 v = le32(b + w0), was = s->addr + w0, is = o->at[i] + w0;
            if (ext) v = find(ctx, o, num) + v + (pc ? was - is : 0); else { if (!num) continue; if (!o->at[num - 1]) die("%s: a part that was left out is needed", o->path); v += o->at[num - 1] - o->sec[num - 1].addr; if (pc) v += was - is; }
            put32(b + w0, v);
        }
    }
}

/* ---- the runtime, put together once for each address it is needed at ---- */
typedef struct { const char *name; u32 v; } Def;
typedef struct { u32 base, text, dvm, dfs, dvs, end, entry, rt[RT_NAMES]; u8 *t, *d; u32 ndata; Def *def; u32 ndef, defcap; } Tmpl;
static char *rtdir; static Tmpl tm[2];
static int cmp_def(const void *a, const void *b) { return strcmp(((const Def *)a)->name, ((const Def *)b)->name); }
static u32 def(const Tmpl *t, const char *n) { Def k = { n, 0 }, *r = bsearch(&k, t->def, t->ndef, sizeof k, cmp_def); return r ? r->v : 0; }
static u32 find_rt(void *c, const Obj *o, u32 k) { u32 v = def(c, o->sym[k].name); if (!v) die("%s needs %s, which is nowhere", o->path, o->sym[k].name); return v; }
static int wanted(const OSec *s) { return strcmp(s->seg, "__DWARF") && strcmp(s->seg, "__LD") && strcmp(s->name, "__eh_frame"); }
static void rt_make(Tmpl *t, u32 base) {
    static const char *const F[] = { "tiny_crt", "rt_core", "rt_host_i386", "bridge_posix", "mach_darwin1", "tinylibc" }; enum { NF = sizeof F / sizeof *F }; Obj *o[NF]; char p[2048];
    for (int k = 0; k < NF; k++) { snprintf(p, sizeof p, "%s/%s.o", rtdir, F[k]); if (!(o[k] = obj_open(p))) die("no %s", p); }
    t->base = base; u32 a = base + STUBS + 8 * RT_NAMES, lastfile = 0;
    for (int pass = 0; pass < 4; pass++) {				/* code, what is only read, what is written, what starts as zeros */
        if (pass == 2) { t->text = PGUP(a - base); a = t->dvm = base + t->text; }
        if (pass == 3) { lastfile = a; }
        const char *done[64]; int nd = 0;
        for (;;) {						/* sections of the same name together */
            const char *name = NULL; for (int k = 0; k < NF; k++) for (u32 i = 0; i < o[k]->nsec; i++) {
                OSec *s = &o[k]->sec[i]; if (!wanted(s) || !s->size) continue; int c = !strcmp(s->seg, "__TEXT"), want = c ? (strcmp(s->name, "__text") ? 1 : 0) : s->zero ? 3 : 2; if (want != pass) continue; int old = 0; for (int q = 0; q < nd; q++) old |= !strcmp(done[q], s->name); if (!old && (!name || strcmp(s->name, name) < 0)) name = s->name; }
            if (!name) break; done[nd++] = name;
            for (int k = 0; k < NF; k++) for (u32 i = 0; i < o[k]->nsec; i++) { OSec *s = &o[k]->sec[i]; int c = !strcmp(s->seg, "__TEXT"), want = c ? (strcmp(s->name, "__text") ? 1 : 0) : s->zero ? 3 : 2; if (!wanted(s) || !s->size || want != pass || strcmp(s->name, name)) continue; a = (a + s->align - 1) & ~(s->align - 1); o[k]->at[i] = a; a += s->size; }
        }
    }
    for (int k = 0; k < NF; k++) for (u32 i = 0; i < o[k]->nsym; i++) { OSym *s = &o[k]->sym[i]; if (s->type & 0xE0 || !(s->type & 1) || (s->type & 0xE) != 0xE || !o[k]->at[s->sect - 1]) continue; Def e = { s->name, s->value - o[k]->sec[s->sect - 1].addr + o[k]->at[s->sect - 1] }; PUSH(t->def, t->ndef, t->defcap, e); }
    qsort(t->def, t->ndef, sizeof(Def), cmp_def); for (u32 k = 1; k < t->ndef; k++) if (!strcmp(t->def[k].name, t->def[k - 1].name)) die("%s is there twice in the runtime", t->def[k].name);
    u32 nd = t->ndef; for (int k = 0; k < NF; k++) for (u32 i = 0; i < o[k]->nsym; i++) {	/* "int x;" without a value */
        OSym *s = &o[k]->sym[i]; if (s->type & 0xE0 || !(s->type & 1) || (s->type & 0xE) || !s->value) continue; Def key = { s->name, 0 }; if (bsearch(&key, t->def, nd, sizeof(Def), cmp_def)) continue; u32 q = nd; while (q < t->ndef && strcmp(t->def[q].name, s->name)) q++; if (q < t->ndef) continue;
        u32 most = 0; for (int x = 0; x < NF; x++) for (u32 y = 0; y < o[x]->nsym; y++) { OSym *z = &o[x]->sym[y]; if (!(z->type & 0xEE) && z->value > most && !strcmp(z->name, s->name)) most = z->value; } a = (a + 15) & ~15u; Def e = { s->name, a }; PUSH(t->def, t->ndef, t->defcap, e); a += most; }
    { Def e = { "_rt_prog", base + INFO }; PUSH(t->def, t->ndef, t->defcap, e); Def h = { "__mh_execute_header", base }; PUSH(t->def, t->ndef, t->defcap, h); } qsort(t->def, t->ndef, sizeof(Def), cmp_def);
    t->end = PGUP(a); t->dvs = t->end - t->dvm; t->ndata = lastfile - t->dvm; t->dfs = PGUP(t->ndata); t->t = xcalloc(t->text, 1); t->d = xcalloc(t->dfs + 1, 1);
    for (int k = 0; k < NF; k++) for (u32 i = 0; i < o[k]->nsec; i++) { OSec *s = &o[k]->sec[i]; u32 v = o[k]->at[i]; if (!v || s->zero) continue; u8 *b = v < t->dvm ? t->t + (v - base) : t->d + (v - t->dvm); memcpy(b, o[k]->d + s->off, s->size); o[k]->buf[i] = b; }
    for (int k = 0; k < NF; k++) relocate(o[k], find_rt, t);
    for (u32 k = 0; k < RT_NAMES; k++) { u32 v = def(t, rt_names[k]); if (!v) die("the runtime has no %s", rt_names[k]); t->rt[k] = v; u8 *b = t->t + STUBS + 8 * k; memset(b, 0xCC, 8); *b = 0xE9; put32(b + 1, v - (base + STUBS + 8 * k + 5)); }
    if (!(t->entry = def(t, "start"))) die("the runtime has no start");
}
void rt_load(const char *dir) { rtdir = xstrdup(dir); rt_make(&tm[0], PROG_BASE); rt_make(&tm[1], CFM_BASE); }

/* ---- code at its place ---- */
typedef struct { u32 addr, off; } Sy;
static const Sy *sy_find(const Sy *v, u32 n, u32 a) { u32 lo = 0, hi = n; while (lo < hi) { u32 m = (lo + hi) / 2; if (v[m].addr < a) lo = m + 1; else hi = m; } return lo < n && v[lo].addr == a ? &v[lo] : NULL; }
static u32 lib_fn(const Lib *L, u32 a) { const Sy *s = sy_find((const Sy *)L->vfunc, L->nvfunc, a); return s ? L->base + s->off : 0; }
static void fix_code(const char *who, const Out *o, u8 *code, u32 at, const Sy *own, u32 nown, const Prog *P, const u32 *rt, u32 (*patch)(void *, u32), void *ctx) {
    for (u32 k = 0; k < o->nrel; k++) {
        const Rel *r = &o->rel[k]; u32 to, v = le32(code + r->off), kind = r->sym & 3, a = r->sym & ~3u;
        if (kind == SK_LOCAL) to = at + o->local[r->sym >> 2]; else if (kind == SK_RT) to = rt[r->sym >> 2];
        else if (kind == SK_PATCH) to = patch(ctx, a);
        else { const Sy *s = sy_find(own, nown, a); if (s) to = at + s->off; else { Lib *L = lib_at(a); to = L && (!P->uses || P->uses[L - libs]) ? lib_fn(L, a) : 0; } }
        if (!to) die("%s: a call of %08x leads nowhere", who, a);
        put32(code + r->off, r->kind == R_CALL ? v + to - (at + r->off + 4) : v + to);
    }
}

/* ---- memory of a segment as the program finds it: how many bytes are not zeros at the end ---- */
static u32 filled(const Span *s) { u32 n = s->have; const u8 *p = s->p; while (n >= 8 && !(n & 7)) { u64 v; memcpy(&v, p + n - 8, 8); if (v) break; n -= 8; } while (n && !p[n - 1]) n--; return (n + 3) & ~3u; }
static void copy(u8 *to, const Span *s, u32 n) { u32 k = n < s->have ? n : s->have; memcpy(to, s->p, k); memset(to + k, 0, n - k); }	/* (n is a multiple of 4, the file need not be) */

/* ---- names others can look up: sorted by a number made from the name. The names themselves are in Apple's own symbol table, which is part of the program's memory ---- */
typedef struct { u32 hash, name, addr; } Ex;
static int cmp_ex(const void *a, const void *b) { const Ex *x = a, *y = b; return x->hash != y->hash ? (x->hash < y->hash ? -1 : 1) : x->name < y->name ? -1 : x->name > y->name; }
static u32 exports(const Img *m, Ex *v) {			/* v may be NULL: only how many */
    u32 n = 0; for (u32 k = 0; k < m->nexp; k++) {
        const Sym *s = &m->sym[m->exp[k]]; if ((s->type & 0xE) == N_INDR) continue; if (!v) { n++; continue; } const char *nm = name_str(s->name); u32 f = m->stroff + be32(m->d + m->symoff + 12 * m->exp[k]), at = 0;
        for (u32 q = 0; q < m->nseg; q++) if (m->seg[q].prot && f >= m->seg[q].off && f < m->seg[q].off + m->seg[q].fs) { at = m->seg[q].vm + (f - m->seg[q].off); break; }
        if (!at) die("%s: the name %s is not in its memory", m->path, nm); v[n++] = (Ex){ name_hash(nm), at, (s->type & 0xE) == N_ABS && !s->value ? 1 : s->value };
    }
    if (v) qsort(v, n, sizeof *v, cmp_ex); return n;
}

/* ---- libs.img ---- */
static u8 *img; static u32 code_size, img_guest; static size_t img_size; static int img_fd; char libs_id[41], libs_guest_id[41];
static void hex(const u8 *d, char *o) { for (int k = 0; k < 20; k++) sprintf(o + 2 * k, "%02x", d[k]); }
void libs_layout(void) {						/* after every library's code was made: where all of it goes */
    u32 a = LIB_BASE;
    for (u32 k = 0; k < nlibs; k++) {
        Lib *L = &libs[k]; qsort(L->out.sym, L->out.nsym, 8, cmp_u32); L->vfunc = (u32 *)L->out.sym; L->nvfunc = L->out.nsym; L->base = a; L->vs = PGUP(L->out.len); a += L->vs;
        /* a program with its own version of this library puts a jump of 5 bytes at the start of every function (detours) */
        u32 *o = xmalloc(L->nvfunc * 4 + 4), n = L->nvfunc; for (u32 i = 0; i < n; i++) o[i] = L->vfunc[2 * i + 1]; qsort(o, n, 4, cmp_u32); for (u32 i = 0; i < n; i++) { u32 e = i + 1 < n ? o[i + 1] : L->vs; if (e != o[i] && e - o[i] < 5) die("%s: no room for a jump at the start of a function", L->slug); } free(o);
    }
    for (u32 k = 0; k < nlibs; k++) { Lib *L = &libs[k]; L->fnat = a; a += 8 * L->nvfunc; L->nex = exports(L->im, NULL); L->exat = a; a += 12 * L->nex; }
    if (a > PROG_BASE) die("the libraries do not fit below %#x", PROG_BASE); code_size = PGUP(a - LIB_BASE); u32 g = 0;
    for (u32 k = 0; k < nlibs; k++) { Lib *L = &libs[k]; PImg *q = &L->p->im[0]; u32 n = 0; while (q->sp[n].im) n++; L->piece = xcalloc(n + 1, sizeof *L->piece); for (u32 i = 0; i < n; i++) { u32 f = filled(&q->sp[i]); L->piece[i].n = f; if (!f || q->sp[i].vm % PG) { L->piece[i].off = ~0u; continue; } L->piece[i].off = g; g += PGUP(f); } }
    img_guest = PG + code_size; img_size = (size_t)img_guest + g;
}
void libs_open(const char *path) {
    char t[2100]; snprintf(t, sizeof t, "%s.tmp", path); unlink(t); img_fd = open(t, O_RDWR | O_CREAT | O_TRUNC, 0644); if (img_fd < 0 || ftruncate(img_fd, (off_t)img_size)) die("cannot write %s", t); img = mmap(NULL, img_size, PROT_READ | PROT_WRITE, MAP_SHARED, img_fd, 0); if (img == MAP_FAILED) die("cannot map %s", t);
}
void lib_place(u32 k) {						/* one library's part of it */
    Lib *L = &libs[k]; u8 *b = img + PG + (L->base - LIB_BASE); memcpy(b, L->out.code, L->out.len); u32 rt[RT_NAMES]; for (u32 i = 0; i < RT_NAMES; i++) rt[i] = PROG_BASE + STUBS + 8 * i;
    fix_code(L->slug, &L->out, b, L->base, (const Sy *)L->vfunc, L->nvfunc, L->p, rt, NULL, NULL);
    u8 *f = img + PG + (L->fnat - LIB_BASE); for (u32 i = 0; i < L->nvfunc; i++) { put32(f + 8 * i, L->vfunc[2 * i]); put32(f + 8 * i + 4, L->base + L->vfunc[2 * i + 1]); } exports(L->im, (Ex *)(img + PG + (L->exat - LIB_BASE)));
    PImg *q = &L->p->im[0]; for (u32 i = 0; q->sp[i].im; i++) if (L->piece[i].off != ~0u) { u8 *to = img + img_guest + L->piece[i].off; copy(to, &q->sp[i], L->piece[i].n); }
    free(L->out.code); free(L->out.rel); L->out.code = NULL; L->out.rel = NULL;
    for (u32 i = 0; q->sp[i].im; i++) if (q->sp[i].own && L->piece[i].off != ~0u) { Span *s = &q->sp[i]; free(s->own); s->own = NULL; s->p = img + img_guest + L->piece[i].off; s->have = L->piece[i].n; for (u32 x = 0; x < L->p->nspan; x++) if (L->p->span[x].vm == s->vm) { L->p->span[x].p = s->p; L->p->span[x].own = NULL; L->p->span[x].have = s->have; } }
}
void libs_close(const char *path) {
    u8 h[20]; CC_SHA1(img + PG, code_size, h); hex(h, libs_id); CC_SHA1(img + img_guest, (CC_LONG)(img_size - img_guest), h); hex(h, libs_guest_id);
    memcpy(img, "CHLIBIMG", 8); memcpy(img + 8, libs_id, 40); put32(img + 48, LIB_BASE); put32(img + 52, code_size); put32(img + 56, img_guest); put32(img + 60, (u32)(img_size - img_guest)); memcpy(img + 64, libs_guest_id, 40);
    /* Standalone executables have no shared mapping. An empty image ID
     * tells cheetah_map_libs not to attempt a zero-byte mmap. */
    if (!nlibs) libs_id[0] = libs_guest_id[0] = 0;
    char t[2100]; snprintf(t, sizeof t, "%s.tmp", path); if (rename(t, path)) die("cannot write %s", path); mprotect(img, img_size, PROT_READ);
}

/* ---- a program ---- */
typedef struct { u8 *b; u32 n, cap; } Buf;
static u32 room(Buf *b, u32 n, u32 al) { u32 at = (b->n + al - 1) & ~(al - 1); if (at + n > b->cap) { u32 c = (at + n) + (at + n) / 4 + 4096; b->b = xrealloc(b->b, c); b->cap = c; } memset(b->b + b->n, 0, at - b->n); b->n = at + n; return at; }
typedef struct { const Tmpl *t; Obj *po; u32 at; const Sy *own; u32 nown; const Prog *P; } Ctx;
static u32 own_fn(const Ctx *c, u32 a) { const Sy *s = sy_find(c->own, c->nown, a); if (s) return c->at + s->off; Lib *L = lib_at(a); return L && c->P->uses[L - libs] ? lib_fn(L, a) : 0; }
static u32 find_po(void *x, const Obj *o, u32 k) {
    Ctx *c = x; const OSym *s = &o->sym[k]; if ((s->type & 0xE) == 0xE) return s->value - o->sec[s->sect - 1].addr + o->at[s->sect - 1];
    u32 v = !strncmp(s->name, "_F_", 3) ? own_fn(c, (u32)strtoul(s->name + 3, NULL, 16)) : def(c->t, s->name); if (!v) die("%s needs %s, which is nowhere", o->path, s->name); return v;
}
static u32 find_patch(void *x, u32 a) { Ctx *c = x; char n[16]; snprintf(n, sizeof n, "_P_%08x", a); if (c->po) for (u32 k = 0; k < c->po->nsym; k++) if ((c->po->sym[k].type & 0xE) == 0xE && !strcmp(c->po->sym[k].name, n)) return find_po(c, c->po, k); die("%s: no patch %s", c->P->name, n); }
static void visit(const Prog *P, u32 k, u8 *seen, u32 *out, u32 *n) { if (k == ~0u || seen[k]) return; seen[k] = 1; for (u32 i = 0; i < P->im[k].ndep; i++) visit(P, P->im[k].dep[i], seen, out, n); out[(*n)++] = k; }
static int cmp_sp(const void *a, const void *b) { const Span *x = *(const Span *const *)a, *y = *(const Span *const *)b; return x->vm < y->vm ? -1 : x->vm > y->vm; }

/* struct rt_prog, as runtime/shared/image_tx.h has it */
enum { I_ENTRY, I_NSEGS, I_NIMAGES, I_NFUNCS, I_NLIBS, I_NEXPS, I_NPEF, I_NDETOURS, I_SEGS, I_IMAGES, I_INITS, I_MISSING, I_PATH, I_FUNCS, I_LIBS, I_EXPS, I_PEF, I_DETOURS, I_STUBS, I_BLOB, I_SIZE, I_ID };
void prog_write(Prog *P, Out *o, const char *patches, const char *path, int cfm, int map) {
    const Tmpl *t = &tm[cfm]; u32 at = t->end; Buf b = { 0 }; u32 info[I_ID] = { 0 }; Ctx c = { .t = t, .at = at, .P = P };
    qsort(o->sym, o->nsym, 8, cmp_u32); c.own = (const Sy *)o->sym; c.nown = o->nsym;
    b = (Buf){ o->code, o->len, o->cap }; o->code = NULL;		/* (the code is the beginning of the file's memory: not copied) */
    if (P->npatch) {
        if (!(c.po = obj_open(patches))) die("%s: its patches are not compiled (%s)", P->name, patches);
        for (u32 i = 0; i < c.po->nsec; i++) { OSec *s = &c.po->sec[i]; if (!wanted(s) || !s->size) continue; if (s->zero || strcmp(s->seg, "__TEXT")) die("%s: a patch with memory of its own (%s)", patches, s->name); u32 x = room(&b, s->size, s->align < 16 ? 16 : s->align); memcpy(b.b + x, c.po->d + s->off, s->size); c.po->at[i] = at + x; }
        for (u32 i = 0; i < c.po->nsec; i++) if (c.po->at[i]) c.po->buf[i] = b.b + (c.po->at[i] - at); relocate(c.po, find_po, &c);
    }
    fix_code(P->name, o, b.b, at, c.own, c.nown, P, t->rt, find_patch, &c); free(o->rel); o->rel = NULL;
    /* its functions; the libraries' ones are in libs.img */
    u32 x = room(&b, 8 * c.nown, 16); info[I_NFUNCS] = c.nown; info[I_FUNCS] = at + x; for (u32 k = 0; k < c.nown; k++) { put32(b.b + x + 8 * k, c.own[k].addr); put32(b.b + x + 8 * k + 4, at + c.own[k].off); }
    x = room(&b, 16 * nlibs, 4); info[I_LIBS] = at + x; u32 n = 0; for (u32 k = 0; k < nlibs; k++) if (P->uses[k] && libs[k].nvfunc) { Lib *L = &libs[k]; u32 e[4] = { L->vfunc[0], L->vfunc[2 * (L->nvfunc - 1)] + 1, L->fnat, L->nvfunc }; memcpy(b.b + x + 16 * n++, e, 16); } qsort(b.b + x, n, 16, cmp_u32); info[I_NLIBS] = n; b.n = x + 16 * n;
    for (u32 k = 1; k < n; k++) if (le32(b.b + x + 16 * k) < le32(b.b + x + 16 * (k - 1) + 4)) die("%s: two libraries have the same addresses", P->name);
    /* its own version of a library: the shared one's functions lead there */
    x = room(&b, 0, 4); info[I_DETOURS] = at + x; n = 0; for (u32 i = 1; i < P->nim; i++) if (P->im[i].own && P->im[i].im->lib) { Lib *L = P->im[i].im->lib; for (u32 k = 0; k < L->nvfunc; k++) { const Sy *s = sy_find(c.own, c.nown, L->vfunc[2 * k]); if (!s) die("%s: its own %s has no %08x", P->name, L->slug, L->vfunc[2 * k]); u32 q = room(&b, 8, 4); put32(b.b + q, L->base + L->vfunc[2 * k + 1]); put32(b.b + q + 4, at + s->off); n++; } } qsort(b.b + x, n, 8, cmp_u32); info[I_NDETOURS] = n;
    if (cfm) { x = room(&b, 8 + 4 * RT_NAMES, 4); info[I_STUBS] = at + x; put32(b.b + x, PROG_BASE + STUBS); put32(b.b + x + 4, RT_NAMES); memcpy(b.b + x + 8, t->rt, 4 * RT_NAMES); } else { x = room(&b, 8, 4); info[I_STUBS] = at + x; memset(b.b + x, 0, 8); }
    /* names to look up, image after image: the first that has a name counts */
    u32 *ev = xmalloc((P->nim + 1) * 8), ne = 0; for (u32 i = 0; i < P->nim; i++) { Img *m = P->im[i].im; if (m->pef) continue; Lib *L = m->lib; u32 cn, ad; if (L) { cn = L->nex; ad = L->exat; } else { cn = exports(m, NULL); u32 q = room(&b, 12 * cn, 4); exports(m, (Ex *)(b.b + q)); ad = at + q; } if (cn) { ev[2 * ne] = ad; ev[2 * ne++ + 1] = cn; } }
    x = room(&b, 8 * ne, 4); memcpy(b.b + x, ev, 8 * ne); free(ev); info[I_NEXPS] = ne; info[I_EXPS] = at + x;
    /* what runs before the program: initializers, an image after all it depends on */
    u32 *ord = xmalloc((P->nim + 1) * 4), no = 0; u8 *seen = xcalloc(P->nim + 1, 1); visit(P, 0, seen, ord, &no); for (u32 i = 0; i < P->nim; i++) visit(P, i, seen, ord, &no); x = room(&b, 0, 4); info[I_INITS] = at + x;
    for (int own = 0; own < 2; own++) for (u32 k = 0; k < no; k++) { u32 i = ord[k]; if ((i == 0) != own) continue; Img *m = P->im[i].im; if (i && m->has_init && m->init) { u32 q = room(&b, 4, 4); put32(b.b + q, m->init); } for (u32 s = 0; s < m->nsec; s++) if (m->sec[s].type == 9) for (u32 j = 0; j < m->sec[s].size / 4; j++) { int ok; u32 q = room(&b, 4, 4); put32(b.b + q, prog_r32(P, m->sec[s].addr + 4 * j, &ok)); } }
    { u32 q = room(&b, 4, 4); put32(b.b + q, 0); } free(ord); free(seen);
    /* tables with names in them */
#define STR(s) ({ const char *s_ = (s); u32 l_ = (u32)strlen(s_) + 1, q_ = room(&b, l_, 1); memcpy(b.b + q_, s_, l_); at + q_; })
    info[I_ENTRY] = P->im[0].im->entry; info[I_PATH] = STR(P->name);
    x = room(&b, 4 * (P->nmissing + 1), 4); info[I_MISSING] = at + x; put32(b.b + x + 4 * P->nmissing, 0); for (u32 k = 0; k < P->nmissing; k++) { u32 s = STR(name_str(P->missing[k])); put32(b.b + x + 4 * k, s); }
    x = room(&b, 8 * P->nim, 4); info[I_IMAGES] = at + x; n = 0; for (u32 i = 0; i < P->nim; i++) { Img *m = P->im[i].im; if (m->pef) continue; u32 h = 0; for (u32 k = 0; k < m->nseg; k++) if (!strcmp(m->seg[k].name, "__TEXT")) { h = m->seg[k].vm; break; } u32 s = STR(m->load); put32(b.b + x + 8 * n, s); put32(b.b + x + 8 * n++ + 4, h); } info[I_NIMAGES] = n;
    n = 0; for (u32 i = 0; i < P->nim; i++) if (P->im[i].im->pef) for (u32 k = 0; k < P->im[i].im->nsec; k++) n += P->im[i].im->sec[k].code && P->im[i].im->sec[k].size; info[I_NPEF] = n; if (n > 512) die("%s: more containers than runtime/rt_cfm.c has room for", P->name);
    x = room(&b, 12 * n, 4); info[I_PEF] = at + x; n = 0; for (u32 i = 0; i < P->nim; i++) { Img *m = P->im[i].im; if (!m->pef) continue; char nm[1100], *r; snprintf(nm, sizeof nm, "%s", m->load); if ((r = strstr(nm, "/..namedfork/rsrc"))) { memmove(r + 5, r + 17, strlen(r + 17) + 1); memcpy(r, ".rsrc", 5); } r = strrchr(nm, '/'); u32 s = STR(r ? r + 1 : nm);
        for (u32 k = 0; k < m->nsec; k++) if (m->sec[k].code && m->sec[k].size) { put32(b.b + x + 12 * n, m->sec[k].addr); put32(b.b + x + 12 * n + 4, m->sec[k].size); put32(b.b + x + 12 * n++ + 8, s); } }
    /* its memory: pieces that are the same in every program are in libs.img */
    Span **sp = xmalloc((P->nspan + 1) * sizeof *sp); u32 ns = 0; for (u32 i = 0; i < P->nim; i++) for (Span *s = P->im[i].sp; s->im; s++) sp[ns++] = s; info[I_NSEGS] = ns; x = room(&b, 24 * ns, 4); info[I_SEGS] = at + x;
    Span **so = xmalloc((ns + 1) * sizeof *so); u32 nso = 0; for (u32 k = 0; k < ns; k++) if (sp[k]->im->seg[sp[k]->seg].prot) so[nso++] = sp[k]; qsort(so, nso, sizeof *so, cmp_sp);
    for (u32 k = 0; k < ns; k++) { char nm[600]; snprintf(nm, sizeof nm, "%s:%s", sp[k]->im->base_name, sp[k]->im->seg[sp[k]->seg].name); u32 s = STR(nm); put32(b.b + x + 24 * k + 20, s); }
    u32 blob = room(&b, 0, 16); info[I_BLOB] = at + blob;
    for (u32 k = 0; k < ns; k++) {
        Span *s = sp[k]; const Seg *g = &s->im->seg[s->seg]; u32 f = filled(s), off = ~0u; Img *m = P->im[s->img].im; Lib *L = m->lib;
        if (f && L && g->prot && s->vm % PG == 0) {
            Span *ls = L->p->im[0].sp; u32 q = 0; while (ls[q].im && ls[q].vm != s->vm) q++; u32 z = 0, hi = nso; while (z < hi) { u32 y = (z + hi) / 2; if (so[y]->vm < s->vm) z = y + 1; else hi = y; }
            if (ls[q].im && L->piece[q].off != ~0u && L->piece[q].n == f && (z + 1 >= nso || PGUP((u64)s->vm + s->size) <= so[z + 1]->vm) && (!z || (u64)so[z - 1]->vm + so[z - 1]->size <= s->vm) && (P->im[s->img].same || !memcmp(s->p, ls[q].p, f < s->have ? f : s->have))) off = (img_guest + L->piece[q].off) | 0x80000000u;
        }
        if (off == ~0u) { u32 q = room(&b, f, 4); copy(b.b + q, s, f); off = q - blob; }
        u32 e[5] = { s->vm, s->size, off, f, (u32)g->prot }; memcpy(b.b + x + 24 * k, e, 20);
    }
    free(sp); free(so); u32 os = PGUP(b.n); if ((u64)at + os > (cfm ? 0x58000000u : 0xBFD92000u)) die("%s is too big", P->name);
    info[I_SIZE] = code_size;
    /* the file */
    char tmp[2100]; snprintf(tmp, sizeof tmp, "%s.tmp", path); unlink(tmp); int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0755); if (fd < 0) die("cannot write %s", tmp);
    u8 *h = xmalloc(t->text); memcpy(h, t->t, t->text); memcpy(h + INFO, info, sizeof info); memcpy(h + INFO + sizeof info, libs_id, 41); memcpy(h + INFO + sizeof info + 44, libs_guest_id, 41);
    u32 w[128], q = 0;
#define SEG(name_, vm_, vs_, fo_, fs_, max_, prot_) do { w[q] = 1; w[q + 1] = 56; memset(&w[q + 2], 0, 16); memcpy(&w[q + 2], name_, strlen(name_)); u32 e_[] = { vm_, vs_, fo_, fs_, max_, prot_, 0, 0 }; memcpy(&w[q + 6], e_, 32); q += 14; } while (0)
    SEG("__PAGEZERO", 0, PG, 0, 0, 0, 0); SEG("__TEXT", t->base, t->text, 0, t->text, 7, 5); SEG("__DATA", t->dvm, t->dvs, t->text, t->dfs, 7, 3); SEG("__OWN", at, os, t->text + t->dfs, os, 7, 5);
    w[q] = 5; w[q + 1] = 80; w[q + 2] = ~0u; w[q + 3] = 16; memset(&w[q + 4], 0, 64); w[q + 14] = t->entry; q += 20;
    u32 mh[7] = { 0xFEEDFACE, 7, 3, 2, 5, 4 * q, 1 }; memcpy(h, mh, 28); memcpy(h + 28, w, 4 * q); { u32 q_ = os - b.n, z = room(&b, q_, 1); memset(b.b + z, 0, q_); }
    if (write(fd, h, t->text) != (ssize_t)t->text || write(fd, t->d, t->dfs) != (ssize_t)t->dfs || write(fd, b.b, os) != (ssize_t)os || close(fd) || rename(tmp, path)) die("cannot write %s", path);
    if (map) { snprintf(tmp, sizeof tmp, "%s.map", path); FILE *f = fopen(tmp, "w"); if (!f) die("cannot write %s", tmp); for (u32 k = 0; k < t->ndef; k++) fprintf(f, "%08x %s\n", t->def[k].v, t->def[k].name); for (u32 k = 0; k < c.nown; k++) fprintf(f, "%08x _F_%08x\n", at + c.own[k].off, c.own[k].addr); fclose(f); }
    if (c.po) { free((void *)c.po->d); free(c.po->sec); free(c.po->sym); free(c.po->at); free(c.po->buf); free(c.po->path); free(c.po); } free(h); free(b.b);
}
