/* tx.c: translates a whole Mac OS X 10.0. See tx.h.
 *
 *   tx [options] SYSROOT LIBLIST ...      LIBLIST: the names of the shared libraries, one on each line
 *     --roots FILE     entry points found on earlier runs (any number of files)
 *     --plans DIR      write what was found out about every library to DIR (for comparing with plan_shared.py)
 *     --plan PROG OUT  the same for one program
 */
#ifdef __APPLE__
#include <libproc.h>
#include <malloc/malloc.h>
#include <sys/sysctl.h>
#endif
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "tx.h"

static int jobs; static struct timespec t0;
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)(t.tv_sec - t0.tv_sec) + (double)(t.tv_nsec - t0.tv_nsec) / 1e9; }
static double cpu(void) { struct rusage r; getrusage(RUSAGE_SELF, &r); return (double)(r.ru_utime.tv_sec + r.ru_stime.tv_sec) + (double)(r.ru_utime.tv_usec + r.ru_stime.tv_usec) / 1e6; }
#ifdef __APPLE__
static void say(const char *what) { struct rusage_info_v4 r; if (proc_pid_rusage(getpid(), RUSAGE_INFO_V4, (rusage_info_t *)&r)) memset(&r, 0, sizeof r); fprintf(stderr, "%6.2f s (%6.2f of processors, %4llu MB)  %s\n", now(), cpu(), r.ri_lifetime_max_phys_footprint >> 20, what); if (getenv("TX_MEM")) { malloc_statistics_t m; malloc_zone_statistics(NULL, &m); fprintf(stderr, "         now %llu MB; %zu MB in %u pieces, %zu MB held\n", r.ri_phys_footprint >> 20, m.size_in_use >> 20, m.blocks_in_use, m.size_allocated >> 20); } }	/* memory: the most so far, as Activity Monitor counts it */
#else
static void say(const char *what) {
    struct rusage r = {0};
    getrusage(RUSAGE_SELF, &r);
    fprintf(stderr, "%6.2f s (%6.2f CPU, %4ld MiB peak RSS)  %s\n",
            now(), cpu(), r.ru_maxrss >> 10, what);
}
#endif

/* ---- work for all cores ---- */
typedef struct { void (*f)(u32); u32 n; const u32 *order; atomic_uint next; } Pool;
static void *worker(void *x) { Pool *p = x; for (u32 k; (k = atomic_fetch_add(&p->next, 1)) < p->n; ) p->f(p->order ? p->order[k] : k); return NULL; }
static void each(u32 n, const u32 *order, void (*f)(u32)) {
    Pool p = { f, n, order, 0 }; int c = jobs < (int)n ? jobs : (int)n; pthread_t t[64]; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setstacksize(&a, 8 << 20);
    for (int k = 1; k < c; k++) if (pthread_create(&t[k], &a, worker, &p)) die("no thread"); worker(&p); for (int k = 1; k < c; k++) pthread_join(t[k], NULL);
}

static const char *sysroot; static char **libname; static u32 nlibname;
static u32 *rootv, nroots, rootcap, *missing, nmissing; static u32 *order;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER; static u32 misscap;
static char *slug(const char *n, char *o) { char *p = o; while (*n == '/') n++; for (; *n; n++) if (*n == '/') { *p++ = '_'; *p++ = '_'; } else *p++ = *n; while (p > o && p[-1] == '_') p--; *p = 0; return o; }
static int cmp_big(const void *a, const void *b) { size_t x = libs[*(const u32 *)a].im->n, y = libs[*(const u32 *)b].im->n; return x > y ? -1 : x < y ? 1 : cmp_u32(a, b); }

static void lib_open(u32 k) { Img *m = img_open(sysroot, libname[k]); libs[k].im = m && m->filetype == 6 ? m : NULL; }
static Prog *lib_load(u32 k) { Prog *P = prog_new(sysroot, libs[k].im->load); prog_load(P, libs[k].im->load, 1); return P; }
static void lib_missing(u32 k) { Prog *P = lib_load(k); prog_bind(P, NULL, 0, 1); pthread_mutex_lock(&mu); for (u32 i = 0; i < P->nmissing; i++) PUSH(missing, nmissing, misscap, P->missing[i]); pthread_mutex_unlock(&mu); prog_free(P); }
static u8 *todo; static Prog **fresh;
static void lib_find(u32 k) {
    if (!todo[k]) return; Lib *L = &libs[k]; Prog *P = fresh[k] = lib_load(k); prog_bind(P, missing, nmissing, 1); prog_own(P, 1);
    P->extra = xmalloc(L->nextra * 4 + 4); memcpy(P->extra, L->extra, L->nextra * 4); P->nextra = L->nextra; prog_discover(P); P->next = sort_uniq(P->ext, P->next); prog_plan(P);
}
static int by_str(const void *a, const void *b) { return strcmp(name_str(*(const u32 *)a), name_str(*(const u32 *)b)); }
static int has_func(const Prog *P, u32 a) { u32 lo = 0, hi = P->nfunc; while (lo < hi) { u32 m = (lo + hi) / 2; if (P->func[m] < a) lo = m + 1; else hi = m; } return lo < P->nfunc && P->func[lo] == a; }
static void find_libs(void) {
    libs = xcalloc(nlibname, sizeof(Lib)); each(nlibname, NULL, lib_open); u32 n = 0; for (u32 k = 0; k < nlibname; k++) if (libs[k].im) { libs[n].im = libs[k].im; libs[n].im->lib = &libs[n]; slug(libs[n].im->load, libs[n].slug); n++; } nlibs = n;
    order = xmalloc((n + 1) * 4); for (u32 k = 0; k < n; k++) order[k] = k; qsort(order, n, 4, cmp_big); libs_index(); say("libraries read");
    each(n, order, lib_missing); if (nmissing) { qsort(missing, nmissing, 4, by_str); u32 c = 1; for (u32 k = 1; k < nmissing; k++) if (missing[k] != missing[c - 1]) missing[c++] = missing[k]; nmissing = c; } say("missing symbols");
    for (u32 k = 0; k < nroots; k++) { Lib *L = lib_at(rootv[k]); if (L) PUSH(L->extra, L->nextra, L->extracap, rootv[k]); }
    todo = xmalloc(n); memset(todo, 1, n); fresh = xcalloc(n, sizeof *fresh);
    for (int round = 1; round < 8; round++) {
        each(n, order, lib_find); u32 more = 0; for (u32 k = 0; k < n; k++) if (todo[k]) { if (libs[k].p) prog_free(libs[k].p); libs[k].p = fresh[k]; } memset(todo, 0, n); u32 *had = xmalloc(n * 4); for (u32 k = 0; k < n; k++) had[k] = libs[k].nextra;
        for (u32 k = 0; k < n; k++) for (u32 i = 0; i < libs[k].p->next; i++) { u32 a = libs[k].p->ext[i]; Lib *L = lib_at(a); if (L && !has_func(L->p, a)) { u32 q = 0; while (q < L->nextra && L->extra[q] != a) q++; if (q < L->nextra) continue; PUSH(L->extra, L->nextra, L->extracap, a); u32 w = (u32)(L - libs); if (!todo[w]) { todo[w] = 1; more++; } } }
        free(had); char t[64]; snprintf(t, sizeof t, "round %d: %u libraries need more entry points", round, more); say(t); if (!more) break;
    }
}
static const char *plandir; static void lib_dump(u32 k) { char p[2048]; snprintf(p, sizeof p, "%s/%s.plan", plandir, libs[k].slug); prog_dump(libs[k].p, p); }
static void read_list(const char *path) { FILE *f = fopen(path, "r"); if (!f) die("cannot read %s", path); char l[1024]; u32 cap = 0; while (fgets(l, sizeof l, f)) { l[strcspn(l, "\r\n")] = 0; if (*l && *l != '#') PUSH(libname, nlibname, cap, xstrdup(l)); } fclose(f); }
/* Apple's installer disc has a system of its own (another SYSROOT): the libraries that are the same files there are the same libraries */
static void twins(const char *sr) {
    if (!strcmp(sr, sysroot)) return;
    for (u32 k = 0; k < nlibs; k++) { Img *a = libs[k].im, *b = img_open(sr, a->load); if (b && !b->lib && b->n == a->n && !memcmp(a->d, b->d, a->n)) b->lib = &libs[k]; }
}
static const char *cfmlist;				/* the containers that go with LaunchCFMApp */
static int is_cfm(const char *name) { const char *s = strrchr(name, '/'); return cfmlist && s && !strcmp(s, "/LaunchCFMApp"); }
static Prog *program(const char *sysroot, const char *name, const char *base) {	/* base: where its .roots, .libs, .cpatch are, without the ending */
    Prog *P = prog_new(sysroot, xstrdup(name)); if (prog_load(P, name, 1) == ~0u) die("no %s", name); char p[2048], l[1024]; int cfm = is_cfm(name);
    if (cfm) { pef_collect(sysroot, cfmlist); for (u32 k = 0; k < npef; k++) prog_add(P, pefs[k]); }
    snprintf(p, sizeof p, "%s.libs", base); FILE *f = fopen(p, "r"); if (f) { while (fgets(l, sizeof l, f)) { l[strcspn(l, "\r\n")] = 0; char *s = l; while (*s == ' ') s++; if (*s && img_open(sysroot, s)) { u32 k = 0; while (k < P->nby && strcmp(P->by[k].name, s)) k++; if (k == P->nby) prog_load(P, xstrdup(s), 0); } } fclose(f); }
    if (cfm) { char **b; u32 n = pef_bridges(sysroot, &b); for (u32 i = 0; i < n; i++) { u32 k = 0; while (k < P->nby && strcmp(P->by[k].name, b[i])) k++; if (k == P->nby) prog_load(P, b[i], 0); } }
    prog_bind(P, missing, nmissing, 0);
    snprintf(p, sizeof p, "%s.cpatch", base); f = fopen(p, "r"); if (f) { u32 cap = 0; char q[4096]; while (fgets(q, sizeof q, f)) { char *e; u32 a = (u32)strtoul(q, &e, 16); if (e == q || *q == '#') continue; char *g = strstr(e, "goto L_"); PUSH(P->patch, P->npatch, cap, a); PUSH(P->patch, P->npatch, cap, g ? (u32)strtoul(g + 7, NULL, 16) : strstr(e, "RETURN()") ? 1 : 0); } fclose(f); P->npatch /= 2; qsort(P->patch, P->npatch, 8, cmp_u32); }
    prog_own(P, 0); P->uses = xcalloc(nlibs + 1, 1); for (u32 i = 0; i < P->nim; i++) if (P->im[i].shared && P->im[i].im->lib) P->uses[P->im[i].im->lib - libs] = 1; snprintf(p, sizeof p, "%s.roots", base); P->extra = read_hex(p, &P->nextra); P->extracap = P->nextra;
    for (u32 i = 0; i < P->nim; i++) if (P->im[i].own && P->im[i].im->lib) { Prog *L = P->im[i].im->lib->p; for (u32 k = 0; k < L->nfunc; k++) PUSH(P->extra, P->nextra, P->extracap, L->func[k]); }
    prog_discover(P); prog_plan(P); return P;
}
/* --batch FILE DIR: lines "name <tab> sysroot <tab> program <tab> base [<tab> finished file]"; every program's plan to DIR/name.plan */
typedef struct { char *id, *sr, *name, *base, *out; size_t size; } Job; static Job *job; static u32 njob; static const char *jobdir; static atomic_ullong jin; static atomic_uint jf, own_lib; static int maps;
static int cmp_job(const void *a, const void *b) { size_t x = ((const Job *)a)->size, y = ((const Job *)b)->size; return x > y ? -1 : x < y; }
static void read_jobs(const char *path) {
    FILE *f = fopen(path, "r"); if (!f) die("cannot read %s", path); char l[8192]; u32 cap = 0;
    while (fgets(l, sizeof l, f)) { l[strcspn(l, "\r\n")] = 0; char *q[5] = { 0 }, *s = l; int n = 0; while (n < 5 && s) { q[n++] = strsep(&s, "\t"); } if (n < 4) continue; Job j = { xstrdup(q[0]), xstrdup(q[1]), xstrdup(q[2]), xstrdup(q[3]), q[4] && *q[4] ? xstrdup(q[4]) : NULL, 0 }; char p[2048]; struct stat st; if (stat(lib_path(j.sr, j.name, p, sizeof p), &st)) die("no %s", p); j.size = (size_t)st.st_size; if (is_cfm(j.name)) j.size = ~(size_t)0; PUSH(job, njob, cap, j); }
    fclose(f); qsort(job, njob, sizeof *job, cmp_job); for (u32 k = 0; k < njob; k++) { u32 i = 0; while (i < k && strcmp(job[i].sr, job[k].sr)) i++; if (i == k) twins(job[k].sr); else job[k].sr = job[i].sr; }
}
static void generate(Prog *P, Out *o) { World W = prog_world(P); gen_prelude(o); for (u32 k = 0; k < P->nfn; k++) { prog_fn = &P->fn[k]; gen_fn(&W, prog_fn, o); } prog_fn = NULL; }
static int listeh;
static void job_one(u32 k) {
    Job *j = &job[k]; Prog *P = program(j->sr, j->name, j->base); jin += P->insns; jf += P->nfn; for (u32 i = 1; i < P->nim; i++) own_lib += P->im[i].own;
    if (jobdir) { char p[2048]; snprintf(p, sizeof p, "%s/%s.plan", jobdir, j->id); prog_dump(P, p); }
    if (listeh) for (u32 i = 0; i < P->nfn; i++) { u32 off; prog_fn = &P->fn[i]; int e = prog_ehfrags(P, P->fn[i].entry[0], &off); if (e) printf("eh %s %08x %d %u\n", j->name, P->fn[i].entry[0], e, off); }
    /* the big programs one after the other, small ones beside them: all at once they would need 100 MB more */
    static u64 busy; static pthread_cond_t less = PTHREAD_COND_INITIALIZER; static u64 most; pthread_mutex_lock(&mu); if (!most) most = getenv("TX_BIG") ? strtoull(getenv("TX_BIG"), NULL, 0) : 700000; while (busy && busy + P->insns > most) pthread_cond_wait(&less, &mu); busy += P->insns; pthread_mutex_unlock(&mu); u64 mine = P->insns;
    if (j->out) { Out o = { 0 }; char p[2100]; snprintf(p, sizeof p, "%s.patch.o", j->base); generate(P, &o); prog_write(P, &o, p, j->out, is_cfm(j->name), maps); free(o.code); free(o.rel); free(o.sym); free(o.crsites.v); } prog_free(P); if (mine > 60000) gen_free_scratch();		/* what a big one needed is not kept for the small ones */
    pthread_mutex_lock(&mu); busy -= mine; pthread_cond_broadcast(&less); pthread_mutex_unlock(&mu);
}
static void lib_gen(u32 k) { Lib *L = &libs[k]; generate(L->p, &L->out); free(L->p->fn); free(L->p->pool); free(L->p->ftab); L->p->fn = NULL; L->p->pool = NULL; L->p->ftab = NULL; L->p->nfn = 0; gen_free_scratch(); }
int main(int argc, char **argv) {
#ifdef __APPLE__
    /* the system's malloc keeps hundreds of MB of what was freed for later, unless it is told not to, and that is only possible before a program starts */
    if (!getenv("MallocSpaceEfficient")) { char p[4096]; u32 n = sizeof p; extern int _NSGetExecutablePath(char *, u32 *); setenv("MallocSpaceEfficient", "1", 1); setenv("MallocLargeCache", "0", 1); if (!_NSGetExecutablePath(p, &n)) execv(p, argv); }
    clock_gettime(CLOCK_MONOTONIC, &t0); size_t l = sizeof jobs; if (sysctlbyname("hw.ncpu", &jobs, &l, NULL, 0) || jobs < 1) jobs = 4; if (jobs > 12) jobs = 12; /* more only costs memory */ if (getenv("TX_JOBS")) jobs = atoi(getenv("TX_JOBS"));
#else
    clock_gettime(CLOCK_MONOTONIC, &t0);
    jobs = sysconf(_SC_NPROCESSORS_ONLN);
    if (jobs > 12) jobs = 12;
    if (getenv("TX_JOBS")) jobs = atoi(getenv("TX_JOBS"));
#endif
    if (jobs < 1 || jobs > 64) die("TX_JOBS must be 1..64");
    const char *pos[2], *rtd = NULL, *libout = NULL; int np = 0; for (int k = 1; k < argc; k++) if (!strcmp(argv[k], "--roots")) { u32 n, *v = read_hex(argv[++k], &n); for (u32 i = 0; i < n; i++) PUSH(rootv, nroots, rootcap, v[i]); free(v); } else if (!strcmp(argv[k], "--cfm")) cfmlist = argv[++k]; else if (!strcmp(argv[k], "--rt")) rtd = argv[++k]; else if (!strcmp(argv[k], "--libs")) libout = argv[++k]; else if (!strcmp(argv[k], "--maps")) maps = 1; else if (!strcmp(argv[k], "--eh")) listeh = 1; else if (!strcmp(argv[k], "--plans")) plandir = argv[++k]; else if (!strcmp(argv[k], "--plan")) k += 3; else if (!strcmp(argv[k], "--batch")) k += 2; else if (np < 2) pos[np++] = argv[k];
    if (np < 2) { fprintf(stderr, "usage: tx [--roots FILE]... SYSROOT LIBLIST\n"); return 2; } sysroot = pos[0]; read_list(pos[1]); nroots = sort_uniq(rootv, nroots); find_libs(); if (plandir) { mkdir(plandir, 0777); each(nlibs, order, lib_dump); say("plans written"); }
    u64 in = 0; u32 fs = 0; for (u32 k = 0; k < nlibs; k++) { in += libs[k].p->insns; fs += libs[k].p->nfunc; } fprintf(stderr, "%u libraries, %u entries, %llu instructions, %u names missing\n", nlibs, fs, in, nmissing);
    if (libout) { if (!rtd) die("--libs needs --rt"); rt_load(rtd); each(nlibs, order, lib_gen); say("libraries translated"); libs_layout(); libs_open(libout); each(nlibs, order, lib_place); libs_close(libout); say("libraries written"); }
    for (int k = 1; k < argc; k++) if (!strcmp(argv[k], "--plan") && k + 3 < argc) { double a = now(); Prog *P = program(sysroot, argv[k + 1], argv[k + 2]); fprintf(stderr, "%s: %u entries, %u functions, %llu instructions, %.2f s\n", argv[k + 1], P->nfunc, P->nfn, P->insns, now() - a); prog_dump(P, argv[k + 3]); k += 3; }
    for (int k = 1; k < argc; k++) if (!strcmp(argv[k], "--batch") && k + 2 < argc) { read_jobs(argv[k + 1]); jobdir = strcmp(argv[k + 2], "-") ? argv[k + 2] : NULL; if (jobdir) mkdir(jobdir, 0777); say("programs listed"); each(njob, NULL, job_one); fprintf(stderr, "%u programs, %u functions, %llu instructions, %u libraries translated for one program\n", njob, jf, jin, own_lib); k += 2; }
    say("done"); return 0;
}
