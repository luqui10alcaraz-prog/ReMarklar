/* memory of the translator (compiled in front of every file). macOS's own allocator keeps big blocks that were freed for later use: on Big Sur and for
 * Intel programs that was 300 MB too much. Here big blocks come straight from the system and go straight back. */
#ifndef TL_MEM
#define TL_MEM
#ifdef __APPLE__
#include <malloc/malloc.h>
#endif
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
typedef struct { size_t n, cap; } TlHead;		/* in front of every block; cap: the bytes from mmap, 0 = an ordinary block */
enum { TL_BIG = 48 << 10, TL_ROOM = 192 << 10, TL_PAGE = 16 << 10 };
static inline void *tl_malloc(size_t n) {
	size_t t = n + sizeof(TlHead); TlHead *h; if (t < n) return NULL;
	if (t < TL_BIG) { h = (malloc)(t); if (!h) return NULL; h->cap = 0; }
	else { if (t >= TL_ROOM) t = t * 16 < t + (1ull << 30) ? t * 16 : t + (1ull << 30);		/* room to grow in place: addresses cost nothing until they are used */
		t = (t + TL_PAGE - 1) & ~(size_t)(TL_PAGE - 1); h = mmap(NULL, t, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0); if (h == MAP_FAILED) return NULL; h->cap = t; }
	h->n = n; return h + 1; }
static inline void tl_free(void *p) { if (!p) return; TlHead *h = (TlHead *)p - 1; if (h->cap) munmap(h, h->cap); else (free)(h); }
static inline void *tl_calloc(size_t a, size_t b) { size_t n; if (__builtin_mul_overflow(a, b, &n)) return NULL; void *p = tl_malloc(n); if (p && !((TlHead *)p - 1)->cap) memset(p, 0, n); return p; }
static inline void *tl_realloc(void *p, size_t n) {
	if (!p) return tl_malloc(n); TlHead *h = (TlHead *)p - 1; size_t t = n + sizeof(TlHead);
	if (!h->cap && t < TL_BIG) { h = (realloc)(h, t); if (!h) return NULL; h->n = n; return h + 1; }
	if (h->cap && t <= h->cap && t >= TL_BIG) { size_t c = (t + TL_PAGE - 1) & ~(size_t)(TL_PAGE - 1); if (n < h->n / 2) { munmap((char *)h + c, h->cap - c); h->cap = c; } h->n = n; return p; }
	void *q = tl_malloc(n); if (!q) return NULL; memcpy(q, p, h->n < n ? h->n : n); tl_free(p); return q; }
static inline char *tl_strndup(const char *s, size_t n) { n = strnlen(s, n); char *p = tl_malloc(n + 1); if (p) { memcpy(p, s, n); p[n] = 0; } return p; }
#undef strndup
#define malloc(n) tl_malloc(n)
#define calloc(a, b) tl_calloc(a, b)
#define realloc(p, n) tl_realloc(p, n)
#define free(p) tl_free(p)
#define strndup(s, n) tl_strndup(s, n)
#endif
