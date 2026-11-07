// Runtime for translated x86_64 images: loading, Objective-C registration,
// and the bridges between the SysV x86_64 convention (translated code) and
// the native one (everything else), both ways.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <objc/objc-exception.h>
#include <ffi/ffi.h>
#include <dlfcn.h>
#include <pthread.h>
#include <sys/mman.h>
#include <execinfo.h>
#include "xl.h"

#define LOG(...) xl_log(__VA_ARGS__)
int xl_verbose = -1;   // also set by the test driver (`trace`)
static void xl_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void xl_log(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	fprintf(stderr, "xl: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
	va_end(ap);
}
static int verbose(void)
{
	if (xl_verbose < 0)
		xl_verbose = getenv("XL_VERBOSE") ? atoi(getenv("XL_VERBOSE")) : 0;
	return xl_verbose;
}

static pthread_mutex_t xl_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER;
static XLImage *xl_images;

// ---------------------------------------------------------------------------
// hash map: uint64 -> pointer
typedef struct { uint64_t key; void *val; } HEnt;
typedef struct { HEnt *e; size_t cap, n; } HMap;
static void *hget(HMap *m, uint64_t k)
{
	if (!m->cap)
		return NULL;
	size_t i = (k * 0x9E3779B97F4A7C15ULL) >> 20;
	for (;; i++) {
		HEnt *e = &m->e[i & (m->cap - 1)];
		if (!e->key)
			return NULL;
		if (e->key == k)
			return e->val;
	}
}
static void hput(HMap *m, uint64_t k, void *v)
{
	if ((m->n + 1) * 2 > m->cap) {
		HMap n = {calloc(m->cap ? m->cap * 2 : 1024, sizeof(HEnt)), m->cap ? m->cap * 2 : 1024, 0};
		for (size_t i = 0; i < m->cap; i++)
			if (m->e[i].key)
				hput(&n, m->e[i].key, m->e[i].val);
		free(m->e);
		*m = n;
	}
	size_t i = (k * 0x9E3779B97F4A7C15ULL) >> 20;
	for (;; i++) {
		HEnt *e = &m->e[i & (m->cap - 1)];
		if (!e->key || e->key == k) {
			if (!e->key)
				m->n++;
			e->key = k;
			e->val = v;
			return;
		}
	}
}

static HMap closures;     // native entry address -> XLFunc
static HMap classmap;     // class_t / metaclass_t address -> Class
static HMap protomap;     // protocol_t address -> Protocol
static HMap sigcache;     // hash of encoding -> XLSigInfo

// ---------------------------------------------------------------------------
// CPU per thread
static pthread_key_t cpu_key;
static __thread XLCPU *tls_cpu;
static void cpu_free(void *p)
{
	XLCPU *c = p;
	munmap(c->stack_lo, c->stack_hi - c->stack_lo);
	free(c);
}
XLCPU *xl_cpu(void)
{
	if (tls_cpu)
		return tls_cpu;
	static dispatch_once_t once;
	dispatch_once(&once, ^{ pthread_key_create(&cpu_key, cpu_free); });
	XLCPU *c = calloc(1, sizeof(XLCPU));
	size_t sz = 16 << 20;
	c->stack_lo = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	c->stack_hi = c->stack_lo + sz;
	c->r[RSP] = (uint64_t)c->stack_hi - 64;
	tls_cpu = c;
	pthread_setspecific(cpu_key, c);
	return c;
}

// ---------------------------------------------------------------------------
// type encodings
enum { CL_NONE, CL_INT, CL_SSE, CL_MEM };
typedef struct XLType {
	char kind;          // 'i' integer, 'f' float, 'd' double, 'v' void, 's' struct
	char sign;
	size_t size, align;
	int nf;
	struct XLType **f;  // struct fields
	size_t *off;
	ffi_type *ffi;
	int cls[2];         // SysV classes of the eightbytes, or CL_MEM
} XLType;

static XLType T_void = {'v', 0, 0, 1};
static XLType *mk_scalar(char kind, char sign, size_t size)
{
	static XLType cache[256][2][9];
	XLType *t = &cache[(unsigned char)kind][sign ? 1 : 0][size];
	if (t->kind)
		return t;
	t->kind = kind;
	t->sign = sign;
	t->size = size;
	t->align = size;
	if (kind == 'f')
		t->ffi = &ffi_type_float;
	else if (kind == 'd')
		t->ffi = &ffi_type_double;
	else
		switch (size) {
		case 1: t->ffi = sign ? &ffi_type_sint8 : &ffi_type_uint8; break;
		case 2: t->ffi = sign ? &ffi_type_sint16 : &ffi_type_uint16; break;
		case 4: t->ffi = sign ? &ffi_type_sint32 : &ffi_type_uint32; break;
		default: t->ffi = sign ? &ffi_type_sint64 : &ffi_type_uint64; break;
		}
	t->cls[0] = (kind == 'f' || kind == 'd') ? CL_SSE : CL_INT;
	t->cls[1] = CL_NONE;
	return t;
}

static const char *skip_quals(const char *p)
{
	while (*p && strchr("rnNoORVAj+", *p))
		p++;
	return p;
}

static const char *skip_digits(const char *p)
{
	while (*p == '-' || (*p >= '0' && *p <= '9'))
		p++;
	return p;
}

static void classify(XLType *t);
static XLType *parse_type(const char **pp);

static XLType *parse_struct(const char **pp, char close)
{
	const char *p = *pp + 1;
	// name
	while (*p && *p != '=' && *p != close)
		p++;
	XLType *t = calloc(1, sizeof(XLType));
	t->kind = 's';
	t->align = 1;
	if (*p == close) {   // opaque
		*pp = p + 1;
		t->size = 0;
		classify(t);
		return t;
	}
	p++;
	XLType *fs[64];
	int n = 0;
	while (*p && *p != close) {
		if (*p == '"') {  // field name
			p = strchr(p + 1, '"') + 1;
			continue;
		}
		XLType *f = parse_type(&p);
		if (n < 64)
			fs[n++] = f;
	}
	*pp = *p ? p + 1 : p;
	t->nf = n;
	t->f = malloc(sizeof(XLType *) * (n ? n : 1));
	t->off = malloc(sizeof(size_t) * (n ? n : 1));
	size_t off = 0;
	for (int i = 0; i < n; i++) {
		size_t al = fs[i]->align ? fs[i]->align : 1;
		if (close == ')')
			off = 0;
		else
			off = (off + al - 1) & ~(al - 1);
		t->f[i] = fs[i];
		t->off[i] = off;
		if (close == ')')
			t->size = fs[i]->size > t->size ? fs[i]->size : t->size;
		else
			off += fs[i]->size;
		if (al > t->align)
			t->align = al;
	}
	if (close != ')')
		t->size = off;
	t->size = (t->size + t->align - 1) & ~(t->align - 1);
	// ffi description
	t->ffi = calloc(1, sizeof(ffi_type));
	t->ffi->type = FFI_TYPE_STRUCT;
	if (close == ')' || n == 0) {
		// unions and empty structs: as an array of bytes of the right size
		size_t words = (t->size + 7) / 8;
		t->ffi->elements = calloc(words + 1, sizeof(ffi_type *));
		for (size_t i = 0; i < words; i++)
			t->ffi->elements[i] = &ffi_type_uint64;
	} else {
		t->ffi->elements = calloc(n + 1, sizeof(ffi_type *));
		for (int i = 0; i < n; i++)
			t->ffi->elements[i] = fs[i]->ffi;
	}
	classify(t);
	return t;
}

static XLType *parse_type(const char **pp)
{
	const char *p = skip_quals(*pp);
	XLType *t;
	char ch = *p++;
	switch (ch) {
	case 'c': t = mk_scalar('i', 1, 1); break;
	case 'C': t = mk_scalar('i', 0, 1); break;
	case 'B': t = mk_scalar('i', 0, 1); break;
	case 's': t = mk_scalar('i', 1, 2); break;
	case 'S': t = mk_scalar('i', 0, 2); break;
	case 'i': t = mk_scalar('i', 1, 4); break;
	case 'I': t = mk_scalar('i', 0, 4); break;
	case 'l': t = mk_scalar('i', 1, 8); break;   // long is 64-bit on LP64
	case 'L': t = mk_scalar('i', 0, 8); break;
	case 'q': t = mk_scalar('i', 1, 8); break;
	case 'Q': t = mk_scalar('i', 0, 8); break;
	case 'f': t = mk_scalar('f', 1, 4); break;
	case 'd': t = mk_scalar('d', 1, 8); break;
	case 'D': t = mk_scalar('d', 1, 8); break;   // long double: not expected
	case 'v': t = &T_void; break;
	case '@':
		if (*p == '?')
			p++;
		else if (*p == '"')
			p = strchr(p + 1, '"') + 1;
		t = mk_scalar('i', 0, 8);
		break;
	case '#': case ':': case '*': case '%': case '?':
		t = mk_scalar('i', 0, 8);
		break;
	case '^': {
		const char *q = p;
		parse_type(&q);
		p = q;
		t = mk_scalar('i', 0, 8);
		break;
	}
	case 'b':
		p = skip_digits(p);
		t = mk_scalar('i', 0, 4);
		break;
	case '[': {
		int n = (int)strtol(p, (char **)&p, 10);
		XLType *e = parse_type(&p);
		if (*p == ']')
			p++;
		t = calloc(1, sizeof(XLType));
		t->kind = 's';
		t->nf = n;
		t->f = malloc(sizeof(XLType *) * (n ? n : 1));
		t->off = malloc(sizeof(size_t) * (n ? n : 1));
		for (int i = 0; i < n; i++) {
			t->f[i] = e;
			t->off[i] = e->size * i;
		}
		t->size = e->size * n;
		t->align = e->align;
		t->ffi = calloc(1, sizeof(ffi_type));
		t->ffi->type = FFI_TYPE_STRUCT;
		t->ffi->elements = calloc(n + 1, sizeof(ffi_type *));
		for (int i = 0; i < n; i++)
			t->ffi->elements[i] = e->ffi;
		classify(t);
		break;
	}
	case '{':
		p--;
		t = parse_struct(&p, '}');
		break;
	case '(':
		p--;
		t = parse_struct(&p, ')');
		break;
	default:
		t = mk_scalar('i', 0, 8);
		break;
	}
	*pp = skip_digits(p);
	return t;
}

static void classify_into(XLType *t, size_t base, int *cls)
{
	if (t->kind == 's') {
		for (int i = 0; i < t->nf; i++)
			classify_into(t->f[i], base + t->off[i], cls);
		if (t->nf == 0 && t->size)
			for (size_t o = 0; o < t->size; o += 8)
				if ((base + o) / 8 < 2)
					cls[(base + o) / 8] = CL_INT;
		return;
	}
	if (t->kind == 'v')
		return;
	int k = (base / 8) < 2 ? (int)(base / 8) : 1;
	int c = (t->kind == 'f' || t->kind == 'd') ? CL_SSE : CL_INT;
	if (cls[k] == CL_NONE || cls[k] == CL_SSE)
		cls[k] = c == CL_INT ? CL_INT : (cls[k] == CL_NONE ? CL_SSE : cls[k]);
}

static void classify(XLType *t)
{
	t->cls[0] = t->cls[1] = CL_NONE;
	if (t->size > 16) {
		t->cls[0] = CL_MEM;
		return;
	}
	if (t->kind != 's') {
		t->cls[0] = (t->kind == 'f' || t->kind == 'd') ? CL_SSE : (t->kind == 'v' ? CL_NONE : CL_INT);
		return;
	}
	classify_into(t, 0, t->cls);
	if (t->size > 8 && t->cls[1] == CL_NONE)
		t->cls[1] = CL_INT;
	if (t->size && t->cls[0] == CL_NONE)
		t->cls[0] = CL_INT;
}

typedef struct XLSigInfo {
	XLType *ret;
	int nargs;
	XLType *args[32];
	ffi_type *fargs[32];
	ffi_cif cif;
	int cif_ok;
} XLSigInfo;

static uint64_t strhash(const char *s)
{
	uint64_t h = 1469598103934665603ULL;
	while (*s)
		h = (h ^ (unsigned char)*s++) * 1099511628211ULL;
	return h | 1;
}

// A method type string ("v24@0:8@16"), parsed and with its ffi call
// description prepared.
static XLSigInfo *sig_for_method_types(const char *types)
{
	uint64_t h = strhash(types);
	pthread_mutex_lock(&xl_lock);
	XLSigInfo *si = hget(&sigcache, h);
	if (!si) {
		si = calloc(1, sizeof(XLSigInfo));
		const char *p = types;
		si->ret = parse_type(&p);
		while (*p && si->nargs < 32) {
			si->args[si->nargs] = parse_type(&p);
			si->fargs[si->nargs] = si->args[si->nargs]->ffi;
			si->nargs++;
		}
		si->cif_ok = ffi_prep_cif(&si->cif, FFI_DEFAULT_ABI, si->nargs, si->ret->kind == 'v' ? &ffi_type_void : si->ret->ffi, si->fargs) == FFI_OK;
		hput(&sigcache, h, si);
	}
	pthread_mutex_unlock(&xl_lock);
	return si;
}

// ---------------------------------------------------------------------------
// SysV argument passing
static const int GREG[6] = {RDI, RSI, RDX, RCX, R8, R9};

typedef struct { XLCPU *c; int gi, xi; uint64_t sp; } SysvIn;
static __thread char xl_cur_call[256];

static void sysv_read(SysvIn *in, XLType *t, void *dst)
{
	size_t size = t->size;
	if (t->cls[0] != CL_MEM) {
		int ni = (t->cls[0] == CL_INT) + (t->cls[1] == CL_INT);
		int ns = (t->cls[0] == CL_SSE) + (t->cls[1] == CL_SSE);
		if (in->gi + ni <= 6 && in->xi + ns <= 8) {
			for (int k = 0; k < 2 && k * 8 < (int)size; k++) {
				uint64_t v = t->cls[k] == CL_SSE ? in->c->x[in->xi++].q[0] : in->c->r[GREG[in->gi++]];
				memcpy((char *)dst + k * 8, &v, size - k * 8 < 8 ? size - k * 8 : 8);
			}
			return;
		}
	}
	if (t->align > 8)
		in->sp = (in->sp + 15) & ~15ULL;
	if (in->sp + size > (uint64_t)in->c->stack_hi || in->sp < (uint64_t)in->c->stack_lo) {
		LOG("stack argument outside the stack (%zu bytes) in %s", size, xl_cur_call);
		abort();
	}
	memcpy(dst, (void *)in->sp, size);
	in->sp += (size + 7) & ~7ULL;
}

// a scalar read the way variadic arguments are passed
static uint64_t sysv_read_int(SysvIn *in)
{
	if (in->gi < 6)
		return in->c->r[GREG[in->gi++]];
	uint64_t v = *(uint64_t *)in->sp;
	in->sp += 8;
	return v;
}
static double sysv_read_double(SysvIn *in)
{
	if (in->xi < 8)
		return in->c->x[in->xi++].f64[0];
	double v = *(double *)in->sp;
	in->sp += 8;
	return v;
}

static void sysv_set_ret(XLCPU *c, XLType *t, const void *src)
{
	if (t->kind == 'v')
		return;
	int ri = 0, xi = 0;
	for (int k = 0; k < 2 && k * 8 < (int)t->size; k++) {
		uint64_t v = 0;
		size_t n = t->size - k * 8 < 8 ? t->size - k * 8 : 8;
		memcpy(&v, (const char *)src + k * 8, n);
		if (t->cls[k] == CL_SSE) {
			c->x[xi].q[0] = v;
			c->x[xi++].q[1] = 0;
		} else {
			if (t->kind == 'i' && t->sign && n < 8)   // keep the sign in the upper bits too
				v = (uint64_t)((int64_t)(v << (64 - 8 * n)) >> (64 - 8 * n));
			c->r[ri++ ? RDX : RAX] = v;
		}
	}
}

typedef struct { XLCPU *c; int gi, xi; uint8_t stk[512]; size_t ns; } SysvOut;

static void sysv_write(SysvOut *o, XLType *t, const void *src)
{
	size_t size = t->size;
	if (t->cls[0] != CL_MEM) {
		int ni = (t->cls[0] == CL_INT) + (t->cls[1] == CL_INT);
		int ns = (t->cls[0] == CL_SSE) + (t->cls[1] == CL_SSE);
		if (o->gi + ni <= 6 && o->xi + ns <= 8) {
			for (int k = 0; k < 2 && k * 8 < (int)size; k++) {
				uint64_t v = 0;
				memcpy(&v, (const char *)src + k * 8, size - k * 8 < 8 ? size - k * 8 : 8);
				if (t->kind == 'i' && t->sign && size < 8)
					v = (uint64_t)((int64_t)(v << (64 - 8 * size)) >> (64 - 8 * size));
				if (t->cls[k] == CL_SSE) {
					o->c->x[o->xi].q[0] = v;
					o->c->x[o->xi++].q[1] = 0;
				} else
					o->c->r[GREG[o->gi++]] = v;
			}
			return;
		}
	}
	if (t->align > 8)
		o->ns = (o->ns + 15) & ~15UL;
	if (o->ns + size > sizeof o->stk)
		abort();
	memcpy(o->stk + o->ns, src, size);
	o->ns += (size + 7) & ~7UL;
}

// Runs a translated function: stack arguments copied below rsp, a return
// address pushed; restores rsp afterwards.
static void run_translated(XLCPU *c, XLFunc *f, const uint8_t *stk, size_t ns)
{
	uint64_t sp = c->r[RSP];
	uint64_t nsp = (sp - ns) & ~15ULL;
	if (ns)
		memcpy((void *)nsp, stk, ns);
	nsp -= 8;
	*(uint64_t *)nsp = 0xdeadbeefcafeULL;
	c->r[RSP] = nsp;
	@try {
		f->fn(c);
	} @finally {
		c->r[RSP] = sp;
	}
}

// ---------------------------------------------------------------------------
// native -> translated: libffi closures
typedef struct XLThunk {
	XLFunc *f;
	XLSigInfo *si;   // NULL: generic (8 integer and 8 double arguments)
	ffi_closure *closure;
	void *code;
} XLThunk;

static ffi_cif generic_cif;
static ffi_type *generic_args[16];

static void closure_entry(ffi_cif *cif, void *ret, void **args, void *ud)
{
	XLThunk *t = ud;
	XLCPU *c = xl_cpu();
	if (verbose() > 3)
		LOG("enter %s", t->f->name);
	uint64_t saved[16];
	XMM savedx[2];
	memcpy(saved, c->r, sizeof saved);
	memcpy(savedx, c->x, sizeof savedx);
	if (!t->si) {
		for (int i = 0; i < 6; i++)
			c->r[GREG[i]] = *(uint64_t *)args[i];
		uint8_t stk[16];
		memcpy(stk, args[6], 8);
		memcpy(stk + 8, args[7], 8);
		for (int i = 0; i < 8; i++) {
			c->x[i].f64[0] = *(double *)args[8 + i];
			c->x[i].q[1] = 0;
		}
		c->r[RAX] = 8;
		run_translated(c, t->f, stk, 16);
		*(uint64_t *)ret = c->r[RAX];
	} else {
		XLSigInfo *si = t->si;
		SysvOut o = {c, 0, 0, {0}, 0};
		int mem = si->ret->kind != 'v' && si->ret->cls[0] == CL_MEM;
		if (mem)
			c->r[GREG[o.gi++]] = (uint64_t)ret;
		for (int i = 0; i < si->nargs; i++)
			sysv_write(&o, si->args[i], args[i]);
		c->r[RAX] = o.xi;
		run_translated(c, t->f, o.stk, o.ns);
		if (!mem && si->ret->kind != 'v') {
			uint64_t buf[2] = {0, 0};
			int ri = 0, xi = 0;
			for (int k = 0; k < 2 && k * 8 < (int)si->ret->size; k++)
				buf[k] = si->ret->cls[k] == CL_SSE ? c->x[xi++].q[0] : c->r[ri++ ? RDX : RAX];
			if (si->ret->kind == 'i' && si->ret->size < 8) {
				// ffi wants integral results widened to a full register
				uint64_t v = buf[0];
				int bits = (int)si->ret->size * 8;
				v = si->ret->sign ? (uint64_t)((int64_t)(v << (64 - bits)) >> (64 - bits)) : (v & ((1ULL << bits) - 1));
				*(ffi_arg *)ret = (ffi_arg)v;
			} else
				memcpy(ret, buf, si->ret->size);
		}
	}
	// callee-saved registers belong to whoever called the native code
	c->r[RBX] = saved[RBX]; c->r[RBP] = saved[RBP];
	c->r[R12] = saved[R12]; c->r[R13] = saved[R13]; c->r[R14] = saved[R14]; c->r[R15] = saved[R15];
}

static void *make_thunk(XLFunc *f, XLSigInfo *si)
{
	static int inited;
	if (!inited) {
		for (int i = 0; i < 8; i++)
			generic_args[i] = &ffi_type_uint64;
		for (int i = 8; i < 16; i++)
			generic_args[i] = &ffi_type_double;
		ffi_prep_cif(&generic_cif, FFI_DEFAULT_ABI, 16, &ffi_type_uint64, generic_args);
		inited = 1;
	}
	if (si && !si->cif_ok)
		si = NULL;
	XLThunk *t = calloc(1, sizeof(XLThunk));
	t->f = f;
	t->si = si;
	t->closure = ffi_closure_alloc(sizeof(ffi_closure), &t->code);
	if (ffi_prep_closure_loc(t->closure, si ? &si->cif : &generic_cif, closure_entry, t, t->code) != FFI_OK) {
		LOG("cannot make a closure for %s", f->name);
		abort();
	}
	hput(&closures, (uint64_t)t->code, f);
	return t->code;
}

void *xl_fp(XLFunc *f)
{
	if (f->closure)
		return f->closure;
	pthread_mutex_lock(&xl_lock);
	if (!f->closure)
		f->closure = make_thunk(f, NULL);
	pthread_mutex_unlock(&xl_lock);
	return f->closure;
}

static void *method_imp(XLFunc *f, const char *types)
{
	pthread_mutex_lock(&xl_lock);
	void *code = make_thunk(f, sig_for_method_types(types));
	pthread_mutex_unlock(&xl_lock);
	return code;
}

// ---------------------------------------------------------------------------
// address lookup
static XLImage *image_for(uint64_t a)
{
	for (XLImage *im = xl_images; im; im = im->next)
		if (a >= (uint64_t)im->mem && a < (uint64_t)im->mem + im->size)
			return im;
	return NULL;
}

static XLFunc *func_at(XLImage *im, uint64_t orig)
{
	size_t lo = 0, hi = im->nfuncs;
	while (lo < hi) {
		size_t mid = (lo + hi) / 2;
		if (im->funcs[mid].addr < orig)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo < im->nfuncs && im->funcs[lo].addr == orig)
		return &im->funcs[lo];
	return NULL;
}

XLFunc *xl_lookup(uint64_t a)
{
	XLFunc *f = hget(&closures, a);
	if (f)
		return f;
	XLImage *im = image_for(a);
	if (im)
		return func_at(im, a - *im->slide);
	return NULL;
}

// ---------------------------------------------------------------------------
// translated -> native
extern void xl_native_generic(void *fn, const uint64_t *ints, const double *dbls, const uint64_t *stack, size_t nstack, uint64_t *out);

static void call_generic(XLCPU *c, uint64_t target)
{
	uint64_t ints[8], out[4];
	double d[8];
	for (int i = 0; i < 6; i++)
		ints[i] = c->r[GREG[i]];
	uint64_t *sp = (uint64_t *)c->r[RSP];
	ints[6] = sp[0];
	ints[7] = sp[1];
	for (int i = 0; i < 8; i++)
		d[i] = c->x[i].f64[0];
	xl_native_generic((void *)target, ints, d, sp + 2, 8, out);
	c->r[RAX] = out[0];
	c->r[RDX] = out[1];
	c->x[0].q[0] = out[2];
	c->x[1].q[0] = out[3];
}

void xl_call(XLCPU *c, uint64_t target)
{
	XLFunc *f = xl_lookup(target);
	if (f) {
		c->r[RSP] -= 8;
		*(uint64_t *)c->r[RSP] = 0xdeadbeefcafeULL;
		f->fn(c);
		return;
	}
	if (target == (uint64_t)objc_msgSend) {
		xl_msgsend(c, XL_MSG_NORMAL);
		return;
	}
	if (!target) {
		LOG("call to address 0");
		xl_trap(c, 0);
	}
	if (verbose() > 1)
		LOG("generic native call %p", (void *)target);
	call_generic(c, target);
}

void xl_jump(XLCPU *c, uint64_t target)
{
	XLFunc *f = xl_lookup(target);
	if (f) {
		f->fn(c);
		return;
	}
	// native: our return address goes, so its stack arguments are at rsp
	c->r[RSP] += 8;
	xl_call(c, target);
}

// variadic arguments described by a printf/NSString format
static int format_args(const char *fmt, int objc, SysvIn *in, ffi_type **types, uint64_t *vals, int max)
{
	int n = 0;
	for (const char *p = fmt; p && *p && n < max; p++) {
		if (*p != '%')
			continue;
		p++;
		if (*p == '%')
			continue;
		// flags, width, precision, positional
		int lmod = 0, hmod = 0, isq = 0, supp = 0;
		for (;; p++) {
			if (strchr("-+ #0'123456789.$", *p))
				continue;
			if (*p == '*' && objc == 2) {
				supp = 1;   // scanf: assignment suppressed, no argument
				continue;
			}
			if (*p == '*') {
				types[n] = &ffi_type_sint32;
				vals[n++] = sysv_read_int(in);
				continue;
			}
			break;
		}
		for (;; p++) {
			if (*p == 'l') lmod++;
			else if (*p == 'h') hmod++;
			else if (*p == 'q' || *p == 'j' || *p == 'z' || *p == 't') isq = 1;
			else if (*p == 'L') lmod = 2;
			else break;
		}
		char conv = *p;
		if (!conv)
			break;
		if (objc == 2) {
			// scanf: every conversion stores through a pointer
			if (conv == '[')
				while (p[1] && p[1] != ']') p++;
			if (conv == '[' && p[1]) p++;
			if (supp || conv == '%')
				continue;
			types[n] = &ffi_type_uint64;
			vals[n++] = sysv_read_int(in);
			continue;
		}
		if (strchr("eEfFgGaA", conv)) {
			double d = sysv_read_double(in);
			types[n] = &ffi_type_double;
			memcpy(&vals[n++], &d, 8);
		} else if (strchr("diouxXcCpsS@D", conv) || conv == 'U' || conv == 'O') {
			uint64_t v = sysv_read_int(in);
			int wide = lmod || isq || strchr("psS@", conv) || conv == 'D' || conv == 'U' || conv == 'O';
			types[n] = wide ? &ffi_type_uint64 : &ffi_type_uint32;
			vals[n++] = wide ? v : (uint32_t)v;
		}
		(void)hmod;
		(void)objc;
	}
	return n;
}

// Calls `fn` with the fixed arguments described by `si` read from the SysV
// state, then `nv` variadic ones; writes the result back.
static void call_native(XLCPU *c, void *fn, XLSigInfo *si, int skip_hidden, int variadic_kind, int fmt_index, uint64_t hidden_ret)
{
	SysvIn in = {c, skip_hidden, 0, c->r[RSP]};
	void *argp[48];
	uint8_t buf[48][32];
	uint8_t *big = NULL;
	for (int i = 0; i < si->nargs; i++) {
		void *dst = si->args[i]->size <= 32 ? buf[i] : (big = realloc(big, si->args[i]->size));
		sysv_read(&in, si->args[i], dst);
		argp[i] = dst;
	}
	ffi_type *vt[16];
	uint64_t vv[16];
	int nv = 0;
	if (variadic_kind == 1 && fmt_index >= 0 && fmt_index < si->nargs) {
		uint64_t fmtp = *(uint64_t *)argp[fmt_index];
		const char *fmt = NULL;
		if (fmtp) {
			// NSString/CFString formats and C formats
			if (si->args[fmt_index]->kind == 'i' && variadic_kind == 1) {
				id o = (id)fmtp;
				@try {
					fmt = [o respondsToSelector:@selector(UTF8String)] ? [o UTF8String] : NULL;
				} @catch (id e) {
					fmt = NULL;
				}
			}
		}
		nv = format_args(fmt, 1, &in, vt, vv, 16);
	} else if (variadic_kind == 4) {
		vt[0] = &ffi_type_uint64;
		vv[0] = sysv_read_int(&in);
		nv = 1;
	} else if (variadic_kind == 5) {
		nv = format_args((const char *)*(uint64_t *)argp[fmt_index], 2, &in, vt, vv, 16);
	} else if (variadic_kind == 3) {
		nv = format_args((const char *)*(uint64_t *)argp[fmt_index], 0, &in, vt, vv, 16);
	} else if (variadic_kind == 2) {
		// nil-terminated object list
		while (nv < 15) {
			uint64_t v = sysv_read_int(&in);
			vt[nv] = &ffi_type_uint64;
			vv[nv++] = v;
			if (!v)
				break;
		}
	}
	uint64_t rbuf[8] = {0};
	void *rv = si->ret->cls[0] == CL_MEM ? (void *)hidden_ret : rbuf;
	if (nv) {
		ffi_cif cif;
		ffi_type *all[48];
		for (int i = 0; i < si->nargs; i++)
			all[i] = si->fargs[i];
		for (int i = 0; i < nv; i++) {
			all[si->nargs + i] = vt[i];
			argp[si->nargs + i] = &vv[i];
		}
		if (ffi_prep_cif_var(&cif, FFI_DEFAULT_ABI, si->nargs, si->nargs + nv, si->ret->kind == 'v' ? &ffi_type_void : si->ret->ffi, all) != FFI_OK) {
			LOG("ffi_prep_cif_var failed");
			abort();
		}
		ffi_call(&cif, FFI_FN(fn), rv, argp);
	} else {
		if (!si->cif_ok) {
			LOG("no call description");
			abort();
		}
		ffi_call(&si->cif, FFI_FN(fn), rv, argp);
	}
	free(big);
	if (si->ret->cls[0] == CL_MEM)
		c->r[RAX] = hidden_ret;
	else if (si->ret->kind == 'i' && si->ret->size < 8) {
		uint64_t v = rbuf[0];
		c->r[RAX] = v;
	} else
		sysv_set_ret(c, si->ret, rbuf);
}

// C functions: their encodings from the SDK prototypes (xl_sigs)
static const XLSig *find_sig(const char *name)
{
	static HMap byname;
	static int built;
	pthread_mutex_lock(&xl_lock);
	if (!built) {
		for (const XLSig *s = xl_sigs; s->name; s++)
			hput(&byname, strhash(s->name), (void *)s);
		built = 1;
	}
	pthread_mutex_unlock(&xl_lock);
	return hget(&byname, strhash(name));
}

static XLSigInfo *sig_for_c(const XLSig *s)
{
	char types[1024];
	size_t n = 0;
	n += snprintf(types + n, sizeof types - n, "%s", s->ret);
	for (int i = 0; i < s->nargs; i++)
		n += snprintf(types + n, sizeof types - n, "%s", s->args[i]);
	return sig_for_method_types(types);
}

void xl_ccall(XLCPU *c, XLImport *imp, uint64_t slot)
{
	void *fn = *(void **)slot;
	if (!imp->resolved) {
		imp->sig = find_sig(imp->name + 1);
		imp->cif = imp->sig ? sig_for_c(imp->sig) : NULL;
		imp->ov = xl_cxx_override(imp->name);
		imp->resolved = 1;
		if (!imp->sig && !imp->ov && verbose() >= 2)
			LOG("no prototype for %s", imp->name);
	}
	if (imp->ov) {
		imp->ov(c);
		return;
	}
	if (!fn) {
		LOG("call to unresolved %s", imp->name);
		c->r[RAX] = 0;
		c->x[0].q[0] = 0;
		return;
	}
	XLFunc *f = xl_lookup((uint64_t)fn);
	if (f) {
		xl_call(c, (uint64_t)fn);
		return;
	}
	if (!imp->sig) {
		call_generic(c, (uint64_t)fn);
		return;
	}
	XLSigInfo *si = imp->cif;
	snprintf(xl_cur_call, sizeof xl_cur_call, "%s", imp->name);
	if (verbose() > 2)
		LOG("%s", imp->name);
	int vk = 0;
	if (imp->sig->variadic) {
		const char *nm = imp->name + 1;
		if (!strcmp(nm, "open") || !strcmp(nm, "openat") || !strcmp(nm, "fcntl") || !strcmp(nm, "ioctl"))
			vk = 4;   // one integer or pointer (mode, command argument)
		else if (strstr(nm, "scanf"))
			vk = 5;   // pointers described by a C format
		else
			vk = strstr(nm, "printf") ? 3 : 1;
	}
	uint64_t hidden = si->ret->cls[0] == CL_MEM ? c->r[RDI] : 0;
	call_native(c, fn, si, hidden ? 1 : 0, vk, si->nargs - 1, hidden);
}

// ---------------------------------------------------------------------------
// Objective-C messages from translated code
static int variadic_selector(SEL sel, int *fmt_index)
{
	const char *n = sel_getName(sel);
	size_t len = strlen(n);
	// argument index of the format among the method's arguments (self = 0, _cmd = 1)
	int colons = 0, fmtpos = -1;
	const char *p = n;
	const char *part = n;
	for (; *p; p++)
		if (*p == ':') {
			size_t plen = p - part;
			if ((plen >= 6 && (strncasecmp(p - 6, "Format", 6) == 0)) || (plen >= 11 && strncmp(p - 11, "description", 11) == 0 && strstr(n, "handleFailure")))
				fmtpos = colons;
			colons++;
			part = p + 1;
		}
	if (fmtpos >= 0) {
		*fmt_index = 2 + fmtpos;
		return 1;
	}
	if ((len > 12 && strcmp(n + len - 12, "WithObjects:") == 0) || (len > 8 && strcmp(n + len - 8, "AndKeys:") == 0) ||
	    strcmp(n, "initWithObjects:") == 0 || (len > 9 && strcmp(n + len - 9, "AndTypes:") == 0)) {
		*fmt_index = 2 + colons - 1;
		return 2;
	}
	return 0;
}

static const char *types_of(id self, Class cls, SEL sel)
{
	Method m = class_isMetaClass(cls) ? class_getClassMethod(cls == object_getClass(self) ? (Class)self : self, sel) : class_getInstanceMethod(cls, sel);
	if (!m)
		m = class_getInstanceMethod(cls, sel);
	if (m)
		return method_getTypeEncoding(m);
	// forwarding: ask the object
	NSMethodSignature *ms = nil;
	@try {
		ms = [self methodSignatureForSelector:sel];
	} @catch (id e) {
		ms = nil;
	}
	if (!ms)
		return NULL;
	NSMutableString *s = [NSMutableString stringWithUTF8String:[ms methodReturnType]];
	for (NSUInteger i = 0; i < [ms numberOfArguments]; i++)
		[s appendFormat:@"%s", [ms getArgumentTypeAtIndex:i]];
	return [s UTF8String];
}

void xl_msgsend(XLCPU *c, int kind)
{
	int stret = kind == XL_MSG_STRET || kind == XL_MSG_SUPER2_STRET;
	int ri = stret ? RSI : RDI;
	uint64_t recv = c->r[ri];
	SEL sel = (SEL)c->r[stret ? RDX : RSI];
	Class cls;
	if (kind == XL_MSG_SUPER2 || kind == XL_MSG_SUPER2_STRET || kind == XL_MSG_SUPER) {
		struct objc_super *sup = (struct objc_super *)recv;
		recv = (uint64_t)sup->receiver;
		cls = kind == XL_MSG_SUPER ? sup->super_class : class_getSuperclass(sup->super_class);
		c->r[ri] = recv;
	} else {
		if (!recv) {
			c->r[RAX] = c->r[RDX] = 0;
			c->x[0].q[0] = c->x[0].q[1] = c->x[1].q[0] = c->x[1].q[1] = 0;
			return;
		}
		cls = object_getClass((id)recv);
	}
	if (!recv) {
		c->r[RAX] = c->r[RDX] = 0;
		c->x[0].q[0] = c->x[1].q[0] = 0;
		return;
	}
	IMP imp = class_getMethodImplementation(cls, sel);
	XLFunc *f = xl_lookup((uint64_t)imp);
	if (f) {
		c->r[RSP] -= 8;
		*(uint64_t *)c->r[RSP] = 0xdeadbeefcafeULL;
		f->fn(c);
		return;
	}
	const char *types = types_of((id)recv, cls, sel);
	if (!types) {
		if (verbose())
			LOG("no signature for -[%s %s]; calling it generically", class_getName(cls), sel_getName(sel));
		if (stret) {
			LOG("struct return without a signature: -[%s %s]", class_getName(cls), sel_getName(sel));
			abort();
		}
		call_generic(c, (uint64_t)imp);
		return;
	}
	XLSigInfo *si = sig_for_method_types(types);
	snprintf(xl_cur_call, sizeof xl_cur_call, "-[%s %s] %s", class_getName(cls), sel_getName(sel), types);
	int fi = -1;
	int vk = variadic_selector(sel, &fi);
	if (vk == 1) {
		// a format is an object or a C string: not texture2DDescriptorWithPixelFormat:'s enum
		NSMethodSignature *ms = [NSMethodSignature signatureWithObjCTypes:types];
		const char *at = fi < (int)ms.numberOfArguments ? [ms getArgumentTypeAtIndex:fi] : "";
		while (*at && strchr("rnNoORV", *at))
			at++;
		if (*at != '@' && *at != '*')
			vk = 0;
	}
	uint64_t hidden = si->ret->cls[0] == CL_MEM ? c->r[RDI] : 0;
	if (verbose() > 2)
		LOG("-[%s %s] %s", class_getName(cls), sel_getName(sel), types);
	if (verbose() > 4) {
		// string arguments, for following names and keys through a trace
		NSMethodSignature *ms = [NSMethodSignature signatureWithObjCTypes:types];
		// (a receiver may be an uninitialised placeholder, so guarded)
		if (strncmp(sel_getName(sel), "init", 4) != 0 && [(id)recv isKindOfClass:[NSString class]])
			@try { LOG("  self = \"%s\"", [(NSString *)recv UTF8String]); } @catch (id e) { }
		static const int regs[] = {RDX, RCX, R8, R9};
		int r = hidden ? 1 : 0;
		for (NSUInteger i = 2; i < [ms numberOfArguments] && r < 4; i++, r++) {
			const char *t = [ms getArgumentTypeAtIndex:i];
			while (*t && strchr("rnNoORV", *t))
				t++;
			if (strchr("{(fdD[", *t))
				break;   // registers past a struct or float aren't simple to place
			id a = (id)c->r[regs[r]];
			if (*t == '@' && a && [a isKindOfClass:[NSString class]])
				@try { LOG("  arg%lu = \"%s\"", (unsigned long)i - 2, [(NSString *)a UTF8String]); } @catch (id e) { }
		}
	}
	call_native(c, (void *)imp, si, hidden ? 1 : 0, vk, fi, hidden);
}

// ---------------------------------------------------------------------------
// exceptions: calls inside a protected range are made through xl_try_*,
// which catch, pick the clause the original's personality routine would
// (ObjC typeinfo: a class, or none for `id`), and send the translated code
// to its landing pad with the exception in rax and the clause in rdx.
typedef struct { const void *vtable; const char *name; Class cls; } XLObjcTypeinfo;

// A C++ exception thrown by translated code: the object __cxa_allocate_exception
// gave it, its type_info and destructor, carried as an Objective-C exception so
// the same try machinery catches it.
@interface XLCxxException : NSObject {
@public
	void *obj;
	const void *type;
	uint64_t dtor;
	int handlers;
}
@end
@implementation XLCxxException
@end

typedef struct { const void *vtable; const char *name; } XLTypeinfo;
static const void *ti_vt(const char *sym)
{
	void *p = dlsym(RTLD_DEFAULT, sym);
	return p ? (const char *)p + 16 : NULL;
}

// does a handler for `want` catch a thrown `have`? Same type, or a public base
// through __si_class_type_info / __vmi_class_type_info.
static int cxx_catches(const XLTypeinfo *want, const XLTypeinfo *have, int depth)
{
	static const void *si, *vmi;
	if (!si) {
		si = ti_vt("_ZTVN10__cxxabiv120__si_class_type_infoE");
		vmi = ti_vt("_ZTVN10__cxxabiv121__vmi_class_type_infoE");
	}
	if (!want || !have || depth > 32)
		return 0;
	if (want == have)
		return 1;
	const char *a = (const char *)((uintptr_t)want->name & ~(1ULL << 63)), *b = (const char *)((uintptr_t)have->name & ~(1ULL << 63));
	if (a && b && strcmp(a, b) == 0)
		return 1;
	if (have->vtable == si)
		return cxx_catches(want, *(const XLTypeinfo **)((const char *)have + 16), depth + 1);
	if (have->vtable == vmi) {
		uint32_t n = *(const uint32_t *)((const char *)have + 20);
		const uint64_t *base = (const uint64_t *)((const char *)have + 24);
		for (uint32_t k = 0; k < n; k++)
			if ((base[2 * k + 1] & 2) && cxx_catches(want, (const XLTypeinfo *)base[2 * k], depth + 1))   // public
				return 1;
	}
	return 0;
}

static int eh_select(XLCPU *c, id e, const XLEH *eh, uint64_t slide)
{
	static const void *objc_vt;
	if (!objc_vt)
		objc_vt = (const char *)dlsym(RTLD_DEFAULT, "objc_ehtype_vtable") + 16;
	int cxx = [e isKindOfClass:[XLCxxException class]];
	for (int i = 0; i < eh->n; i++) {
		uint64_t ti = eh->cl[i].slot + slide;
		if (eh->cl[i].indirect)
			ti = *(uint64_t *)ti;
		int match = 0;
		if (!ti)
			match = 1;   // catch (...)
		else if (((XLObjcTypeinfo *)ti)->vtable == objc_vt) {
			XLObjcTypeinfo *t = (XLObjcTypeinfo *)ti;
			match = !cxx && (!t->cls || [e isKindOfClass:t->cls]);
		} else
			match = cxx && cxx_catches((const XLTypeinfo *)ti, ((XLCxxException *)e)->type, 0);
		if (match) {
			c->r[RDX] = (uint64_t)eh->cl[i].filter;
			return 1;
		}
	}
	if (eh->cleanup) {
		c->r[RDX] = 0;
		return 1;
	}
	return 0;
}

#define XL_TRY(call) \
	uint64_t sp = c->r[RSP]; \
	@try { \
		call; \
	} @catch (id e) { \
		if (!eh_select(c, e, eh, slide)) \
			@throw; \
		[[e retain] autorelease]; \
		c->exc = e; \
		c->r[RAX] = (uint64_t)e; \
		c->r[RSP] = sp; \
		return 1; \
	} \
	return 0;

int xl_try_fn(XLCPU *c, XLFn fn, const XLEH *eh, uint64_t slide) { XL_TRY(fn(c)) }
int xl_try_call(XLCPU *c, uint64_t target, const XLEH *eh, uint64_t slide) { XL_TRY(xl_call(c, target)) }
int xl_try_ccall(XLCPU *c, XLImport *imp, uint64_t slot, const XLEH *eh, uint64_t slide) { XL_TRY(xl_ccall(c, imp, slot)) }
int xl_try_msgsend(XLCPU *c, int kind, const XLEH *eh, uint64_t slide) { XL_TRY(xl_msgsend(c, kind)) }

void xl_begin_catch(XLCPU *c) { c->r[RAX] = c->r[RDI]; }
void xl_end_catch(XLCPU *c) { (void)c; }
void xl_unwind_resume(XLCPU *c)
{
	id e = (id)c->r[RDI];
	@throw e;
}
void xl_stack_chk_fail(XLCPU *c)
{
	LOG("stack check failed");
	abort();
}
void xl_exception_throw(XLCPU *c) { objc_exception_throw((id)c->r[RDI]); }
void xl_exception_rethrow(XLCPU *c) { @throw (id)c->exc; }

// C++: __cxa_throw(object, type_info, destructor)
static __thread XLCxxException *cxx_caught[16];
static __thread int cxx_ncaught;
void xl_cxa_allocate_exception(XLCPU *c) { c->r[RAX] = (uint64_t)calloc(1, c->r[RDI] ? c->r[RDI] : 1); }
void xl_cxa_free_exception(XLCPU *c) { free((void *)c->r[RDI]); }
void xl_cxa_throw(XLCPU *c)
{
	XLCxxException *e = [[XLCxxException alloc] init];
	e->obj = (void *)c->r[RDI];
	e->type = (const void *)c->r[RSI];
	e->dtor = c->r[RDX];
	if (verbose() >= 2)
		LOG("C++ throw %s", ((const XLTypeinfo *)e->type)->name);
	@throw [e autorelease];
}
void xl_cxa_begin_catch(XLCPU *c)
{
	id e = (id)c->r[RDI];
	if ([e isKindOfClass:[XLCxxException class]]) {
		XLCxxException *x = (XLCxxException *)e;
		if (cxx_ncaught < 16)
			cxx_caught[cxx_ncaught++] = [x retain];
		x->handlers++;
		c->r[RAX] = (uint64_t)x->obj;
	} else
		c->r[RAX] = (uint64_t)e;   // an Objective-C exception caught by catch (...)
}
void xl_cxa_end_catch(XLCPU *c)
{
	if (!cxx_ncaught)
		return;
	XLCxxException *x = cxx_caught[--cxx_ncaught];
	if (--x->handlers == 0 && x->obj) {
		if (x->dtor) {
			uint64_t save[16];
			memcpy(save, c->r, sizeof save);
			c->r[RDI] = (uint64_t)x->obj;
			xl_call(c, x->dtor);
			memcpy(c->r, save, sizeof save);
		}
		free(x->obj);
		x->obj = NULL;
	}
	[x release];
}
void xl_cxa_rethrow(XLCPU *c)
{
	if (!cxx_ncaught)
		abort();
	XLCxxException *x = cxx_caught[--cxx_ncaught];
	x->handlers--;
	@throw [x autorelease];
}
void xl_cxa_call_unexpected(XLCPU *c)
{
	LOG("C++ exception escaped a noexcept function");
	abort();
}

static const char *where(uint64_t addr)
{
	static char buf[256];
	for (XLImage *im = xl_images; im; im = im->next) {
		if (addr >= im->lo && addr < im->lo + im->size) {
			XLFunc *best = NULL;
			for (size_t i = 0; i < im->nfuncs; i++)
				if (im->funcs[i].addr <= addr)
					best = &im->funcs[i];
			snprintf(buf, sizeof buf, "%s:%llx (%s+%llx)", im->name, addr, best ? best->name : "?", best ? addr - best->addr : 0);
			return buf;
		}
	}
	snprintf(buf, sizeof buf, "%llx", addr);
	return buf;
}

void xl_trap(XLCPU *c, uint64_t addr)
{
	LOG("trap at %s", where(addr));
	abort();
}

void xl_badjump(XLCPU *c, uint64_t target)
{
	LOG("bad jump to %llx", target);
	abort();
}

void xl_unsupported(XLCPU *c, uint64_t addr, const char *what)
{
	LOG("unsupported instruction at %s: %s", where(addr), what);
	abort();
}

// ---------------------------------------------------------------------------
// loading
static uint64_t resolve(XLImage *self, const char *sym);

typedef struct { uint64_t isa, superclass, cache, vtable, data; } class_t;
typedef struct { uint32_t flags, instanceStart, instanceSize, reserved; uint64_t ivarLayout, name, baseMethods, baseProtocols, ivars, weakIvarLayout, baseProperties; } class_ro_t;
typedef struct { uint32_t entsize, count; } list_t;
typedef struct { uint64_t name, types, imp; } method_t;
typedef struct { uint64_t offset, name, type; uint32_t alignment, size; } ivar_t;
typedef struct { uint64_t name, attributes; } property_t;
typedef struct { uint64_t isa, name, protocols, instanceMethods, classMethods, optionalInstanceMethods, optionalClassMethods, instanceProperties; uint32_t size, flags; uint64_t extendedMethodTypes; } protocol_t;
typedef struct { uint64_t name, cls, instanceMethods, classMethods, protocols, instanceProperties; } category_t;

static HMap classes_by_name;   // name hash -> Class (translated)
static HMap class_image;       // Class -> XLImage that defined it

// The bundle an image's classes belong to: its framework, or the main bundle
// for the executable.
static NSBundle *image_bundle(XLImage *im)
{
	static HMap cache;
	NSBundle *b = hget(&cache, (uint64_t)im);
	if (b)
		return b;
	Dl_info info;
	if (dladdr(im, &info) && info.dli_fname) {
		NSString *path = [[NSString stringWithUTF8String:info.dli_fname] stringByResolvingSymlinksInPath];
		NSRange r = [path rangeOfString:@".framework/"];
		if (r.location != NSNotFound)
			b = [NSBundle bundleWithPath:[path substringToIndex:r.location + 10]];
	}
	if (!b)
		b = [NSBundle mainBundle];
	hput(&cache, (uint64_t)im, b);
	return b;
}

static IMP orig_bundleForClass;
static NSBundle *xl_bundleForClass(id self, SEL _cmd, Class cls)
{
	for (Class k = cls; k; k = class_getSuperclass(k)) {
		XLImage *im = hget(&class_image, (uint64_t)k);
		if (im)
			return image_bundle(im);
		if (class_getImageName(k))
			break;
	}
	return ((NSBundle * (*)(id, SEL, Class))orig_bundleForClass)(self, _cmd, cls);
}

static objc_exception_preprocessor prev_preprocessor;
static id log_exception(id e)
{
	if (verbose()) {
		@try {
			LOG("exception %s: %s", [[e description] UTF8String] ?: "?", [[[e reason] description] UTF8String] ?: "");
		} @catch (id x) {
		}
	}
	return prev_preprocessor ? prev_preprocessor(e) : e;
}

static void install_hooks(void)
{
	static int done;
	if (done)
		return;
	done = 1;
	prev_preprocessor = objc_setExceptionPreprocessor(log_exception);
	Method m = class_getClassMethod([NSBundle class], @selector(bundleForClass:));
	orig_bundleForClass = method_setImplementation(m, (IMP)xl_bundleForClass);
}

static Protocol *register_protocol(XLImage *im, uint64_t pa);

static void add_protocol_methods(Protocol *p, uint64_t list, BOOL required, BOOL instance)
{
	if (!list)
		return;
	list_t *l = (list_t *)list;
	method_t *m = (method_t *)(l + 1);
	for (uint32_t i = 0; i < l->count; i++)
		protocol_addMethodDescription(p, sel_registerName((const char *)m[i].name), (const char *)m[i].types, required, instance);
}

static Protocol *register_protocol(XLImage *im, uint64_t pa)
{
	Protocol *p = hget(&protomap, pa);
	if (p)
		return p;
	protocol_t *pt = (protocol_t *)pa;
	const char *name = (const char *)pt->name;
	p = objc_getProtocol(name);
	if (!p) {
		p = objc_allocateProtocol(name);
		if (!p)
			p = objc_getProtocol(name);
		else {
			if (pt->protocols) {
				uint64_t *pl = (uint64_t *)pt->protocols;
				for (uint64_t i = 0; i < pl[0]; i++) {
					Protocol *q = register_protocol(im, pl[1 + i]);
					if (q)
						protocol_addProtocol(p, q);
				}
			}
			add_protocol_methods(p, pt->instanceMethods, YES, YES);
			add_protocol_methods(p, pt->classMethods, YES, NO);
			add_protocol_methods(p, pt->optionalInstanceMethods, NO, YES);
			add_protocol_methods(p, pt->optionalClassMethods, NO, NO);
			objc_registerProtocol(p);
		}
	}
	hput(&protomap, pa, (__bridge void *)p);
	return p;
}

static void add_methods(XLImage *im, Class cls, uint64_t list, int replace)
{
	if (!list)
		return;
	list_t *l = (list_t *)list;
	uint32_t es = l->entsize & ~3u;
	for (uint32_t i = 0; i < l->count; i++) {
		method_t *m = (method_t *)((char *)(l + 1) + es * i);
		SEL sel = sel_registerName((const char *)m->name);
		XLFunc *f = xl_lookup(m->imp);
		if (!f) {
			LOG("%s: no translated code for %c[%s %s]", im->name, class_isMetaClass(cls) ? '+' : '-', class_getName(cls), sel_getName(sel));
			continue;
		}
		IMP imp = (IMP)method_imp(f, (const char *)m->types);
		if (replace)
			class_replaceMethod(cls, sel, imp, (const char *)m->types);
		else if (!class_addMethod(cls, sel, imp, (const char *)m->types))
			class_replaceMethod(cls, sel, imp, (const char *)m->types);
	}
}

static void add_properties(Class cls, uint64_t list)
{
	if (!list)
		return;
	list_t *l = (list_t *)list;
	property_t *p = (property_t *)(l + 1);
	for (uint32_t i = 0; i < l->count; i++) {
		const char *attrs = (const char *)p[i].attributes;
		objc_property_attribute_t a[16];
		char *copy = strdup(attrs);
		int n = 0;
		for (char *s = copy, *tok; (tok = strsep(&s, ",")) && n < 16;) {
			char *v = malloc(strlen(tok));
			strcpy(v, tok + 1);
			char *nm = malloc(2);
			nm[0] = tok[0];
			nm[1] = 0;
			a[n].name = nm;
			a[n++].value = v;
		}
		class_addProperty(cls, (const char *)p[i].name, a, n);
	}
}

static Class register_class(XLImage *im, uint64_t ca);

static Class class_for_pointer(XLImage *im, uint64_t v)
{
	if (!v)
		return Nil;
	Class k = hget(&classmap, v);
	if (k)
		return k;
	if (image_for(v) == im)
		return register_class(im, v);
	return (__bridge Class)(void *)v;   // a native class, bound at load
}

static Class register_class(XLImage *im, uint64_t ca)
{
	Class done = hget(&classmap, ca);
	if (done)
		return done;
	class_t *ct = (class_t *)ca;
	class_ro_t *ro = (class_ro_t *)(ct->data & ~7ULL);
	const char *name = (const char *)ro->name;
	Class super = class_for_pointer(im, ct->superclass);
	Class cls = objc_getClass(name);
	if (cls) {
		LOG("%s: class %s exists already; using the existing one", im->name, name);
	} else {
		cls = objc_allocateClassPair(super, name, 0);
		if (ro->ivars) {
			list_t *l = (list_t *)ro->ivars;
			uint32_t last = ~0u;
			for (uint32_t i = 0; i < l->count; i++) {
				ivar_t *v = (ivar_t *)((char *)(l + 1) + (l->entsize * i));
				uint32_t off = (uint32_t)*(uint64_t *)v->offset;
				if (off == last)
					continue;   // bitfields sharing a unit
				last = off;
				uint8_t align = v->alignment == ~0u ? 3 : (uint8_t)v->alignment;
				if (!class_addIvar(cls, (const char *)v->name, v->size ? v->size : 1, align, (const char *)v->type))
					LOG("%s: cannot add ivar %s.%s", im->name, name, (const char *)v->name);
			}
		}
		add_methods(im, cls, ro->baseMethods, 0);
		if (ro->baseProtocols) {
			uint64_t *pl = (uint64_t *)ro->baseProtocols;
			for (uint64_t i = 0; i < pl[0]; i++) {
				Protocol *p = register_protocol(im, pl[1 + i]);
				if (p)
					class_addProtocol(cls, p);
			}
		}
		add_properties(cls, ro->baseProperties);
		objc_registerClassPair(cls);
		class_t *mt = (class_t *)ct->isa;
		class_ro_t *mro = (class_ro_t *)(mt->data & ~7ULL);
		add_methods(im, object_getClass(cls), mro->baseMethods, 0);
	}
	// ivar offsets as this runtime laid them out
	if (ro->ivars) {
		list_t *l = (list_t *)ro->ivars;
		uint64_t first_x = ~0ULL, first_n = 0;
		for (uint32_t i = 0; i < l->count; i++) {
			ivar_t *v = (ivar_t *)((char *)(l + 1) + (l->entsize * i));
			uint64_t xoff = *(uint64_t *)v->offset & 0xffffffff;
			Ivar iv = class_getInstanceVariable(cls, (const char *)v->name);
			uint64_t noff;
			if (iv) {
				noff = ivar_getOffset(iv);
				first_x = xoff;
				first_n = noff;
			} else
				noff = first_n + (xoff - first_x);
			*(uint64_t *)v->offset = noff;
			if (noff != xoff && super == [NSObject class] && verbose())
				LOG("%s: ivar %s.%s moved from %llu to %llu", im->name, name, (const char *)v->name, xoff, noff);
		}
	}
	hput(&classmap, ca, (__bridge void *)cls);
	hput(&classmap, ct->isa, (__bridge void *)object_getClass(cls));
	hput(&classes_by_name, strhash(name), (__bridge void *)cls);
	hput(&class_image, (uint64_t)cls, im);
	return cls;
}

static uint64_t resolve(XLImage *self, const char *sym)
{
	if (strncmp(sym, "_OBJC_CLASS_$_", 14) == 0 || strncmp(sym, "_OBJC_METACLASS_$_", 18) == 0) {
		int meta = sym[6] == 'M';
		const char *n = sym + (meta ? 18 : 14);
		Class k = hget(&classes_by_name, strhash(n));
		if (!k)
			k = objc_getClass(n);
		if (k)
			return (uint64_t)(meta ? object_getClass(k) : k);
	}
	for (XLImage *im = xl_images; im; im = im->next)
		for (size_t i = 0; i < im->nexports; i++)
			if (strcmp(im->exports[i].name, sym) == 0) {
				uint64_t a = im->exports[i].addr;
				if (a >= im->text.addr && a < im->text.addr + im->text.size) {
					XLFunc *f = func_at(im, a);
					if (f)
						return (uint64_t)xl_fp(f);
				}
				return a + *im->slide;
			}
	if (strcmp(sym, "dyld_stub_binder") == 0)
		return 0;
	if (strstr(sym, "_objc_msgSend") == sym && strstr(sym, "_stret"))
		return (uint64_t)objc_msgSend;   // calls through these are bridged
	void *p = dlsym(RTLD_DEFAULT, sym + 1);
	if (!p && strchr(sym, '$')) {
		// x86_64-only variants (opendir$INODE64, fopen$UNIX2003): arm64 has the plain name
		char base[256];
		snprintf(base, sizeof base, "%.*s", (int)(strchr(sym, '$') - sym - 1), sym + 1);
		p = dlsym(RTLD_DEFAULT, base);
	}
	if (!p && verbose())
		LOG("%s: unresolved %s", self->name, sym);
	return (uint64_t)p;
}

static int in_range(XLRange r, uint64_t a) { return a >= r.addr && a < r.addr + r.size; }

void xl_load_image(XLImage *im)
{
	install_hooks();
	pthread_mutex_lock(&xl_lock);
	uint8_t *mem = mmap(NULL, im->size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	memcpy(mem, im->blob, im->size);
	im->mem = mem;
	uint64_t slide = (uint64_t)mem - im->lo;
	*im->slide = slide;
	for (size_t i = 0; i < im->nfuncs; i++)
		im->funcs[i].img = im;
	im->next = xl_images;
	xl_images = im;
#define P(a) ((uint64_t *)((a) + slide))
	for (size_t i = 0; i < im->nrebases; i++)
		*P(im->rebases[i]) += slide;
	for (size_t i = 0; i < im->nbinds; i++)
		*P(im->binds[i].addr) = resolve(im, im->binds[i].sym) + im->binds[i].addend;
	// selectors
	for (uint64_t a = im->selrefs.addr; a < im->selrefs.addr + im->selrefs.size; a += 8)
		*P(a) = (uint64_t)(void *)sel_registerName((const char *)*P(a));
	// protocols
	for (uint64_t a = im->protolist.addr; a < im->protolist.addr + im->protolist.size; a += 8)
		register_protocol(im, *P(a));
	for (uint64_t a = im->protorefs.addr; a < im->protorefs.addr + im->protorefs.size; a += 8) {
		Protocol *p = register_protocol(im, *P(a));
		*P(a) = (uint64_t)(__bridge void *)p;
	}
	// classes
	for (uint64_t a = im->classlist.addr; a < im->classlist.addr + im->classlist.size; a += 8)
		register_class(im, *P(a));
	// categories
	for (uint64_t a = im->catlist.addr; a < im->catlist.addr + im->catlist.size; a += 8) {
		category_t *cat = (category_t *)*P(a);
		Class cls = class_for_pointer(im, cat->cls);
		if (!cls) {
			LOG("%s: category %s on a missing class", im->name, (const char *)cat->name);
			continue;
		}
		add_methods(im, cls, cat->instanceMethods, 1);
		add_methods(im, object_getClass(cls), cat->classMethods, 1);
		if (cat->protocols) {
			uint64_t *pl = (uint64_t *)cat->protocols;
			for (uint64_t i = 0; i < pl[0]; i++) {
				Protocol *p = register_protocol(im, pl[1 + i]);
				if (p)
					class_addProtocol(cls, p);
			}
		}
		add_properties(cls, cat->instanceProperties);
	}
	// pointers to class structures and to code, everywhere but in the
	// metadata itself
	uint64_t text_lo = im->text.addr + slide, text_hi = text_lo + im->text.size;
	for (size_t i = 0; i < im->nrebases; i++) {
		uint64_t a = im->rebases[i];
		uint64_t v = *P(a);
		Class k = hget(&classmap, v);
		if (k && !in_range(im->objcconst, a)) {
			*P(a) = (uint64_t)(__bridge void *)k;
			continue;
		}
		if (v >= text_lo && v < text_hi && !in_range(im->objcconst, a)) {
			XLFunc *f = func_at(im, v - slide);
			if (f)
				*P(a) = (uint64_t)xl_fp(f);
		}
	}
	pthread_mutex_unlock(&xl_lock);
	// +load
	SEL load = sel_registerName("load");
	for (uint64_t a = im->nlclslist.addr; a < im->nlclslist.addr + im->nlclslist.size; a += 8) {
		Class cls = hget(&classmap, *P(a));
		if (!cls)
			cls = (__bridge Class)(void *)*P(a);
		Method m = class_getClassMethod(cls, load);
		if (m && xl_lookup((uint64_t)method_getImplementation(m)))
			((void (*)(id, SEL))objc_msgSend)(cls, load);
	}
	for (uint64_t a = im->modinit.addr; a < im->modinit.addr + im->modinit.size; a += 8)
		((void (*)(void))*P(a))();
	if (verbose())
		LOG("loaded %s at %p (%zu functions)", im->name, mem, im->nfuncs);
#undef P
}

int xl_run_main(const char *image, int argc, char **argv, char **envp)
{
	for (XLImage *im = xl_images; im; im = im->next)
		if (im->entry && (!image || strncmp(im->name, image, strlen(image)) == 0)) {
			XLFunc *f = func_at(im, im->entry);
			if (f) {
				int (*m)(int, char **, char **) = xl_fp(f);
				return m(argc, argv, envp);
			}
		}
	LOG("no entry point in %s", image);
	return 1;
}
