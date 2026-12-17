// Runtime for translated x86_64 images (see xlate/lift.py).
#ifndef XL_H
#define XL_H
#include <stdint.h>
#include <stddef.h>

typedef union
{
    uint64_t q[2];
    uint32_t d[4];
    uint16_t w[8];
    uint8_t b[16];
    double f64[2];
    float f32[4];
} XMM;

enum { RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15 };

typedef struct XLCPU {
    uint64_t r[16];
    XMM x[16];
    uint8_t *stack_lo, *stack_hi;
    void *exc; // exception object being caught
} XLCPU;

typedef void (*XLFn)(XLCPU *);
enum { XL_FN_PLAIN, XL_FN_BLOCK };

struct XLImage;
typedef struct XLFunc {
    XLFn fn;
    uint64_t addr; // original address
    const char *name;
    int kind;
    void *closure; // native entry with the generic signature
    struct XLImage *img;
} XLFunc;

typedef struct XLSig {
    const char *name;
    int nargs, variadic;
    const char *ret;
    const char *args[24];
} XLSig;

typedef struct XLImport {
    const char *name;
    const XLSig *sig;
    void *cif; // prepared call description (fixed arguments)
    int resolved;
    XLFn ov; // a runtime replacement (calls whose ABI differs)
} XLImport;
XLFn xl_cxx_override(const char *name);

typedef struct XLBind {
    uint64_t addr;
    const char *sym;
    int64_t addend;
} XLBind;
typedef struct XLExport {
    const char *name;
    uint64_t addr;
} XLExport;
typedef struct XLRange {
    uint64_t addr, size;
} XLRange;

typedef struct XLImage {
    const char *name;
    uint64_t lo, size;
    const unsigned char *blob;
    const uint64_t *rebases;
    size_t nrebases;
    const XLBind *binds;
    size_t nbinds;
    const XLExport *exports;
    size_t nexports;
    XLFunc *funcs;
    size_t nfuncs;
    XLImport *imports;
    size_t nimports;
    uint64_t *slide;
    uint64_t entry;
    XLRange text, classlist, catlist, protolist, selrefs, protorefs, nlclslist, nlcatlist, modinit, objcconst, stubs,
        excepttab, classrefs;
    // filled in at load
    uint8_t *mem;
    struct XLImage *next;
} XLImage;

typedef struct XLEH {
    int n, cleanup;
    struct {
        int64_t filter;
        uint64_t slot;
        int indirect;
    } cl[8];
} XLEH;
int xl_try_fn(XLCPU *c, XLFn fn, const XLEH *eh, uint64_t slide);
int xl_try_call(XLCPU *c, uint64_t target, const XLEH *eh, uint64_t slide);
int xl_try_ccall(XLCPU *c, struct XLImport *imp, uint64_t slot, const XLEH *eh, uint64_t slide);
int xl_try_msgsend(XLCPU *c, int kind, const XLEH *eh, uint64_t slide);

enum { XL_MSG_NORMAL, XL_MSG_STRET, XL_MSG_SUPER2, XL_MSG_SUPER2_STRET, XL_MSG_SUPER };

extern const XLSig xl_sigs[];

void xl_load_image(XLImage *im);
XLCPU *xl_cpu(void);
void *xl_fp(XLFunc *f);
XLFunc *xl_lookup(uint64_t addr);
void xl_call(XLCPU *c, uint64_t target);
void xl_jump(XLCPU *c, uint64_t target);
void xl_ccall(XLCPU *c, XLImport *imp, uint64_t slot);
void xl_msgsend(XLCPU *c, int kind);
void xl_begin_catch(XLCPU *c);
void xl_end_catch(XLCPU *c);
void xl_unwind_resume(XLCPU *c);
void xl_stack_chk_fail(XLCPU *c);
void xl_exception_throw(XLCPU *c);
void xl_exception_rethrow(XLCPU *c);
void xl_cxa_throw(XLCPU *c);
void xl_cxa_rethrow(XLCPU *c);
void xl_cxa_begin_catch(XLCPU *c);
void xl_cxa_end_catch(XLCPU *c);
void xl_cxa_allocate_exception(XLCPU *c);
void xl_cxa_free_exception(XLCPU *c);
void xl_cxa_call_unexpected(XLCPU *c);
void xl_trap(XLCPU *c, uint64_t addr) __attribute__((noreturn));
void xl_badjump(XLCPU *c, uint64_t target) __attribute__((noreturn));
void xl_unsupported(XLCPU *c, uint64_t addr, const char *what);
int xl_run_main(const char *image, int argc, char **argv, char **envp);

#endif
