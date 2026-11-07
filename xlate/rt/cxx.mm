// libc++ calls whose x86_64 and arm64 conventions differ beyond what the
// generic bridge handles: objects returned by value through a hidden pointer
// (rdi on x86_64, x8 on arm64).
#include <ios>
#include <locale>
#include <new>
#include <string.h>
extern "C" {
#include "xl.h"
}

extern "C" {

// std::ios_base::getloc() const -> std::locale
static void ov_getloc(XLCPU *c)
{
	void *out = (void *)c->r[RDI];
	const std::ios_base *self = (const std::ios_base *)c->r[RSI];
	new (out) std::locale(self->getloc());
	c->r[RAX] = (uint64_t)out;
}

XLFn xl_cxx_override(const char *name)
{
	static const struct { const char *name; XLFn fn; } t[] = {
		{"__ZNKSt3__18ios_base6getlocEv", ov_getloc},
	};
	for (size_t i = 0; i < sizeof t / sizeof *t; i++)
		if (strcmp(name, t[i].name) == 0)
			return t[i].fn;
	return NULL;
}

}
