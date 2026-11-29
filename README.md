# Stellaluna Universal 2

Living Books *Stellaluna* 1.6 (Mackiev, x86_64 only) rebuilt as a Universal 2
app: the original x86_64 executable plus an arm64 translation of it, made by a
static x86_64 → C binary translator.

## Layout

- `xlate/lift.py` – the translator: every function of the x86_64 image becomes
  a C function over an emulated register file; jump tables, atomics, SSE and
  C++/Objective-C exception ranges are recovered from the binary.
- `xlate/rt/` – the runtime: image loading, Objective-C/C call bridging between
  the SysV x86_64 and arm64 conventions (libffi), exceptions, libc++ calls
  whose ABI differs (`cxx.mm`).
- `xlate/protos.py` – SDK prototypes for every import (from clang's AST).
- `tools/driver.m` – a test driver injected into trial runs (never shipped).

## Building

Needs Xcode command line tools, libffi, and a Python with `capstone` and
`lief` (`PY=/path/to/python`).

    cp -R /path/to/Stellaluna.app game/
    mkdir -p analysis && lipo -thin x86_64 game/Stellaluna.app/Contents/MacOS/Stellaluna -output analysis/Stellaluna-x86_64 \
        || cp game/Stellaluna.app/Contents/MacOS/Stellaluna analysis/Stellaluna-x86_64
    sh xlate/build.sh rt     # runtime
    sh xlate/build.sh img    # translated executable
    sh xlate/mkapp.sh        # build/xapp/Stellaluna.app
    sh xlate/run.sh 20       # trial run with its log


---

## Contact

- Email: quatricsoftware@gmail.com
- Discord: https://discord.gg/GDsUqK498S
