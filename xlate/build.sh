#!/bin/sh
# Builds the runtime and the translated (arm64) Stellaluna executable.
# usage: xlate/build.sh rt      SDK prototypes and the runtime -> build/x/libxlrt.dylib
#        xlate/build.sh img     lift and compile the executable -> build/x/stl/stl
set -e
cd "$(dirname "$0")/.."
PY=${PY:-python3}   # needs capstone and lief
OUT=build/x
CC="clang -arch arm64 -mmacosx-version-min=11.0"
BIN=analysis/Stellaluna-x86_64
mkdir -p $OUT
case "$1" in
rt)
	nm -u $BIN | sort -u > xlate/imports.txt
	cp xlate/sdk.m $OUT/sdk.h
	$CC -fsyntax-only -Xclang -ast-dump -x objective-c $OUT/sdk.h 2>/dev/null | grep '^|-FunctionDecl' > $OUT/fdecls.txt
	$PY xlate/protos.py
	$CC -O2 -g -fno-objc-arc -fobjc-exceptions -Wall -Wno-unused -c xlate/rt/runtime.m -o $OUT/runtime.o
	$CC -c xlate/rt/generic.S -o $OUT/generic.o
	$CC -O2 -std=c++17 -Ixlate/rt -c xlate/rt/cxx.mm -o $OUT/cxx.o
	$CC -O1 -fno-objc-arc -w -c $OUT/sigs.m -I$OUT -o $OUT/sigs.o
	$CC -dynamiclib -install_name @rpath/libxlrt.dylib -o $OUT/libxlrt.dylib $OUT/runtime.o $OUT/generic.o $OUT/cxx.o $OUT/sigs.o \
		-framework Foundation -framework AppKit -lffi -lc++
	;;
img)
	ID=stl
	D=$OUT/$ID
	$PY xlate/lift.py "$BIN" $ID $D
	for f in $D/code*.c; do
		[ "$f.o" -nt "$f" ] && [ "$f.o" -nt xlate/rt/xlcode.h ] || echo "$f"
	done | xargs -P 10 -I@ $CC -O1 -w -fno-strict-aliasing -Ixlate/rt -c @ -o @.o
	$CC -O1 -w -Ixlate/rt -c $D/image.c -o $D/image.o
	$CC -c $D/blob.S -o $D/blob.o
	$CC -O1 -Ixlate/rt -DXL_MAIN_IMAGE='"stl"' -c xlate/rt/main.c -o $D/main.o
	$CC -o $D/$ID $D/code*.c.o $D/image.o $D/blob.o $D/main.o -L$OUT -lxlrt -Wl,-rpath,@executable_path/../Frameworks \
		-Wl,-platform_version,macos,11.0,10.14 \
		-framework Cocoa -framework Carbon -framework AVFoundation -framework IOKit -framework Metal -framework MetalKit \
		-framework OpenAL -framework SystemConfiguration -framework WebKit -framework CFNetwork -framework CoreGraphics \
		-framework CoreServices -lc++
	;;
esac
