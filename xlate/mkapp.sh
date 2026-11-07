#!/bin/sh
# Assembles build/xapp/Stellaluna.app: the original bundle with its
# executable made Universal 2 (the original x86_64 code plus its arm64
# translation) and the translator's runtime in Contents/Frameworks.
set -e
P=$(cd "$(dirname "$0")/.." && pwd)
X=$P/build/x
A="$P/build/xapp/Stellaluna.app"
rm -rf "${A:?}"
mkdir -p "$P/build/xapp" "$A"
ditto "$P/game/Stellaluna.app" "$A"
B="$A/Contents/MacOS/Stellaluna"
lipo -create "$P/game/Stellaluna.app/Contents/MacOS/Stellaluna" "$X/stl/stl" -output "$B"
mkdir -p "$A/Contents/Frameworks"
cp "$X/libxlrt.dylib" "$A/Contents/Frameworks/libxlrt.dylib"
find "$A" -name _CodeSignature -type d -prune -exec rm -rf {} +
codesign -f -s - --deep "$A" 2>/dev/null || codesign -f -s - "$A"
echo "$A"
