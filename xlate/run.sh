#!/bin/sh
# Runs the translated app for N seconds and prints its log.
# usage: xlate/run.sh [seconds] [edition]
cd "$(dirname "$0")/.."
A=build/xapp/Stellaluna.app
EXE="$A/Contents/MacOS/$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$A/Contents/Info.plist")"
XL_VERBOSE=${XL_VERBOSE:-1} "$EXE" -ApplePersistenceIgnoreState YES > build/x/run.log 2>&1 &
PID=$!
T=0
while [ $T -lt ${1:-15} ] && kill -0 $PID 2>/dev/null; do sleep 1; T=$((T + 1)); done
if kill -0 $PID 2>/dev/null; then echo "== still running after $T s"; kill $PID; sleep 1; kill -9 $PID 2>/dev/null; else wait $PID; echo "== exited ($?) after $T s"; fi
grep -v '^$' build/x/run.log | head -${N:-80}
