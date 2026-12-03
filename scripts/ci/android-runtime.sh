#!/usr/bin/env bash
set -euo pipefail

binaries="${1:?expected the Android build output directory}"
# Android's shell domain can create socket files in /data/local/tests.
work=$(adb shell -n 'test "$(id -u)" = 2000 && umask 077 && mktemp -d /data/local/tests/mcpcli.XXXXXX' | tr -d '\r')
[[ "$work" =~ ^/data/local/tests/mcpcli\.[A-Za-z0-9]+$ ]]
trap 'adb shell -n "rm -rf -- $work" || true' EXIT

adb push "$binaries/mcpcli" "$work/mcpcli"
adb push "$binaries/mcpcli-runtime-tests" "$work/runtime-tests"
adb shell -T "cd '$work' && /system/bin/sh -s" <<'ANDROID'
set -eu
test "$(id -u)" = 2000
test "$(getprop ro.build.version.sdk)" = 35
test "$(getprop ro.product.cpu.abi)" = x86_64
umask 077
export HOME="$PWD/home" TMPDIR="$PWD/tmp" MCPCLI_RUNTIME_DIR="$PWD/run"
mkdir "$HOME" "$TMPDIR"
chmod 0700 mcpcli runtime-tests
printf '%s\n' '{"servers":{}}' > mcpcli.json

run_test() {
    listed=$(./runtime-tests --list --exact "$1")
    printf '%s\n' "$listed" | grep -Fx "$1: test"
    ./runtime-tests --exact "$1"
}
run_test runtime::tests::locks_remain_singletons_after_reacquisition
run_test runtime::tests::android_lock_drop_unlocks_even_when_a_duplicate_is_open

cli() {
    ./mcpcli --config "$PWD/mcpcli.json" daemon "$1"
}
status_is() {
    status=$(cli status)
    printf '%s\n' "$status"
    printf '%s\n' "$status" | grep -Eq '"running"[[:space:]]*:[[:space:]]*'"$1"
}
cleanup() {
    code=$?
    if [ "$code" -ne 0 ]; then
        for log in "$MCPCLI_RUNTIME_DIR"/*/startup.log; do
            if [ -f "$log" ]; then cat "$log"; fi
        done
    fi
    cli stop >/dev/null || true
    exit "$code"
}
trap cleanup EXIT

status_is false
cli start
status_is true
cli restart
status_is true
cli stop
status_is false
ANDROID
