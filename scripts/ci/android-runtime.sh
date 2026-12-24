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

# The stock image lacks Python, and UID 2000 cannot run the two root-only setuid fixtures.
set -- --exact --test-threads 1 \
    --skip agents::tests::traverses_execute_only_ancestor_as_unprivileged_user \
    --skip skills::tests::traverses_execute_only_ancestor_as_unprivileged_user \
    --skip daemon::dispatch::tests::execute_evicts_expired_tool_cache_on_server_state_access \
    --skip daemon::grep::tests::grep_one_server_hard_deadline_caps_failing_stdio_stderr_wait \
    --skip daemon::state::tests::mark_lost_clears_tool_cache_and_releases_byte_lease \
    --skip daemon::tests::events::closed_events_release_stream_capacity_while_the_server_is_busy \
    --skip daemon::tests::events::daemon_stream_eof_and_preclosed_requests_preserve_stderr \
    --skip daemon::tests::tools::daemon_tools_and_call_refresh_and_resources_end_to_end \
    --skip daemon::tests::tools::daemon_tools_grep_concurrency_margin_cancellation_and_connected_only \
    --skip daemon::tests::tasks::dual_clock_ready_cancel_sentinel_prevents_dispatch \
    --skip daemon::tests::tasks::dual_clock_ready_eof_prevents_dispatch \
    --skip daemon::tests::tasks::dual_clock_ready_results_survive_cancel_sentinel \
    --skip daemon::tests::reload::reload_inflight_call_times_out_and_force_cancels \
    --skip daemon::tests::reload::reload_preserves_unchanged_and_metadata_only_replaces_modified_and_fails_closed \
    --skip events_stream::tests::delivery::confirmed_callback_success_survives_bounded_eof_cleanup \
    --skip events_stream::tests::transport::direct_preclosed_requests_keep_diagnostics_and_error_ownership \
    --skip events_stream::tests::transport::direct_stream_requests_preserve_stderr_on_server_exit \
    --skip events_stream::tests::delivery::event_payload_lease_survives_callback_wait_for_push_and_poll \
    --skip events_stream::tests::delivery::total_deadline_cancels_both_callback_modes_without_committing_cursor \
    --skip mcp::tests::stderr_capture_tests::call_with_options_leased_gates_schema_mismatch_and_unnegotiated_task \
    --skip mcp::tests::stderr_capture_tests::stderr_capture_budget_fallback_keeps_child_stdio_working \
    --skip mcp::tests::stderr_capture_tests::stderr_capture_fast_exit_large_output_and_abort_lease_release \
    --skip mcp::tests::stderr_capture_tests::stdio_events_list_failure_surfaces_stderr_tail_and_close_releases_lease

listed=$(./runtime-tests --list "$@" </dev/null)
printf '%s\n' "$listed" | grep -Fx 'runtime::tests::locks_remain_singletons_after_reacquisition: test'
printf '%s\n' "$listed" | grep -Fx 'runtime::tests::android_lock_drop_unlocks_even_when_a_duplicate_is_open: test'
printf '%s\n' "$listed" | grep -Fx 'mcp::events::tests::early_replay_overflow_preserves_active_and_cancels_only_unfinished_requests: test'
printf '%s\n' "$listed" | grep -Fx 'mcp::events::tests::event_budget_exhaustion_wakes_subscribers_and_stops_receiving: test'
count=$(printf '%s\n' "$listed" | grep -c ': test$')
printf 'Android Rust tests selected: %s\n' "$count"
test "$count" -ge 250
# OAuth fixtures must not consume lines from the ADB shell script.
./runtime-tests "$@" </dev/null

cli() {
    ./mcpcli --config "$PWD/mcpcli.json" daemon "$1"
}
status_is() {
    status=$(./mcpcli --config "$PWD/mcpcli.json" --json daemon status)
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
