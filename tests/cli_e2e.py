#!/usr/bin/env python3
"""Black-box CLI acceptance tests. Python stdlib only; no network or browser required."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import time
import traceback

import cli_auth
import cli_config
import cli_daemon
import cli_events
import cli_http
import cli_output
import cli_tasks
import cli_tools
from cli_fixture import CaseSkipped, Fixture
from platform_support import WINDOWS, test_temp_base
from raw_output_acceptance import raw_semantic_disclosure


CASES = [
    raw_semantic_disclosure,
    cli_config.offline_skills,
    cli_config.global_agents,
    cli_config.state_and_discovery,
    cli_output.json_inputs_and_outputs,
    cli_output.multimodal_media_and_inline_flag,
    cli_daemon.session_and_restart,
    cli_config.changed_and_deleted_config,
    cli_daemon.simultaneous_startup,
    cli_daemon.timeout_and_disconnect,
    cli_output.interrupted_stdin,
    cli_output.stdin_deadline,
    cli_config.configuration_errors_redact_values,
    cli_events.events_deadline_spans_bootstrap,
    cli_events.events_deadline_spans_bootstrap_and_callback,
    cli_events.events_stdin_deadline,
    cli_events.events_interrupts_bootstrap_and_active,
    cli_events.events_stdout_backpressure_is_interruptible,
    cli_events.events_stdout_preserves_unicode,
    cli_output.oneshot_signals_clean_process_group,
    cli_daemon.saturated_control_channel,
    cli_daemon.unclean_stop_requires_explicit_recovery,
    cli_daemon.lost_server_requires_reset,
    cli_http.http_delete_error_is_reported,
    cli_http.http_delete_timeout_is_reported,
    cli_http.http_optional_session_delete,
    cli_http.interrupt_after_result_preserves_known_outcome,
    cli_http.oneshot_unknown_inspect_closes_session,
    cli_http.oneshot_unknown_inspect_signal_preserves_error,
    cli_tasks.oneshot_task_rejection_closes_session,
    cli_http.http_without_ca_store_keeps_tls_validation,
    cli_daemon.burst_admission,
    cli_daemon.admission_uses_original_deadline,
    cli_daemon.insecure_unix_endpoint_rejected_before_write,
    cli_output.text_mode_crlf_and_empty_outputs,
    cli_events.events_clean_sep3415_and_transport_header_rules,
    cli_http.http_session_404_requires_reset,
    cli_auth.oauth_cli_login_refresh_diagnostics_and_logout,
    cli_config.unprivileged_execute_only_ancestors,
    cli_tasks.v07_call_dual_clock_progress_and_force_reset,
    cli_config.v07_config_validate_enabled_and_server_timeout,
    cli_tools.v07_tools_filter_and_summary,
    cli_auth.v07_auth_login_flags_and_conflicts,
    cli_tools.v09_deep_arguments_and_schema_match_oneshot,
    cli_tools.v09_input_payload_limits_match_oneshot,
    cli_tools.v09_tool_catalog_cache_and_refresh,
    cli_tools.v09_cross_server_grep,
    cli_auth.v09_oauth_cimd_and_client_credentials,
    cli_tools.v09_generic_resources,
    cli_daemon.daemon_reload_lifecycle_and_fail_closed,
    cli_daemon.daemon_reload_mismatch_and_pre_reload_upgrade,
    cli_output.agent_ergonomics_default_text_diagnostics_and_kv_operators,
    cli_output.stdout_failure_uses_selected_diagnostic_format,
    cli_output.search_hint_unknown_server_and_daemon_reset_text,
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--artifacts", type=Path, default=test_temp_base() / "mcpcli-e2e")
    parser.add_argument("--case", action="append", choices=[case.__name__ for case in CASES])
    parser.add_argument("--report", type=Path)
    options = parser.parse_args()
    source_binary = options.binary.resolve(strict=True)
    options.artifacts.mkdir(parents=True, exist_ok=True)
    snapshot = Path(tempfile.mkdtemp(prefix="binary-", dir=options.artifacts))
    binary = snapshot / ("mcpcli.exe" if WINDOWS else "mcpcli")
    shutil.copy2(source_binary, binary)
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    outcomes = []
    for case in CASES:
        if options.case and case.__name__ not in options.case:
            continue
        fixture = Fixture(binary, options.artifacts, case.__name__)
        started = time.monotonic()
        outcome = {"case": case.__name__, "artifacts": str(fixture.root)}
        try:
            print(f"START {case.__name__}", flush=True)
            case(fixture)
            outcome["passed"] = True
        except CaseSkipped as error:
            outcome["passed"] = False
            outcome["skipped"] = str(error)
        except Exception:
            outcome["passed"] = False
            outcome["error"] = traceback.format_exc()
        finally:
            cleanup_failures = fixture.cleanup()
        if cleanup_failures:
            outcome["passed"] = False
            outcome["error"] = outcome.get("error", "") + "\n".join(cleanup_failures)
        if outcome.get("skipped"):
            print(f"SKIP {case.__name__}: {outcome['skipped']}", flush=True)
        elif outcome["passed"]:
            print(f"PASS {case.__name__}", flush=True)
        else:
            print(f"FAIL {case.__name__}\n{outcome['error']}", flush=True)
        outcome["seconds"] = round(time.monotonic() - started, 3)
        outcomes.append(outcome)
    report = {"passed": sum(case["passed"] for case in outcomes), "total": len(outcomes),
              "source_binary": str(source_binary), "binary": str(binary),
              "sha256": binary_hash, "cases": outcomes,
              "skipped": sum("skipped" in case for case in outcomes)}
    if options.report:
        options.report.parent.mkdir(parents=True, exist_ok=True)
        options.report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"passed": report["passed"], "skipped": report["skipped"],
                      "total": report["total"]}), flush=True)
    return 0 if report["passed"] + report["skipped"] == report["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
