#!/usr/bin/env python3.11
"""Offline stage-approval, run-row, summary, K5, and C0.1 evidence CLI.

This tool never contacts a console.  The implementation is split into focused
sibling modules; this file is the thin CLI/orchestrator and re-exports the
public names for existing callers and tests:

* ``rs_evidence_registry.py``: gate-registry loading, constants, primitive
  checks and artifact-hash binding (``verify_artifact_hashes``).
* ``rs_evidence_records.py``: approval/run schema validation, append, log
  loading and lane summary/reliability.
* ``rs_evidence_k5.py``: K5 loader handshake log/result-page verification.
* ``rs_evidence_c01.py``: C0.1 bundle verification and ``convert-c01``.
* ``rs_c0_contract.py``: shared C0.1 approval/row/bundle rules also used by
  ``c0_bundle_check.py``.

Single C0.1 -> G1 evidence flow: the operator fills
``chains/flan-1442/entry/c0.1/C0-APPROVAL.json`` from observed console data
and keeps ``rs-c0-row/2`` rows as raw evidence. Run::

    rs_stage_evidence.py convert-c01 --approval C0-APPROVAL.json \\
        --row <rs-c0-row/2> --bundle-dir chains/flan-1442/entry/c0.1 \\
        --out-approval <approval.json> --out-run <run.json>

The converter verifies the bundle files/hashes and emits an rs-stage-approval/1
record for gate C0.1.  A complete APPROVED source also emits an rs-stage-run/1
row; a TEMPLATE_NOT_APPROVED source writes only the approval (``template_only``
true, ``run_written`` false, no run file).  Append an approved run row with
``append-run --verify-files --artifact-map <map.json>`` so the
raw row file and every required artifact hash are checked before the log is
written.  The artifact map is a JSON object mapping each key in
``GATES[gate]["hash_keys"]`` (for example ``bundle``, ``manifest``, ``elf``,
``page``) to a local file path; every required key must be present, no unknown
key is allowed, relative paths resolve from the current working directory, and
each file's SHA-256 must match the approval/run hash.

Gates before calibration (``requires_offsets=false``) use bundle-related
pinned anchors; their preresult offsets fields carry the approval registry id
and bundle hash.  Offset id/hash matching applies only when both the
prerequisite gate and the consumer gate are calibrated.  For gate C0.1, the
converted run uses the explicit non-applicable tokens
``n/a-c0.1-boot-id-not-applicable`` and ``n/a-c0.1-nonce-not-applicable``
unless the raw row carries observed ``boot_id``/``nonce`` values.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from rs_evidence_registry import (  # noqa: E402
    ALLOWED_REGISTRY_IDS,
    C01_REGISTRY_ID,
    DUMP_14_42_SHA256,
    EXIT_OK,
    EXIT_REJECT,
    EXIT_USAGE,
    FIRMWARE,
    GATES,
    HAND_SET_KEYS,
    HEX_BODY_RE,
    HEX_RE,
    KERNEL_BUILD,
    KERNEL_BUILD_OFFSET,
    LANES,
    PLACEHOLDER_WORDS,
    REGISTRY_ID,
    REGISTRY_PATH,
    SCHEMA_APPEND,
    SCHEMA_APPROVAL,
    SCHEMA_APPROVAL_CHECK,
    SCHEMA_GATE_REGISTRY,
    SCHEMA_K5_LOG,
    SCHEMA_K5_RESULT,
    SCHEMA_K5_VERIFY,
    SCHEMA_RUN,
    SCHEMA_SUMMARY,
    SCOPE_KEYS,
    SHA_RE,
    TOKEN_RE,
    UA_EXACT,
    UA_RE,
    UTC_RE,
    StageEvidenceError,
    canonical_json,
    check_no_placeholders,
    fail,
    has_exact_ua,
    is_placeholder,
    normalize_scope,
    parse_utc,
    read_artifact_map,
    read_json,
    require_nonempty_text,
    require_sha,
    require_token,
    sha256_bytes,
    sha256_file,
    validate_anchors,
    validate_hashes,
    validate_stage_extra_value,
    validate_stage_extras,
    verify_artifact_hashes,
)
from rs_evidence_records import (  # noqa: E402
    APPROVAL_ALLOWED_KEYS,
    BAD_HEALTH_KEYS,
    CONSOLE_STATE_KEYS,
    CRITERIA_KEYS,
    HEALTH_KEYS,
    PRERESULT_KEYS,
    RELIABILITY_THRESHOLDS,
    RUN_KEYS,
    append_run,
    load_log_rows,
    result_conditions,
    summarize_rows,
    validate_approval,
    validate_preresult,
    validate_run_schema,
)
from rs_evidence_k5 import (  # noqa: E402
    K5_LOG_EVENTS,
    K5_REFUSAL_CODES,
    K5_RESULT_RE,
    parse_k5_result_page,
    read_jsonl,
    validate_k5_log_row,
    verify_k5,
)
from rs_evidence_c01 import (  # noqa: E402
    DEFAULT_C01_BUNDLE_DIR,
    convert_c01,
    verify_c01_bundle,
)

__all__ = [
    "ALLOWED_REGISTRY_IDS", "APPROVAL_ALLOWED_KEYS", "BAD_HEALTH_KEYS",
    "C01_REGISTRY_ID", "CONSOLE_STATE_KEYS", "CRITERIA_KEYS",
    "DEFAULT_C01_BUNDLE_DIR", "DUMP_14_42_SHA256", "EXIT_OK", "EXIT_REJECT",
    "EXIT_USAGE", "FIRMWARE", "GATES", "HAND_SET_KEYS", "HEALTH_KEYS",
    "HEX_BODY_RE", "HEX_RE", "K5_LOG_EVENTS", "K5_REFUSAL_CODES",
    "K5_RESULT_RE", "KERNEL_BUILD", "KERNEL_BUILD_OFFSET", "LANES",
    "PLACEHOLDER_WORDS", "PRERESULT_KEYS", "REGISTRY_ID", "REGISTRY_PATH",
    "RELIABILITY_THRESHOLDS", "RUN_KEYS", "SCHEMA_APPEND", "SCHEMA_APPROVAL",
    "SCHEMA_APPROVAL_CHECK", "SCHEMA_GATE_REGISTRY", "SCHEMA_K5_LOG",
    "SCHEMA_K5_RESULT", "SCHEMA_K5_VERIFY", "SCHEMA_RUN", "SCHEMA_SUMMARY",
    "SCOPE_KEYS", "SHA_RE", "TOKEN_RE", "UA_EXACT", "UA_RE", "UTC_RE",
    "StageEvidenceError", "append_run", "canonical_json",
    "check_no_placeholders", "convert_c01", "fail", "has_exact_ua",
    "is_placeholder", "load_log_rows", "normalize_scope", "parse_k5_result_page",
    "parse_utc", "read_artifact_map", "read_json", "read_jsonl",
    "require_nonempty_text", "require_sha", "require_token",
    "result_conditions", "sha256_bytes", "sha256_file", "summarize_rows",
    "validate_anchors", "validate_approval", "validate_hashes",
    "validate_k5_log_row", "validate_preresult", "validate_run_schema",
    "validate_stage_extra_value", "validate_stage_extras",
    "verify_artifact_hashes", "verify_c01_bundle", "verify_k5",
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline stage evidence validator.")
    sub = parser.add_subparsers(dest="command", required=True)

    check_approval = sub.add_parser("validate-approval", help="validate an rs-stage-approval/1 file")
    check_approval.add_argument("--approval", required=True)
    check_approval.add_argument("--require-complete", action="store_true")
    check_approval.add_argument(
        "--bundle-dir",
        default=None,
        help="for gate C0.1, verify bundle files/hashes against the approval",
    )
    check_approval.add_argument(
        "--artifact-map",
        default=None,
        help="JSON object mapping each required hash key to a file path; SHA-256 is checked",
    )

    append_cmd = sub.add_parser("append-run", help="validate and append one rs-stage-run/1 row")
    append_cmd.add_argument("--approval", required=True)
    append_cmd.add_argument("--log", required=True)
    append_cmd.add_argument("--row", required=True, help="run row JSON file")
    append_cmd.add_argument(
        "--verify-files",
        action="store_true",
        help="verify raw_log_path exists and matches raw_log_sha256 before appending",
    )
    append_cmd.add_argument(
        "--artifact-map",
        default=None,
        help="JSON object mapping each required hash key to a file path; SHA-256 is checked",
    )

    convert_cmd = sub.add_parser(
        "convert-c01",
        help="convert C0.1 C0-APPROVAL.json + rs-c0-row/2 into rs-stage-approval/1 and rs-stage-run/1",
    )
    convert_cmd.add_argument("--approval", required=True, help="C0.1 C0-APPROVAL.json")
    convert_cmd.add_argument("--row", required=True, help="rs-c0-row/2 JSON row")
    convert_cmd.add_argument(
        "--bundle-dir",
        default=None,
        help="C0.1 bundle directory (default: chains/flan-1442/entry/c0.1 when present)",
    )
    convert_cmd.add_argument("--out-approval", required=True)
    convert_cmd.add_argument("--out-run", required=True)
    convert_cmd.add_argument("--run-id", default=None)

    summary_cmd = sub.add_parser("summary", help="compute summaries and reliability counts")
    summary_cmd.add_argument("--log", required=True)
    summary_cmd.add_argument("--out", default=None)

    k5_cmd = sub.add_parser("verify-k5", help="verify K5 result page JSON and loader log rows")
    k5_cmd.add_argument("--log", required=True)
    k5_cmd.add_argument("--result-page", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "validate-approval":
            path = Path(args.approval)
            approval = read_json(path)
            info = validate_approval(approval)
            bundle_checked = False
            if args.bundle_dir is not None:
                if info["gate"] != "C0.1":
                    fail("BUNDLE_NOT_APPLICABLE", "--bundle-dir applies only to gate C0.1 approvals")
                verify_c01_bundle(approval, Path(args.bundle_dir))
                bundle_checked = True
            artifacts_checked = False
            if args.artifact_map is not None:
                verify_artifact_hashes(
                    info["hashes"],
                    info["gate"],
                    read_artifact_map(Path(args.artifact_map)),
                )
                artifacts_checked = True
            out = {
                "schema": SCHEMA_APPROVAL_CHECK,
                "ok": True,
                "approval_sha256": sha256_file(path),
                "gate": info["gate"],
                "lane": info["lane"],
                "status": info["status"],
                "approval_complete": info["approval_complete"],
                "run_authorized": info["run_authorized"],
                "complete": info["complete"],
                "missing_fields": info["missing_fields"],
                "run_ready": info["complete"],
                "bundle_checked": bundle_checked,
                "artifacts_checked": artifacts_checked,
            }
            print(json.dumps(out, indent=2, sort_keys=True) + "\n", end="")
            if args.require_complete and not info["complete"]:
                fail("APPROVAL_NOT_APPROVED", "approval is incomplete: " + ", ".join(info["missing_fields"]))
            return EXIT_OK
        if args.command == "append-run":
            row = read_json(Path(args.row))
            artifact_map = (
                read_artifact_map(Path(args.artifact_map)) if args.artifact_map is not None else None
            )
            out = append_run(
                Path(args.approval),
                Path(args.log),
                row,
                verify_files=bool(args.verify_files),
                artifact_map=artifact_map,
            )
            print(json.dumps(out, indent=2, sort_keys=True) + "\n", end="")
            return EXIT_OK
        if args.command == "convert-c01":
            out = convert_c01(
                Path(args.approval),
                Path(args.row),
                Path(args.out_approval),
                Path(args.out_run),
                bundle_dir=Path(args.bundle_dir) if args.bundle_dir else None,
                run_id=args.run_id,
            )
            print(json.dumps(out, indent=2, sort_keys=True) + "\n", end="")
            return EXIT_OK
        if args.command == "summary":
            rows = load_log_rows(Path(args.log))
            out = summarize_rows(rows)
            text = json.dumps(out, indent=2, sort_keys=True) + "\n"
            if args.out:
                Path(args.out).write_text(text, encoding="utf-8")
            print(text, end="")
            return EXIT_OK
        if args.command == "verify-k5":
            out = verify_k5(Path(args.log), Path(args.result_page))
            print(json.dumps(out, indent=2, sort_keys=True) + "\n", end="")
            return EXIT_OK
        fail("BAD_COMMAND", f"unknown command {args.command!r}", EXIT_USAGE)
        return EXIT_USAGE
    except StageEvidenceError as exc:
        error = {
            "schema": "rs-stage-evidence-error/1",
            "ok": False,
            "error": {"code": exc.code, "message": exc.message},
        }
        print(json.dumps(error, sort_keys=True), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
