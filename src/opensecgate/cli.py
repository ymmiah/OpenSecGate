"""OpenSecGate command-line entry point: explicit local evidence, fail-closed results."""

import argparse
import hashlib
import json
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from .cli_inputs import InputError, _as_of, load_bundle, load_context, safe_path
from .context_cache import load_context_cache
from .decision import Decision, DecisionReason, DecisionReport, evaluate_policy_file
from .enrichment import enrich_report
from .integration import combine_reports
from .reporting import render_html, render_json, render_sarif, render_summary, render_text

EXIT_PASS = 0
EXIT_WARN = 1
EXIT_BLOCK = 2
EXIT_ERROR = 3


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's normal diagnostic can echo arbitrary input.
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, "Invalid command arguments. See --help.\n")


def parser():
    p = _Parser(prog="opensecgate", description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("evaluate", "Replay hash-checked saved scanner reports."),
        ("scan", "Scan an explicitly authorised local project."),
    ):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("--policy", type=Path, required=True, help="Trusted local policy YAML")
        cmd.add_argument("--context", type=Path, help="Explicitly paired local context JSON")
        cmd.add_argument(
            "--context-cache", type=Path,
            help="Trusted offline KEV/EPSS cache directory; native default: tools/context-cache",
        )
        cmd.add_argument("--output", type=Path, required=True, help="New report directory")
        if name == "evaluate":
            cmd.add_argument(
                "--bundle", type=Path, required=True, help="Saved report manifest JSON"
            )
        else:
            cmd.add_argument("--project", type=Path, required=True)
            cmd.add_argument("--tools", type=Path, required=True)
            cmd.add_argument("--pins", type=Path, required=True)
            cmd.add_argument("--semgrep-rules", type=Path, required=True)
            cmd.add_argument("--gitleaks-config", type=Path, required=True)
            cmd.add_argument("--as-of", help="UTC evidence date (default: today)")
            cmd.add_argument(
                "--authorised",
                action="store_true",
                help="Confirm this local project is authorised for static scanning",
            )
            cmd.add_argument(
                "--allow-osv-network",
                action="store_true",
                help="Explicitly permit the OSV public advisory query",
            )
            cmd.add_argument(
                "--timeout", type=int, default=120, help="Scanner process timeout in seconds"
            )
    return p


def _blocked(code, message):
    return DecisionReport(
        Decision.BLOCK, (), None, None, False, False, (DecisionReason(code, message),)
    )


def _write_reports(path, result, scan, provenance, anchors=None):
    # Render everything before creating anything; no partial output is reported
    # as success. The new directory is private and cannot overwrite prior work.
    databases = provenance.get("execution", {}).get("osv_databases")
    rendered = {
        "decision.json": render_json(result, scan, anchors=anchors),
        "report.txt": render_text(result, scan, anchors=anchors, databases=databases),
        "report.html": render_html(result, scan, anchors=anchors, databases=databases),
        "report.sarif": render_sarif(result, scan, anchors=anchors),
        "summary.md": render_summary(result, scan, anchors=anchors),
        "provenance.json": json.dumps(provenance, sort_keys=True, indent=2, allow_nan=False) + "\n",
    }
    root = safe_path(path.parent, kind="directory") / path.name
    if not path.name or path.name in (".", ".."):
        raise InputError("Invalid report destination")
    root.mkdir(mode=0o700, exist_ok=False)
    for filename, body in rendered.items():
        with (root / filename).open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(body)
    # Completion marker is published last. Consumers must also honour the exit code.
    complete = {
        "schema_version": 1,
        "decision": result.decision.value,
        "files": {
            name: hashlib.sha256(body.encode("utf-8")).hexdigest()
            for name, body in sorted(rendered.items())
        },
    }
    with (root / "complete.json").open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(complete, indent=2, sort_keys=True) + "\n")
    return root


def _destination(args):
    path = args.output
    if not path.name or path.name in (".", ".."):
        raise InputError("Invalid report destination")
    root = safe_path(path.parent, kind="directory") / path.name
    if root.exists() or root.is_symlink():
        raise InputError("Report destination already exists")
    if args.command == "scan":
        project = safe_path(args.project, kind="directory")
        if root.is_relative_to(project):
            raise InputError("Report directory must be outside the scan project")
    return root


def _compute(args):
    anchors = None
    with tempfile.TemporaryDirectory(prefix="opensecgate-context-") as directory:
        if args.command == "evaluate":
            with tempfile.TemporaryDirectory(prefix="opensecgate-replay-") as reports_dir:
                as_of, reports, provenance = load_bundle(args.bundle, Path(reports_dir))
                scan = combine_reports(reports)
            context, context_provenance = load_context(
                args.context, as_of=as_of, staging=Path(directory)
            )
            if args.context_cache is not None:
                context, cached = load_context_cache(context, args.context_cache, Path(directory))
                context_provenance["offline_cache"] = cached
            enriched = enrich_report(scan, inputs=context)
        else:
            from .runner import run_scanners

            if not args.authorised:
                raise InputError("Local scan authorisation is required")
            project = safe_path(args.project, kind="directory")
            if args.context is not None and safe_path(args.context).is_relative_to(project):
                raise InputError("Trusted context manifest must be outside scan project")
            as_of = _as_of(args.as_of) if args.as_of is not None else datetime.now(UTC).date()
            context, context_provenance = load_context(
                args.context, as_of=as_of, staging=Path(directory)
            )
            cache = args.context_cache if args.context_cache is not None else (
                safe_path(args.tools, kind="directory", missing=True) / "context-cache"
            )
            cache = safe_path(cache, kind="directory", missing=True)
            if cache.is_relative_to(project):
                raise InputError("Intelligence cache must be outside scan project")
            context, cached = load_context_cache(context, cache, Path(directory))
            context_provenance["offline_cache"] = cached
            run = run_scanners(
                project,
                tools_root=args.tools,
                pin_manifest=args.pins,
                semgrep_rules=args.semgrep_rules,
                gitleaks_config=args.gitleaks_config,
                authorized=args.authorised,
                allow_osv_network=args.allow_osv_network,
                timeout_seconds=args.timeout,
                context_inputs=context,
            )
            scan = run.report
            anchors = run.anchors
            enriched = run.enriched
            if enriched is None:
                raise InputError("Native context was not evaluated")
            provenance = {"mode": "local_static_scan", "execution": run.to_dict()}
        provenance["context"] = context_provenance
        result = evaluate_policy_file(enriched, safe_path(args.policy, missing=True))
    # Invalid policy/evidence results have no per-finding decision records.
    return (result, scan if result.input_valid else None, provenance,
            anchors if result.input_valid else None)


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        output = _destination(args)
    except (OSError, ValueError, TypeError):
        print("BLOCK: invalid or unsafe report destination.", file=sys.stderr)
        return EXIT_ERROR
    try:
        result, scan, provenance, anchors = _compute(args)
    except Exception:  # noqa: BLE001 - CLI must not expose raw scanner/manifest data.
        result = _blocked(
            "INPUT_INVALID", "Input evidence could not be validated; the gate is blocked."
        )
        scan = None
        anchors = None
        provenance = {"mode": "invalid_input", "source_execution_verified": False}
    try:
        _write_reports(output, result, scan, provenance, anchors)
    except Exception:  # noqa: BLE001 - output errors must never become PASS.
        print("BLOCK: report output failed; no usable gate result was published.", file=sys.stderr)
        return EXIT_ERROR
    if not result.input_valid:
        detail = "invalid evidence or policy"
    elif result.scan_status is None or result.scan_status.value != "SUCCESS":
        detail = "incomplete scanner evidence"
    else:
        detail = "valid decision evidence"
    print(f"{result.decision.value}: {detail}")
    if detail != "valid decision evidence":
        return EXIT_ERROR
    return {Decision.PASS: EXIT_PASS, Decision.WARN: EXIT_WARN, Decision.BLOCK: EXIT_BLOCK}[
        result.decision
    ]
