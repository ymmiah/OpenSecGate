"""Replay Stage 4 on development fixtures only; no live scans or benchmark labels."""

import argparse
import json
import re
import tempfile
from collections import Counter
from dataclasses import replace
from pathlib import Path

from check_combined_scanners import _SNAPSHOTS, replay
from check_context_enrichment import demo_inputs
from scanner_tools import ROOT

from opensecgate.decision import Decision, evaluate_policy_file, evaluate_report
from opensecgate.enrichment import ContextInputs, enrich_report
from opensecgate.integration import ReportInput, combine_reports
from opensecgate.models import Category, Scanner, Severity
from opensecgate.policy import load_policy
from opensecgate.secret_context import SecretLocationRules


def run_replay() -> dict:
    """Generate a deterministic report with known synthetic safety conditions."""
    policy = load_policy(ROOT / "policy.yml")
    positive = replay("positive")
    clean = replay("clean")

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        inputs = demo_inputs(root, positive)
        supplied = enrich_report(positive, inputs=inputs)
        malformed = root / "malformed-epss.csv"
        malformed.write_text("invalid synthetic report\n", encoding="utf-8")
        degraded = enrich_report(
            positive, inputs=replace(inputs, epss_csv=malformed, workflow_files={})
        )

        # One synthetic CVE membership, not a real assertion about the CVE.
        cve = next(
            advisory
            for finding in positive.findings
            if finding.category == Category.DEPENDENCY and finding.severity == Severity.MEDIUM
            for advisory in finding.vulnerability_ids
            if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", advisory)
        )
        kev = root / "kev-override-example.json"
        kev.write_text(
            json.dumps(
                {
                    "catalogVersion": "synthetic-override",
                    "dateReleased": "2026-12-22",
                    "count": 1,
                    "vulnerabilities": [{"cveID": cve}],
                }
            ),
            encoding="utf-8",
        )
        secret_path = next(
            finding.file_path
            for finding in positive.findings
            if finding.category == Category.SECRET
        )
        if secret_path is None:
            raise RuntimeError("The development secret fixture has no source path")
        overrides = enrich_report(
            positive,
            inputs=replace(
                inputs,
                kev_json=kev,
                epss_csv=malformed,
                secret_rules=SecretLocationRules(application_paths=(secret_path,)),
            ),
        )
        # A genuine incomplete integration result with three clean inputs.
        missing = combine_reports(
            ReportInput(
                scanner=scanner,
                version=version,
                path=ROOT / "tests/fixtures" / folder / f"clean.{suffix}",
                exit_code=0,
            )
            for scanner, (folder, suffix, version, _) in _SNAPSHOTS.items()
            if scanner != Scanner.GITLEAKS
        )
        empty_inputs = ContextInputs(as_of=inputs.as_of)
        clean_enriched = enrich_report(clean, inputs=empty_inputs)
        missing_enriched = enrich_report(missing, inputs=empty_inputs)
        invalid_policy = root / "invalid-policy.yml"
        invalid_policy.write_text("schema_version: 1\nschema_version: 1\n", encoding="utf-8")

        results = {
            "clean": evaluate_report(clean_enriched, policy),
            "supplied_context": evaluate_report(supplied, policy),
            "degraded_context": evaluate_report(degraded, policy),
            "fixed_safety_overrides": evaluate_report(overrides, policy),
            "missing_scanner": evaluate_report(missing_enriched, policy),
            "invalid_policy": evaluate_policy_file(clean_enriched, invalid_policy),
        }

        if results["clean"].decision != Decision.PASS or not results["clean"].is_clean:
            raise RuntimeError("Complete clean input did not produce a clean PASS")
        for name in ("supplied_context", "degraded_context", "fixed_safety_overrides"):
            result = results[name]
            if not result.input_valid or len(result.findings) != len(positive.findings):
                raise RuntimeError(f"Development evidence lost or rejected: {name}")
            if result.is_clean:
                raise RuntimeError(f"Findings reported as clean: {name}")

        for name in ("fixed_safety_overrides", "missing_scanner", "invalid_policy"):
            if results[name].decision != Decision.BLOCK or results[name].is_clean:
                raise RuntimeError(f"Unsafe aggregate outcome: {name}")

        override_codes = set()
        for position, context in enumerate(overrides.contexts):
            expected = (
                "KEV_BLOCK"
                if context.exploitation.kev_listed.value is True
                else "LIVE_SECRET_BLOCK"
                if context.secret_location.value == "APPLICATION"
                else None
            )
            if expected is not None:
                finding = results["fixed_safety_overrides"].findings[position]
                if (
                    finding.decision != Decision.BLOCK
                    or expected not in {reason.code for reason in finding.reasons}
                    or finding.score >= policy.thresholds["block"]
                ):
                    raise RuntimeError(
                        "A fixed override was not demonstrated below BLOCK threshold"
                    )
                override_codes.add(expected)
        if override_codes != {"KEV_BLOCK", "LIVE_SECRET_BLOCK"}:
            raise RuntimeError("Both fixed safety overrides must be demonstrated")

        if results["invalid_policy"].input_valid:
            raise RuntimeError("Invalid policy was not identified as invalid")

        if evaluate_report(supplied, policy).to_dict() != results["supplied_context"].to_dict():
            raise RuntimeError("The decision replay is not deterministic")

        return {
            "evidence_type": "development fixtures; synthetic context; not evaluation benchmark",
            "policy": policy.to_dict(),
            "policy_digest": policy.digest,
            "synthetic_override_cve": cve,
            "scenarios": {name: result.to_dict() for name, result in results.items()},
            "summary": {
                name: {
                    "decision": result.decision.value,
                    "input_valid": result.input_valid,
                    "scan_is_clean": result.scan_is_clean,
                    "is_clean": result.is_clean,
                    "finding_decisions": dict(
                        sorted(Counter(item.decision.value for item in result.findings).items())
                    ),
                }
                for name, result in results.items()
            },
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "reports/decision/replay.json")
    args = parser.parse_args()
    evidence = run_replay()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for name, summary in evidence["summary"].items():
        print(f"{name}: {summary['decision']} ({summary['finding_decisions']})")
    print("Development replay only; no evaluation labels or live scanner runs.")


if __name__ == "__main__":
    main()
