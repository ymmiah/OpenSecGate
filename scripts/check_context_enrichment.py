"""Replay all six context signals with saved scanner reports and synthetic evidence."""

import argparse
import json
import re
import tempfile
from dataclasses import replace
from datetime import date
from pathlib import Path

from check_combined_scanners import replay
from check_osv_adapter import NPM_LOCK
from check_zizmor_adapter import POSITIVE
from scanner_tools import ROOT

from opensecgate.dependency_context import PipScopeReports
from opensecgate.enrichment import ContextInputs, enrich_report
from opensecgate.secret_context import SecretLocationRules


def demo_inputs(root, report):
    lock = root / "package-lock.json"
    lock.write_text(json.dumps(NPM_LOCK), encoding="utf-8")
    pip = json.loads(
        (ROOT / "tests/fixtures/dependency_scope/production.json").read_text(encoding="utf-8")
    )
    pip["install"][0]["metadata"].update(name="requests", version="2.19.0")
    production = root / "pip-production.json"
    production.write_text(json.dumps(pip), encoding="utf-8")
    source = root / "app.py"
    source.write_text("import requests\n", encoding="utf-8")
    workflow = root / "positive.yml"
    workflow.write_text(POSITIVE, encoding="utf-8")
    kev = root / "kev-example.json"
    kev.write_text(
        json.dumps(
            {
                "catalogVersion": "synthetic",
                "dateReleased": "2026-12-22",
                "count": 0,
                "vulnerabilities": [],
            }
        ),
        encoding="utf-8",
    )
    cves = sorted(
        {
            advisory
            for finding in report.findings
            for advisory in finding.vulnerability_ids
            if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", advisory)
        }
    )
    epss = root / "epss-example.csv"
    epss.write_text(
        "#model_version:synthetic,score_date:2026-12-22\ncve,epss,percentile\n"
        + "".join(f"{cve},0,0\n" for cve in cves),
        encoding="utf-8",
    )
    return ContextInputs(
        as_of=date(2026, 12, 23),
        npm_lockfiles={"package-lock.json": lock},
        pip_role_reports={"requirements.txt": production},
        pip_scope_reports={"requirements.txt": PipScopeReports(production=production)},
        source_groups={("PyPI", "requirements.txt"): {"app.py": source}},
        pypi_modules={"requests": ("requests",)},
        kev_json=kev,
        epss_csv=epss,
        secret_rules=SecretLocationRules(fixture_files=("example.txt",)),
        workflow_files={".github/workflows/positive.yml": workflow},
    )


def run_replay():
    report = replay("positive")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        inputs = demo_inputs(root, report)
        complete = enrich_report(report, inputs=inputs).to_dict()
        malformed = root / "malformed-epss.csv"
        malformed.write_text("invalid synthetic report\n", encoding="utf-8")
        degraded = enrich_report(
            report, inputs=replace(inputs, epss_csv=malformed, workflow_files={})
        ).to_dict()
    return {
        "evidence_type": "synthetic context inputs with saved scanner reports",
        "supplied_evidence": complete,
        "malformed_epss_and_missing_workflow": degraded,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "reports/context/enrichment.json")
    args = parser.parse_args()
    evidence = run_replay()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    supplied = evidence["supplied_evidence"]
    print(f"Context replay: {len(supplied['contexts'])} findings from four saved scanner reports.")
    print("Replayed supplied evidence and malformed EPSS with a missing workflow source.")


if __name__ == "__main__":
    main()
