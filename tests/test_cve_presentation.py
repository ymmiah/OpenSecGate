"""CVE references must be visible without opening the technical appendix."""
import re
from dataclasses import replace
from pathlib import Path

from test_integration import reports
from test_reporting import evaluate

from opensecgate.integration import combine_reports
from opensecgate.models import Scanner
from opensecgate.policy import load_policy
from opensecgate.reporting import render_html, render_json

ROOT = Path(__file__).resolve().parents[1]


def _report(scan):
    decision = evaluate(scan, load_policy(ROOT / "policy.yml"))
    return decision, render_html(decision, scan)


def _article(html, index):
    return re.search(
        rf'<article class="finding" aria-labelledby="finding-{index+1}">.*?</article>',
        html, re.DOTALL,
    ).group()


def test_real_reported_cve_ids_visible_and_copyable():
    scan = combine_reports(reports())
    report, html = _report(scan)
    main = html.split('<details class="audit">', 1)[0]
    before = render_json(report, scan)
    count = 0
    for i, finding in enumerate(scan.findings):
        ids = [v for v in finding.vulnerability_ids if re.fullmatch(r"CVE-\d{4}-\d{4,19}", v)]
        article = _article(main, i)
        if ids:
            count += len(ids)
            assert "Reported CVE" in article
            for cve in ids:
                assert cve in article
                assert "https://www.cve.org/CVERecord?id=" + cve in article
            assert article.index("Reported CVE") < article.index("Location")
        elif finding.scanner != Scanner.OSV:
            assert "Scanner rule" in article and finding.rule_id in article
    assert count > 0
    assert "CVE-2021-23337" in main
    assert render_json(report, scan) == before
    assert '<a ' not in main and 'href=' not in main


def test_non_cve_advisory_and_synthetic_ids_not_invented():
    scan = combine_reports(reports())
    i = next(i for i, item in enumerate(scan.findings) if item.scanner == Scanner.OSV)
    original = scan.findings[i]
    clean = combine_reports(reports('clean'))
    scans = tuple(replace(summary, finding_indexes=(0,), exit_code=1)
                  if summary.scanner == Scanner.OSV else summary for summary in clean.scans)
    for identifier, url in (
        ("GHSA-29mw-wpgm-hmr9", "https://github.com/advisories/GHSA-29mw-wpgm-hmr9"),
        ("PYSEC-2018-28", "https://osv.dev/vulnerability/PYSEC-2018-28"),
        ("OSV-SYNTHETIC-ONLY", None),
        ("CVE-not-a-valid-identifier", None),
    ):
        item = replace(original, rule_id=identifier, vulnerability_ids=(identifier,))
        _, html = _report(replace(clean, scans=scans, findings=(item,)))
        article = _article(html, 0)
        assert "Advisory ID (no CVE reported)" in article
        assert identifier in article
        assert "Reported CVE:" not in article
        if url:
            assert url in article
        else:
            assert "Registry lookup (copy)" not in article


def test_unpaired_source_does_not_guess_a_reference():
    scan = combine_reports(reports())
    decision, _ = _report(scan)
    main = render_html(decision).split('<details class="audit">', 1)[0]
    assert "Reference unavailable: scanner source not paired." in main
    assert "Registry lookup (copy)" not in main

