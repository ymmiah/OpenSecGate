# OpenSecGate changelog

## 1.0.0 - 30 December 2026

- Python CLI and GitHub Action with Semgrep, OSV-Scanner, Gitleaks and zizmor.
- Normalised findings, six evidence-based context signals, deterministic
  PASS/WARN/BLOCK policy, explicit fixed safety overrides and fail-closed
  scanner coverage.
- Local HTML, JSON, SARIF, written summary and provenance. Visible CVE/advisory
  IDs, verified locations and concise decision reasons.
- Opt-in, same-repository GitHub code scanning and redacted PR-comment
  publication. Exact native commit snapshot pairing. Secrets remain local.
- Hosted synthetic consumer fix-and-retest and optional Jenkins integration
  documented in the deployment acceptance pack.
- MIT licence for original OpenSecGate code only. Third-party tools
  and dependencies keep their existing licences.

Formal research evaluation and the scheduled academic code freeze remain
separate. No claim of superiority over severity-only gates is made.
