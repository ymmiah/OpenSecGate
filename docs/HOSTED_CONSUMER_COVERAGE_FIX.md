# Hosted consumer coverage correction (30 December 2026)

The first genuine public consumer job 52713850352 reported an operational
BLOCK because the Gitleaks coverage parser read only the parenthesised byte
units. The pinned scanner actually emitted scanned ~3149 bytes (3.15 KB).
The normalized artifact verified Semgrep, OSV and zizmor success and Gitleaks
partial (COVERAGE_UNVERIFIED). It correctly withheld code scanning upload.
Exact local replay of that public inert commit reproduced the same log.

The exact integer before the parentheses is now checked against the
unchanged snapshot byte total. The rounded human-readable value is never
used as a replacement for that integer. Inconsistent byte values, ambiguous
multiple summaries, wrong count or non-redacted match still fail closed.
The consumer's inert regex is written as OPENSECGATE_SYNTHETIC_[M]ARKER
so its own rule declaration is not a marker match. This is a controlled
fixture correction, not an exemption from real secret scanning.

The publisher now logs only the fixed method and HTTP status or transport
failure, not response bodies, credentials or request URLs. It respects the
runner's configured HTTPS proxy and uses GitHub's established REST API version.
No certificate verification or source safety restriction is weakened.
