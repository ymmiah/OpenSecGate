# Accuracy, verified source evidence and plain-English reports

The existing six context dimensions and decision rules are unchanged. This
increment adds independently checkable evidence, not extra guessed severity.

## Official offline dependency database

The native runner now requires a trusted dated hash manifest for the required
OSV ecosystem archives in tools/osv-db-cache. The expected directory is:

```
osv-db-cache/
  manifest.json
  osv-scalibr/PyPI/all.zip
  osv-scalibr/npm/all.zip
```

The manifest has schema_version 1 and a databases object keyed by PyPI and/or
npm. Each row contains sha256, bytes and source_date (YYYY-MM-DD, from the
verified publisher response). Stage only the needed ecosystems, hash the actual
copied bytes and recheck after scanner execution. Missing, changed, malformed,
future or unverified archives cannot produce a clean dependency scan. Verified
archives over seven days old retain findings but make overall coverage partial.
The seven-day limit is a project decision, not an upstream SLA.

Official public archives: https://google.github.io/osv-scanner/usage/offline-mode/
No implicit download or per-project query is performed. Cloud validation was
performed separately after the Windows endpoint's Norton Safe Web blocked the
public archive download; Norton settings and blocked archives were not altered
or transferred back to the machine.

## Same-snapshot Python context

When a simple static PEP 621 pyproject.toml is paired with exact requirements.txt,
check every declared runtime requirement against the pinned package version.
This establishes direct and declared runtime dependency intent, not deployment.
Conditional markers, dynamic declarations, extras, URLs, unpaired manifests,
and inconsistent pins remain unsupported rather than guessed.

Hash-reviewed pure-Python wheels in tools/wheel-evidence can supply exact
distribution name, version and import names from wheel metadata, without
installing or executing the wheels. The manifest contains schema_version 1 and
wheels rows with file and sha256. Only a consistent mapping for every observed
version of that distribution is used. Contradictory explicit mappings are not
accepted. Static imports are not proof of actual execution or reachable exploit.

## Exact advisory and clear report

Read only the matched original OSV advisory record from the verified archive.
Corroborate package identity and installed version against understood affected
ranges or explicit version lists. Select a fixed boundary only when one
unambiguous matching range provides one. The public advisory title is bounded
and escaped; raw advisory details, code snippets and arbitrary scanner prose
are never emitted. Unsupported ranges, missing source, ambiguous fixes and
unavailable project facts remain explicitly unknown.

Every finding answers what, where, why here, certainty, correction and retest
before its technical trace. A package-wide highest fixed boundary is a candidate
for evaluation, not a promise of compatibility or safety. Always rescan the
new lockfile: an upgrade may introduce another advisory.

## Scope and evidence

Public bulk archives and the published wheels for the intentionally selected
synthetic fixtures were obtained only in the cloud. No real target was scanned.
Actual scans used a process-inherited Linux seccomp filter denying external
socket creation; the expected denial of IPv4/IPv6 was checked. No target code,
dependency or workflow was installed or executed.

The original severity-only comparator and held-out research labels remain
untouched. Small controlled acceptance results are not a formal accuracy study.
