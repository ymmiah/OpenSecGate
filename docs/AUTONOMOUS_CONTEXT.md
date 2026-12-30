# Self-sufficient context engine

The original six-context architecture and policy weights are unchanged.
Native scans now discover source context directly from the verified snapshot.
A missing fact is still UNKNOWN, not a negative or proof of safety. No AI or
paid service is required.

## Native context ownership

- The nearest matching manifest scopes static import evidence; a nested
  project or sibling cannot provide source import evidence for another project.
- The native workflow parser uses the actual job containing a finding when
  its reported location is unambiguous. Job permissions override inherited
  declarations, workflow trigger evidence remains workflow-wide. If the line
  spans jobs or is ambiguous, retain conservative whole-workflow context.
  This is declared configuration, not proof of deployed token privileges.
- Native import observations include the exact matching source filenames.
  Dynamic imports, unresolved Python distribution-to-module identities, actual
  execution and reachability are not inferred. Replay format and historical
  context/decision digests remain unchanged.
- The reports show six-dimension completeness, including partial, unknown and
  not-applicable counts. The GitHub/Jenkins verifier independently recomputes
  totals from the context fields. Context completeness is not scanner coverage.
- A Python flat pinned requirements file cannot establish directness or runtime
  scope alone. Reviewed resolver outputs and package-to-import mappings are
  still used for these facts. Secret application/fixture identities must still
  be declared through trusted project context, not guessed from folder names.

## Offline vulnerability intelligence

Download public bulk CISA KEV and FIRST EPSS snapshots once on an approved
machine, keeping the original bytes. Official sources:
- https://github.com/cisagov/kev-data (official CISA JSON mirror)
- https://www.first.org/epss/data.html (daily data and historical files)

No API key or per-project requests are needed. The user must only explicitly
download or refresh the public files when desired. The scanner never downloads
these feeds implicitly. Prepare an offline cache with:

```bash
python scripts/prepare_context_cache.py --kev kev.json --epss epss.csv.gz \
  --output /trusted/intelligence/cache-20261229 --as-of 2026-12-29
```

The command validates full feed structure and dates, stages the exact bytes,
and publishes a SHA-256 manifest last in a new folder. It never overwrites
an existing cache. The hash verifies consistency with a trusted operator
manifest, not cryptographic publisher signature. Keep the cache outside the
target checkout. Native scans automatically check tools/context-cache, or
give --context-cache explicitly. Saved replay accepts --context-cache; no
implicit current intelligence is applied to historical replay. Explicit
--context sources take precedence.

Freshness defaults for automatic cache use only: KEV seven days, EPSS two
days (project defaults, not provider SLAs). A stale KEV positive stays a
safety blocker; stale absence and stale EPSS become unknown. Future feeds
are excluded. Corrupt or missing feeds never erase evidence from the other
verified feed. The report records date/version/status and provenance hashes.

GitHub Action input: context-cache. Jenkins parameter: OSG_CONTEXT_CACHE.
Both require a trusted local directory outside the scanned project. Neither
changes the existing OSV network opt-in policy.

## Boundaries

The gate still requires success of all four scanners before reporting a
clean result. Intelligence augmentation is not an OSV database substitute.
No dependency is installed or source code executed. Formal research still
requires frozen versions and evidence dates plus independent labels.

## Actual local acceptance, 29 December 2026

- Same scanner rule unpinned-uses at two actual synthetic workflow locations: line 9,
  write-all job, score 90; line 14, read-all job, score 80. No workflow executed.
  Overall gate BLOCK/PARTIAL exit 3 because live offline OSV coverage is unavailable.
- Same saved 13-finding bundle re-evaluated with genuine public snapshots on evidence
  date 29 December: exploitation context known for 9/9 dependencies (previously 0/9).
  Example saved advisory GHSA-35jh-r3h4-6jhm score 70 to 74. Actual gate BLOCK with
  valid saved scanner evidence, not a new live OSV scan. Unknown dependency role,
  scope and import mapping remain where no authoritative project files were supplied.
- Final Linux 1,182/1,182 tests passed; local GitHub Action and Jenkins entry points
  produced 7/7 identical file hashes. Windows cache-aware replay matched Linux 7/7.
  The old frozen replay digests remain verified by the regression suite.
- Initial full suite had 12 failures due to strict publication schema and replay
  serialization; fixed verifier and preserved historical replay mode. Initial
  Windows launcher failed due to argument quoting; fixed using a local trusted
  Python entry script and actual verified output. All failures retained in logs.

User guide: docs/AUTONOMOUS_CONTEXT.md and scripts/prepare_context_cache.py.
On Windows use Run-Context-Aware-Replay.ps1 with optional Bundle and Cache arguments.
GitHub Actions accepts context-cache; Jenkins OSG_CONTEXT_CACHE. Real hosted CI
and actual Jenkins controller not rerun for this candidate. No PR push or merge.
No paid service. Research evaluation remains pending. Offline public cache requires
a refresh to remain current; no automatic internet access is enabled.
