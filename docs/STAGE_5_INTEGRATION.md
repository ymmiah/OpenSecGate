# Stage 5 — CLI, reports and GitHub Actions integration

## Scope

OpenSecGate now exposes the deterministic Stage 1–4 library through an installed
command-line tool and a composite GitHub Action. It remains a context-aware
security gate, not a new scanner, exploit tool or machine-learning model.
Stage 6 evaluation cases, labels and the fixed policy have not been changed.

The supported **live scanner host** is Linux x86-64, with the versions and
integrity checks in `config/scanner-versions.json`. The saved-report replay
entry point is portable Python. Native Windows scanner installation, a full
independent hosted consumer repository and wide project coverage are not
established by the development demonstration.

## Install and run the synthetic demonstration

Run from a trusted OpenSecGate checkout. Python 3.11.18 is the assessed
baseline; 3.15.3 remains the compatibility environment.

```bash
python -m pip install -e '.[dev]'
python scripts/stage5_demo.py --output /tmp/osg-fixtures --consumer /tmp/osg-consumer

opensecgate evaluate --bundle /tmp/osg-fixtures/clean/bundle.json \
  --policy policy.yml --output /tmp/osg-clean
opensecgate evaluate --bundle /tmp/osg-fixtures/warn/bundle.json \
  --policy policy.yml --output /tmp/osg-warn
opensecgate evaluate --bundle /tmp/osg-fixtures/block/bundle.json \
  --policy policy.yml --output /tmp/osg-block
opensecgate evaluate --bundle /tmp/osg-fixtures/invalid/bundle.json \
  --policy policy.yml --output /tmp/osg-invalid
```

The output directory must be new. These four manifests reference **saved**
synthetic reports and include SHA-256 checks of the exact report bytes. They
are not current scans of the example repository. To repeat the demonstration
with the same paths, use new destination names rather than deleting original
evidence.

| Exit | Result | Meaning | GitHub Action |
| ---: | --- | --- | --- |
| 0 | PASS | Valid successful scanner evidence; no finding reaches WARN or BLOCK | Continue |
| 1 | WARN | Valid evidence requires review | Continue with a warning and explicit output |
| 2 | BLOCK | Valid complete evidence meets a block threshold or fixed safety rule | Fail |
| 3 | BLOCK | Operational error: incomplete scanner input, invalid policy, output failure, timeout or unsupported scope | Fail |

A valid PASS with findings is not a clean scan. Exit 3 is not counted as a
classification outcome in the research evaluation. An invalid argument or
unsafe output destination may produce no report; never infer PASS from
missing output. `python -I -m opensecgate` is an alternative to the installed
console command when running from an untrusted caller checkout.

### Manifest format

Each replay bundle is an object with schema_version 1, an ISO date, optional
declared full commit hash, and up to four scanner records:

```json
{
  "schema_version": 1,
  "as_of": "2026-12-23",
  "reports": [
    {
      "scanner": "semgrep",
      "version": "1.190.0",
      "exit_code": 0,
      "path": "semgrep.sarif",
      "sha256": "<SHA-256 of the exact report bytes>"
    }
  ]
}
```

This abbreviated example is **incomplete** and cannot PASS. The demo prepares
complete manifests with real checksums. Report paths are relative to the
manifest directory, with no traversal or symlink ancestors. Duplicates,
unknown scanner names, conflicting physical files, malformed JSON, unsupported
fields and mismatched hashes are rejected. Verified files are copied into
private temporary staging before parsing. Provenance records the hash,
version and declared exit, and explicitly states **source execution
unverified**. It does not authenticate who generated the report or establish
that a declared revision was scanned.

## Authorised local source scan

Install the pinned tools from the reviewed checkout. Installation downloads
the pinned scanner distributions; it is not a scan of a project.

```bash
bash scripts/install-scanners.sh
opensecgate scan --authorised --project /tmp/osg-consumer \
  --tools .scanner-tools --pins config/scanner-versions.json \
  --semgrep-rules /tmp/osg-fixtures/semgrep.yml \
  --gitleaks-config /tmp/osg-fixtures/gitleaks.toml \
  --policy policy.yml --as-of 2026-12-23 --output /tmp/osg-offline
```

Only the synthetic consumer is scanned. Its sample source and workflows are
never executed; its intentionally old dependency is never installed.
The two sample rule files are fixture-specific, not a production ruleset.

The runner requires an explicitly authorised existing directory, a supported
source file, exact pinned npm v3 or PyPI dependency evidence, and a supported
GitHub Actions workflow. It copies a bounded regular-file snapshot (up to
256 files, 1 MB per file, 16 MB total), keeps a SHA-256 source digest, rejects
symlinks, hard links, unsafe names, special files, unsupported manifests and
target-controlled scanner settings. Only root Git metadata is excluded; no
history scan is claimed. The trusted scanner installation, pinned manifest,
local Semgrep/Gitleaks rules and policy must be outside the target. Local
Semgrep and Gitleaks configuration paths are restricted; arbitrary target
rules, exclusion settings and remote configurations are not executed.

Tools are invoked as argument vectors without a shell, with a bounded
timeout/output, dedicated settings and restricted environment. Native
executables are verified against the pinned hash and version; Semgrep's
reviewed wheel installation record, launcher/core RECORD hashes and version
are checked. These are integrity checks, not independent signed attestations
or an operating-system security sandbox. Output, exit codes, warnings and
expected target coverage are checked independently. Scanner errors, unsupported
coverage and unavailable tools keep the gate BLOCKED rather than inventing
a successful zero-finding scan. Temporary raw reports are discarded.

OSV is offline by default. A separately reviewed usable local advisory
database can be installed under `.scanner-tools/osv-db-cache`; its accuracy,
availability and update process require separate validation. **Without such
a database the live demonstration exits 3 (BLOCK).** Semgrep, Gitleaks and
zizmor report actual results, but OSV failure means the scan is incomplete.
No dependency metadata is sent by the new Stage 5 offline demonstration.
The optional `--allow-osv-network` flag is explicit permission for OSV's
public advisory query; use only approved non-sensitive dependency information.
It does not permit resolving or building dependencies. Actual online Stage 5 runner execution was separately verified on 29 December
using only the explicitly approved synthetic package identifiers; see the
[live advisory verification](evidence/stage-5-live-advisory/verification.json).
Offline remains the default and no private repository metadata was used.

### Context evidence

Without `--context`, applicable evidence is unknown and receives the
existing conservative decision rules. A trusted context manifest is a
schema-1 JSON object using the same date; optional fields are:

- `npm_lockfiles` and `pip_role_reports`: maps of scanner-reported relative
  manifest labels to local file paths (relative to the context manifest).
- `pip_scope_reports`: maps of manifest labels to objects with optional
  `production` and `development` resolver report paths.
- `source_groups`: list of objects with `ecosystem` (npm or PyPI),
  `source_path` (scanner-reported manifest label), `files` (map of relative
  source labels to local paths).
- `pypi_modules`: map of distribution names to verified import-name lists.
- `kev_json`, `epss_csv`: local dated snapshot files (or null).
- `secret_rules`: `application_paths` and exact reviewed `fixture_files`.
- `workflow_files`: map of scanner-reported workflow labels to local files.

For example:

```json
{
  "schema_version": 1,
  "as_of": "2026-12-23",
  "secret_rules": {"application_paths": ["src"], "fixture_files": ["tests/example.txt"]},
  "workflow_files": {".github/workflows/ci.yml": "evidence/ci.yml"}
}
```

The caller is responsible for evidence from the same reviewed revision.
The manifest must be outside the scanned target in live mode. All referenced
files are copied to private bounded staging and their hashes and sizes plus
the semantic manifest digest recorded. This pins the bytes used for
enrichment but **does not prove that the supplied snapshots correspond to
the runner's source digest**. A target-controlled context file must not be
trusted to grant a development-only discount or a fixture classification.
No automatic context claims are created from missing evidence.

## Output contract

The CLI produces a new private directory:

- `decision.json`: structured gate and finding decisions plus paired
  normalised source evidence, scores, reasons, uncertainty and scanner status.
- `report.txt`: ordinary British-English review.
- `report.html`: self-contained, escaped, accessible report; no active script
  or external asset.
- `report.sarif`: SARIF 2.1.0 with decision levels, separate scanner
  severity, known source locations only; no fabricated line or path.
- `summary.md`: safe local Markdown review.
- `provenance.json`: replay hashes or live source/rule digest, scanner
  execution records and explicit context provenance.
- `complete.json`: written last with SHA-256 digests of all six outputs.

The completion marker is not an authenticity signature. The Action validates
the fixed schema, provenance mode, scanner coverage/decision consistency,
output digests and SARIF result count before publishing an outcome. It uses
fixed status/count language in GitHub's live job summary, rather than copying
arbitrary scanner text. Raw credential contents, scanner stdout/stderr and
source snippets are not included. Normalised file names, package IDs and
advisory references may still be private; review before sharing. The Action
does not upload SARIF, artifacts or PR comments by default. The new opt-in
publication mechanism keeps non-secret SARIF and the redacted PR comment
separate from the local evidence: see [GitHub publication](GITHUB_PUBLICATION.md).

## GitHub Action

Use a reviewed **full commit SHA** of OpenSecGate, not an unreviewed branch,
mutable tag, or local action from an untrusted PR. Replace the placeholder
below with the reviewed commit. The example assumes the caller's trusted rule
files are obtained separately from the untrusted source checkout.

```yaml
permissions:
  contents: read
jobs:
  security:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - uses: ymmiah/OpenSecGate@REVIEWED_FULL_SHA
        id: gate
        with:
          mode: scan
          authorised: 'true'
          project: .
          semgrep-rules: /path/to/trusted/rules.yml
          gitleaks-config: /path/to/trusted/gitleaks.toml
          allow-osv-network: 'false'
```

The Action also supports explicit `mode: evaluate` and `bundle` for stored
evidence. Outputs: `decision`, `exit-code`, `mode`, and the verified runner-local
`reports` directory when available. The composite step checks the result
before enforcing the exit code. A failed install, evaluation or report
verification cannot be a passing job. Its pinned setup and installation
require network access to trusted distribution services; the OSV network
flag applies specifically to the dependency advisory query.

No code-scanning write token, pull-request write token or external
publication is required. Users may separately authorise artifact upload or
SARIF publication with the minimum appropriate scoped permissions.
The development workflow uploads only the synthetic normalised evidence
for seven days.

## Acceptance boundaries

The 29 December demonstration used a disposable separate local Git consumer,
not a published third-party consumer repository. Saved manifests demonstrate
PASS, WARN and policy BLOCK; malformed evidence demonstrates error BLOCK.
Actual local offline execution demonstrates honest failure when OSV's
database is unavailable even if no other findings are returned. A complete live PASS and policy BLOCK were subsequently verified in the
local Stage 5 runner using user-approved synthetic public package identifiers.
The separate hosted consumer Action deliberately remains offline; no recurring
online query was authorised.

Branch protection requirement 1.1.12 was separately verified on GitHub:
both Python checks are required with no administrator bypass and up-to-date
branches. The disposable [PR #19](https://github.com/ymmiah/OpenSecGate/pull/19)
introduced one failing test. Both required jobs failed with 1,000 passing
tests and one intentional failure; the live merge button was disabled.
The PR was closed without merging. [Run 52447847086](https://github.com/ymmiah/OpenSecGate/actions/runs/52447847086).
Main remained at 333d355.

Local verification: **1,123 tests passed on each** Python 3.11.18 and 3.15.3,
with Ruff, dependency checks and identical original Stage 3/4 replay digests.
A non-editable wheel was built and installed into a clean Python 3.11 environment;
its CLI and Action entry script ran from the separate disposable Git consumer,
which remained unchanged. Five SARIF files validated against the
[official OASIS 2.1.0 schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json);
this is not a GitHub code-scanning upload test. The new workflow and action
were audited with offline zizmor: five LOW self-repository references (the
intentional local composite action acceptance), no MEDIUM or HIGH. See
[recorded local verification](evidence/stage-5-verification.json).

The new Stage 5 action acceptance workflow runs the saved evidence and actual
offline synthetic scan in a separate local consumer on the hosted runner.
External-repository installation against a reviewed published ref, a usable
offline advisory database (separate from the verified online test), optional SARIF upload, explicit licence decision
and the assessed code-freeze tag are still outstanding. No universal scanner
coverage or research performance is inferred.

## Labelled visual evidence

See the [eight genuine screenshot captures](evidence/stage-5-screenshots/README.md), each with its evidence mode, exit code and source revision.

## Subsequent actual online scanner acceptance (29 December)

With explicit permission for only synthetic public dependencies, the first
online attempts failed OSV exit 127 because the runner omitted the operator's
standard proxy/TLS transport. The gate blocked both scans. Transport settings
are now validated and passed to OSV only on explicit online opt-in; credential-
bearing proxy URLs and arbitrary keys are not inherited. The same two
fixtures then completed all four scanners: `packaging==26.4` PASS (0 findings,
exit 0), `requests==2.19.0` BLOCK (10 findings, exit 2). The Action's independent
completion verifier accepted both actual live result sets in scan mode. See
[full verification and normalised reports](evidence/stage-5-live-advisory/verification.json).
No package was installed, no target code or workflow executed, no benchmark
labels used and no external hosted consumer or live online hosted run claimed.
Both normalised SARIF outputs passed the official schema. The full regression
suite passed 1,131 tests on each exact Python version; prior replay digests
remained byte-identical.

For a first-time user, see the separate [new user guide](USER_GUIDE.md).
