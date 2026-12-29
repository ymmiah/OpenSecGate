# Root evidence and automatic native context

## Why this was needed

The original gate consumes four scanner sources, normalises their results and
evaluates the six context dimensions. The native scan previously passed no
context unless the user supplied an external manifest. In the actual synthetic
workflow run, even the action pinning and trigger signals were UNKNOWN although
the scanner had inspected the workflow. It also accepted report line numbers
without verifying the lines existed within the frozen snapshot.

This upgrade does not change policy weights, thresholds, mandates or finding
identity calculation. It is an evidence-binding and context-input improvement.

## What the core now does

- Bound line claims against the same unchanged scanned snapshot. An impossible
  line rejects that scanner report, retaining the other scanner sources and
  blocking incomplete coverage.
- Attach typed source anchors: exact line bounds, exact requirements declaration,
  exact lockfile package, actual mutable repository action reference or unknown.
  Confirm workflow action references through the existing strict YAML parser,
  not matching strings in scripts or comments. Never retain raw source or secrets.
- Feed actual workflow declarations and npm lockfiles into the existing context
  engine automatically. For one root manifest per ecosystem, use the scanned
  source group for static import checks. Python distribution/import mapping,
  resolver role/scope, reviewed secret paths, KEV and EPSS still need trusted
  evidence; otherwise preserve UNKNOWN. Multiple roots do not establish dependency ownership.
- Trusted explicit context remains supported. Live snapshot workflow/npm inputs
  cannot be overridden by substitute files. Other external inputs retain their
  unverified revision-pairing label. Snapshot context counts are in provenance.
- Report scanner rule/advisory, coordinates, known mechanism, conditional
  impact, review/correction and retest. Specific guidance is limited to
  documented rules. Unknown rules are labelled for review, never guessed.
  For npm lockfiles, report the package identity without inventing a line.
- Preserve saved replay semantics: replay inputs are not native-verified source.
  JSON/SARIF retain the existing source and policy fields and add typed evidence;
  HTML/text prioritise blocking findings. GitHub summary points to the evidence
  artifacts without exposing untrusted source-controlled text.

Rule interpretation references: https://docs.zizmor.sh/audits/
(artipacked, unpinned-uses, excessive-permissions). No automatic fixes or live
target execution are performed.

## Verification boundaries

A source anchor confirms the stated static observation, not a live exploitable
vulnerability. Missing or failed scanner evidence still blocks. An offline OSV
failure is a coverage blocker, not a finding that an application package is
vulnerable. The old and new reports must retain that distinction. The six
research signals and existing severity-only comparator are unchanged; freeze
the revised implementation before any formal benchmark and record the input mode.

## Actual local acceptance, 29 December 2026

Linux 1,172/1,172 tests passed; Windows four replay cases passed. Actual synthetic before/after: unpinned-uses BLOCK 80 (formerly 70); zizmor findings 3 to 0, total 5 to 2. Both overall runs remain BLOCK/PARTIAL exit 3 due to unavailable offline OSV coverage. Native GitHub/Jenkins integration and formal research evaluation for this revised candidate are not yet independently verified. No repository push or merge.
