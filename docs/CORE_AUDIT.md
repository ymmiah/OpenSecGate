# Full core audit — 28–29 December 2026

## Scope and method

Starting from the verified merged revision
[`4dccee89f706c27dcd4769cd263bbd18db9f3cd5`](https://github.com/ymmiah/OpenSecGate/commit/4dccee89f706c27dcd4769cd263bbd18db9f3cd5),
this review covered all implemented core stages: package and CI setup, finding
schema, four scanner adapters, integration, all six context groups, the
versioned policy and decision calculation. The prior regression baseline was
544 tests. The audit deliberately used a separate development fixture set, not
the 60-case research evaluation. No external application was attacked, no real
credential used and no vulnerable fixture dependency installed or executed.

Method: review code and source contracts, independently reproduce each
candidate problem using inert fixtures, correct the narrow boundary that caused
the problem, add a regression test, run affected tests, then run the complete
shared suite on the research and compatibility Python versions.

## Verified defects and correction record

| Core area | Reproduced problem | Correction |
| --- | --- | --- |
| Common finding schema | C1 Unicode control characters such as U+0085 and U+009B were accepted in fields intended to reject controls. | Reject 0x7f–0x9f along with earlier control/surrogate checks. |
| Combined report | Directly constructed malformed scanner summaries could report SUCCESS and clean even with invalid metadata. | Reuse one scanner-validation boundary in integration and policy evaluation; validate references, owners, finding identity, exits and diagnostics before reporting clean. |
| Semgrep | Missing/incorrect notification severity or inconsistent invocation exit could produce a clean PASS despite malformed execution evidence. | Validate notification and invocation status; preserve recoverable findings as partial rather than declaring a clean scan. |
| OSV-Scanner | Falsey, malformed licence configuration values were incorrectly accepted as clean source reports. | Validate the supported configuration fields explicitly, without using truthiness as validation. |
| All report readers | A direct adapter call reading a named FIFO could block indefinitely; check/open race could substitute a special file. | Shared bounded regular-file reader; check type before and after opening, use nonblocking open on supported systems, bound the read. Reject malformed path inputs. |
| npm dependency context | Contradictory runtime declarations (including a hoisted runtime dependency) and development-only flags could produce an incorrect discount; malformed link flags were accepted. | Validate link flags and declared runtime references; reject contradictory evidence as unknown rather than awarding development-only credit. Walk only bounded lexical lockfile slots. |
| PyPI dependency context | Paired pip resolution reports from different pip versions could be treated as comparable; malformed report mappings could raise errors. | Require matching resolver version as well as target environment for development-only claims; retain supported production evidence and unknown diagnostics. |
| Static import context | String-valued module mappings were interpreted character-by-character; malformed mappings and source labels could raise or incorrectly claim an import; missing source identity could still receive a known observation. | Validate source pairings, module-name sequences, labels and parser output; use bounded IO and preserve incomplete evidence. |
| KEV and EPSS context | Extreme timezone conversion at calendar bounds raised OverflowError and aborted both independent enrichments. | Mark only the affected snapshot invalid; preserve valid evidence from the other. EPSS remains a normalised finite float, not an exact original decimal. |
| Workflow context | Empty/malformed steps could be treated as known absence of unpinned actions, while a malformed sibling could hide a known risky trigger. | Preserve observed positive evidence, make incomplete or malformed declarations unknown, bound YAML structure and file reads. |
| Decision input validation | Inconsistent summaries for the same CVE and resolver identity could be accepted; a mismatched npm/PyPI context could award development credit; absent identity could yield a discount. | Enforce exact source/identity and evidence reason compatibility. Reject contradictory repeated CVE, resolver, import, secret-location or workflow observations rather than allowing selective scoring. |
| Policy calculation | Decimal multiplication could depend on ambient Decimal precision. | Exact integer-rational evaluation of the already-normalised probability, then floor once. |
| Scanner installation | Semgrep version check failed on the read-only host home because it attempted to write its default settings. The old verifier checked native versions without rehashing extracted binaries. | Isolate scanner HOME/config/cache and filter the environment; validate the pin manifest, cap downloads, independently pin the observed Semgrep wheel and extracted binaries, verify native executable hashes before executing. |

The source types and prior contracts remain in place. Fixed overrides are outside
configurable weights. A known KEV-positive dependency or reported secret in a
configured application path must BLOCK. A failed, partial or inconsistent report
cannot be a clean PASS. Valid applicable uncertainty has at least a WARN
outcome. A reported secret in a reviewed fixture is not automatically safe.

The original test for malformed context exposed 23 failures when real Stage 3
import-reason vocabulary was missing from the new validator. The accepted reason
set was aligned with the actual producer, then the independent integration suite
passed. The audit did not replace unknown evidence with guessed values to make
tests pass.

## Evidence and coverage

| Area | Files and checks |
| --- | --- |
| Policy schema | [policy.yml](../policy.yml), [policy implementation](../src/opensecgate/policy.py), [policy tests](../tests/test_policy.py) |
| Decision engine | [decision module](../src/opensecgate/decision.py), [context validation](../src/opensecgate/decision_validation.py), [focused tests](../tests/test_decision.py), [independent integration tests](../tests/test_decision_integration.py), [finite-domain invariants](../tests/test_decision_invariants.py) |
| Model and report integration | [models](../src/opensecgate/models.py), [integration](../src/opensecgate/integration.py), [core contract regressions](../tests/test_core_contract_audit.py) |
| Four adapters | [adapter directory](../src/opensecgate/adapters), [shared file boundary](../src/opensecgate/_bounded_io.py), [adapter audit regressions](../tests/test_adapter_core_audit.py) |
| Dependency and imports | [resolver context](../src/opensecgate/dependency_context.py), [import context](../src/opensecgate/import_context.py), [audit regressions](../tests/test_dependency_import_audit.py) |
| Exploitation and workflow | [exploitation tests](../tests/test_exploitation_context.py), [workflow tests](../tests/test_workflow_context.py) |
| Secret context | Reviewed existing literal application precedence, exact fixture matching and unknown paths, with no new defect established in the supported contract. |
| Scanner readiness | [pin manifest](../config/scanner-versions.json), [readiness script](../scripts/scanner_tools.py), [readiness core tests](../tests/test_scanner_readiness_core.py) |

The independent finite-domain tests check 2,916 combinations of the six base
severity values and dependency context variants, plus 108 combinations of
workflow declaration states. These **3,024 synthetic combinations** validate
implementation arithmetic and safety rules, not detection accuracy or
prediction quality.

The decision replay exercises actual saved scanner reports with synthetic
context. Its six scenarios include complete clean reports, supplied/degraded
context, both fixed overrides below the numeric BLOCK threshold, omitted
scanner evidence and invalid policy. See [full replay](evidence/stage-4-decision-replay.json)
and [policy contract](DECISION_ENGINE.md). The final full suite passed **998 tests on each Python 3.11.18 and 3.15.3**, no failures or skips; 454 tests were added to the prior 544. The [fresh scanner readiness record](evidence/stage-4-core-scanner-readiness.json) preserves the verified install hashes, actual scanner and adapter smoke outcomes, 13-finding combined report, version comparison and Semgrep environment.

## Reproduction

Use the pinned Linux x86-64 scanner host, the existing versions, and local
synthetic fixture commands. No hosted workflow or paid service is required for
local verification.

```bash
python -m pip install -e '.[dev]'
python -m pip check
bash scripts/ci.sh
bash scripts/install-scanners.sh
bash scripts/check-scanners.sh
python scripts/check_semgrep_adapter.py --semgrep .scanner-tools/semgrep-venv/bin/semgrep --output reports/scanners/semgrep-adapter.json
python scripts/check_osv_adapter.py --osv-scanner .scanner-tools/bin/osv-scanner --output reports/scanners/osv-adapter.json
python scripts/check_gitleaks_adapter.py --gitleaks .scanner-tools/bin/gitleaks --output reports/scanners/gitleaks-adapter.json
python scripts/check_zizmor_adapter.py --zizmor .scanner-tools/bin/zizmor --output reports/scanners/zizmor-adapter.json
python scripts/check_combined_scanners.py --live
python scripts/scanner_tools.py monitor
```

OSV's public advisory check uses only synthetic requirements/npm entries.
The other scanners use local controlled test inputs. The release check requests
official public release metadata. All scanner processes use dedicated local
settings and a constrained inherited environment; the release-check token (if
configured) is not sent to the scanner processes.

## Boundaries still outstanding

These checks establish the implemented library behaviour within known input
contracts, not universal correctness, scanner coverage or a validated research
hypothesis. They cannot independently establish source authenticity, complete
scanner execution scope, dynamic reachability, effective workflow permissions,
credential validity, or that all vulnerabilities have been found. The
Gitleaks missing-directory observation (exit 0 despite a warning) is retained
as a required Stage 5 runner preflight issue. The scanner wheel and executable
hash pins are not signatures or a fully locked transitive dependency supply
chain. Stage 5 still needs CLI exit handling, input/scan-scope verification,
GitHub Action integration, reporting and a separate deployment test. Stage 6
still needs the severity-only comparator, frozen labelled evaluation, sensitivity
analysis and measured performance. No result from this audit constitutes those
deliverables.

## Follow-up acceptance review

The [29 December acceptance review](STAGE_4_ACCEPTANCE.md) checks plan coverage,
recurring maintenance jobs, local negative CI propagation and complete replay
reproducibility. It identifies the remaining repository enforcement requirement.
