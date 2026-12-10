# Common finding schema — proposed design

**Stage:** 1.2 — Common finding schema and validation  
**Status:** Draft for review, 10 December 2026. No model or adapter implementation is included.

## Purpose

Semgrep, OSV-Scanner, Gitleaks and zizmor produce different outputs. OpenSecGate needs one consistent format before context enrichment and policy evaluation can be developed. The format must retain the evidence required by the later decision layer without assuming that all scanners supply the same information.

## Proposed finding contract

| Field | Type | Required | Validation and meaning |
| --- | --- | --- | --- |
| finding_id | string | Yes | Non-empty stable identifier; generated from agreed non-sensitive identity fields. |
| scanner | enum | Yes | semgrep, osv-scanner, gitleaks or zizmor. |
| rule_id | string | Yes | Original rule or advisory identifier; a scanner-specific mapping must be documented. |
| category | enum | Yes | code, dependency, secret or workflow; consistent with the scanner mapping. |
| severity | enum | Yes | CRITICAL, HIGH, MEDIUM, LOW, INFO or UNKNOWN. Missing or unmapped severity is UNKNOWN, not LOW. |
| message | string | Yes | Non-empty, sanitised description; never contain a detected secret. |
| file_path | string or null | No | Repository-relative path where available; do not invent locations. |
| line_number | positive integer or null | No | One-based location; reject booleans, zero and negative values. |
| package_name | string or null | No | Package identity where the scanner supplies it. |
| package_version | string or null | No | Affected installed or resolved version where available. |
| vulnerability_ids | list of strings | No | Original advisory identifiers such as CVE or GHSA; empty list if none supplied. |
| metadata | object | No | Allowlisted, JSON-compatible, non-sensitive evidence; default empty object. |

The model should support JSON serialisation. Missing optional scalar values remain null; empty collections are distinct from missing required fields. Unknown severity must remain explicit. The adapter must not invent a value to make a malformed result pass validation.

The model does not calculate risk or include a PASS/WARN/BLOCK outcome. Those are later stages.

## Stable identity

Agree a versioned identity rule before implementation. Consider scanner name, rule or advisory identifier, repository-relative location and affected package identity. Determine whether multiple distinct findings at the same location need an additional safe discriminator. Do not derive public identifiers from raw secret values or include transient timestamps in the identity. Document limitations of the chosen rule and test repeatability and distinct findings. Cross-scanner deduplication is not assumed.

## Scan outcome is separate from finding severity

A scan outcome should record the scanner, success or failure, findings and a sanitised diagnostic when applicable. A successful scan with an empty finding list is not the same as a failed, malformed or unreadable report. The later decision layer must not interpret a failure as a clean PASS.

The fixed safety rule for a KEV-listed vulnerability or a live secret remains a Stage 4 requirement.

## Validation plan

| Test | Expected behaviour |
| --- | --- |
| Valid finding | Accepted and represented consistently. |
| Missing or blank required text | Rejected. |
| Unrecognised scanner or category | Rejected. |
| Invalid severity | Rejected at the common-model boundary; adapters map unknown upstream severity explicitly. |
| Missing optional location or package information | Accepted without invented values. |
| Invalid line number or type | Rejected. |
| Repeatable identity | Same agreed identity inputs yield the same identifier. |
| Distinct identities | Different findings are not accidentally collapsed in tested cases. |
| JSON round trip | Agreed field values and types are preserved. |
| Sensitive metadata and messages | Raw credentials and secret snippets cannot enter normalised reports. |
| Scan error versus empty scan | Represented as distinct outcomes. |

Use synthetic, non-live examples for tests. The scanner-specific severity mappings and fixtures will be defined in Stage 2.

## Implementation sequence

1. Review this proposed contract against the requirements and available scanner formats.
2. Agree the field types, defaults, validation behaviour and identity rule.
3. Implement the model using Python's standard library where practical.
4. Write and run validation tests on Python 3.11.18 and 3.15.3.
5. Review the implementation, record CI evidence, and update the checklist and logbook before merging.

## Acceptance criteria

Stage 1.2 is not complete until the model and validation tests exist, both Python CI jobs pass, and the results are reviewed and documented. This draft is a design proposal rather than evidence that those tasks have passed.

References: [deployment checklist](DEPLOYMENT_CHECKLIST.md), [development logbook](LOGBOOK.md), [dependency register](DEPENDENCIES.md).
