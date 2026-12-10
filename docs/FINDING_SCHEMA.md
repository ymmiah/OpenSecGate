# Common finding schema — version 1

**Stage:** 1.2 — Common finding schema and validation  
**Status:** AI-assisted v1 implementation merged in PR #2 on 10 December 2026. Both CI Python environments passed; the PR records author approval and merge. Scanner adapters are not included.

![Finding schema v1: field validation, canonical SHA-256 identity, explicit scan outcomes and future adapter integration](diagrams/08-finding-schema.png)

[Edit schema diagram in FigJam](https://www.figma.com/board/uncsyabNnkDYKy5TcTi247)

## Purpose

Semgrep, OSV-Scanner, Gitleaks and zizmor produce different outputs. OpenSecGate needs one consistent format before context enrichment and policy evaluation can be developed. The format must retain the evidence required by the later decision layer without assuming that all scanners supply the same information.

## Finding contract — v1

| Field | Type | Required | Validation and meaning |
| --- | --- | --- | --- |
| finding_id | string | Generated / required on wire | Derived as v1: followed by 64 lower-case SHA-256 hexadecimal characters. Not accepted as constructor input. |
| scanner | enum | Yes | semgrep, osv-scanner, gitleaks or zizmor. |
| rule_id | string | Yes | Original rule or advisory identifier; a scanner-specific mapping must be documented. |
| category | enum | Yes | code, dependency, secret or workflow; consistent with the scanner mapping. |
| severity | enum | Yes | CRITICAL, HIGH, MEDIUM, LOW, INFO or UNKNOWN. Missing or unmapped severity is UNKNOWN, not LOW. |
| message | string | Yes | Non-empty, sanitised description; never contain a detected secret. |
| file_path | string or null | No | Repository-relative path where available; do not invent locations. |
| line_number | positive integer or null | No | One-based location; reject booleans, zero and negative values. |
| column_number | positive integer or null | No | One-based source column; requires line_number. |
| package_ecosystem | string or null | No | Dependency ecosystem, e.g. PyPI or npm; requires package_name. |
| package_name | string or null | No | Package identity where the scanner supplies it. |
| package_version | string or null | No | Affected installed or resolved version where available. |
| occurrence_index | positive integer or null | No | Optional deterministic occurrence discriminator; assigned by an adapter only where justified. |
| vulnerability_ids | list of strings | No | Original advisory identifiers such as CVE or GHSA; empty list if none supplied. |
| metadata | object | No | Scanner-specific numeric location fields only; default empty object. |

The model exports a JSON-compatible dictionary with every field. The wire reader requires the five non-derived required fields and the supplied finding_id, recomputes the identifier, and rejects unknown fields. Missing optional fields use their documented defaults. The model uses frozen dataclasses with copied immutable collection contents. Missing optional scalar values remain null; empty collections are distinct from missing required fields. Unknown severity must remain explicit. The adapter must not invent a value to make a malformed result pass validation.

The model does not calculate risk or include a PASS/WARN/BLOCK outcome. Those are later stages.

## Upstream compatibility review

The common contract must be implementable with the open-source editions and output formats of the selected tools. The following mapping is proposed for adapter development; actual fixtures from the pinned scanner releases must verify it.

| Scanner | Evidence source | Mapping considerations |
| --- | --- | --- |
| Semgrep CE | SARIF 2.1.0 | Use the SARIF rule identifier and available physical location; do not depend on commercial-only fingerprint or internal metadata. |
| OSV-Scanner | JSON | Retain advisory identifier and aliases, package name, version, ecosystem and manifest or lockfile location where supplied. |
| Gitleaks | Redacted report | Retain rule and location; use a generic safe description. Never copy Secret, Match, raw source snippets or raw report contents into the common model. |
| zizmor | JSON or SARIF | Retain audit identifier, severity and safe workflow location; choose the primary location consistently and retain only safe related-location metadata. |

Severity represents the scanner's reported assessment under a documented mapping, not the final project risk. Gitleaks findings may not provide a comparable severity: use UNKNOWN when no explicit mapping has been justified. No scanner should be assigned LOW merely because its severity is missing.

Source references, checked 10 December 2026:

- [Semgrep Community Edition output](https://semgrep.dev/products/community-edition/) and [output restrictions](https://semgrep.dev/blog/2024/important-updates-to-semgrep-oss/).
- [OSV-Scanner output formats](https://google.github.io/osv-scanner/output/).
- [Gitleaks documentation](https://github.com/gitleaks/gitleaks).
- [zizmor usage and output](https://docs.zizmor.sh/usage/).
- [OASIS SARIF 2.1.0 specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html).

## Validation boundary

Required strings must be non-empty after checking whitespace; do not silently coerce numbers, booleans or other types into text. Missing optional scalar fields are null, while collection defaults are independent for each finding. A location without a line number is valid; a line number without a file path is invalid. Repository-relative paths must not traverse outside the repository. Preserve case rather than assuming paths are case-insensitive.

Only explicitly supported, scanner-specific metadata may be retained. For Semgrep, Gitleaks and zizmor, end_line and end_column are the only allowed keys, with positive integer values and consistent location ranges. OSV metadata is empty in v1; package identity is stored in first-class fields. Gitleaks message must be exactly 'Potential secret detected.' The model rejects control characters and lone Unicode surrogates in strings. Paths must be canonical repository-relative POSIX paths; absolute paths, colons, backslashes, empty segments, '.' and '..' are rejected. Dependency package details require a package name and are valid only for dependency findings. This is structural validation, not universal secret detection: arbitrary scanner text or path names cannot be proven secret-free by the model alone. Do not treat arbitrary JSON-compatible content as automatically safe. Adapters must redact or discard sensitive upstream data before constructing a normalised finding, and errors should identify invalid fields rather than echo untrusted values. Synthetic secret fixtures must be used for negative tests.

## Stable identity

Version 1 uses a fixed-order JSON array:

```text
["opensecgate:finding:v1", scanner, rule_id, file_path, line_number,
 column_number, package_ecosystem, package_name, package_version, occurrence_index]
```

Encode with Python json.dumps using ensure_ascii=True and separators=(",", ":"), no whitespace or Unicode normalisation, followed by UTF-8 encoding. Nulls are JSON null. SHA-256 of these bytes is encoded as lowercase hexadecimal with prefix v1:. Severity, message, metadata, advisory aliases and timestamps are not identity inputs. Case and exact spelling are retained. The adapter must use stable safe occurrence indices only when justified and must not derive any field from a raw secret. The identifier is repository-context scoped and does not guarantee persistence after source movement, cross-scanner or cross-repository deduplication. Distinct findings that share every identity input share an identifier; adapters must handle ambiguous occurrences rather than silently deduplicating them. Reference-vector and distinct-location tests establish the encoding; actual upstream occurrence mapping is a Stage 2 requirement.

## Scan outcome is separate from finding severity

A separate scan outcome records the scanner, status (SUCCESS, FAILED or PARTIAL), findings and a fixed diagnostic code when applicable. SUCCESS requires no diagnostic; FAILED and PARTIAL require one of REPORT_UNREADABLE, REPORT_INVALID, EXECUTION_FAILED, INCOMPLETE_REPORT, UNSUPPORTED_FORMAT or SCANNER_UNAVAILABLE. Every finding must belong to the same scanner. SUCCESS means the report was valid and the scanner-specific execution outcome was accepted; a non-zero exit code alone is not sufficient to determine failure, because scanners may use it to report findings. FAILED and PARTIAL remain explicit even if some findings are present. A missing scanner result must not be interpreted as an empty successful scan. A successful scan with an empty finding list is not the same as a failed, malformed or unreadable report. The later decision layer must not interpret a failure as a clean PASS.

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
| Sensitive metadata and messages | Reject arbitrary metadata and non-generic Gitleaks messages; adapters must still sanitise all upstream text. |
| Scan error versus empty scan | Represented as distinct outcomes. |

Use synthetic, non-live examples for tests. The scanner-specific severity mappings and fixtures will be defined in Stage 2.

## Verified CI evidence

| Environment | Ruff and dependency check | pytest | Evidence upload |
| --- | --- | --- | --- |
| Python 3.11.18 | Passed | 73 passed in 0.15s | Successful |
| Python 3.15.3 | Passed | 73 passed in 0.07s | Successful |

[Run #15](https://github.com/ymmiah/OpenSecGate/actions/runs/48534490829) verified implementation commit [ef1fabe](https://github.com/ymmiah/OpenSecGate/commit/ef1fabe4dfbe9d94daf8d0293fbbd64ef93099b4). The same 73 test cases ran on each Python version: 71 model/validation cases and two existing smoke tests. These are not 146 distinct cases. [Run #14](https://github.com/ymmiah/OpenSecGate/actions/runs/48534353577) failed at Ruff (UP035) before pytest ran; the import was corrected to collections.abc.Mapping without bypassing any checks. The later run passed both jobs and uploaded the available JUnit and environment evidence.

Actual scanner reports, scanner-specific severity mapping, adapter sanitisation and risk decisions have not been validated. The synthetic tests establish the common model contract, not end-to-end security-gate effectiveness.

## Implementation sequence

1. Review this proposed contract against the requirements and available scanner formats — design review recorded.
2. Define the field types, defaults, validation behaviour and identity rule — implemented; approval recorded in PR #2.
3. Implement the model using Python's standard library — completed in merged PR #2.
4. Write and run validation tests on Python 3.11.18 and 3.15.3 — passed in run #15.
5. Review the implementation and evidence before merging — completed in PR #2; post-merge CI #17 passed.

## Implementation review gates

- Confirm the required/optional fields and scanner/category pairing before implementing the model.
- Confirm the identity encoding and how repeated findings at the same location will be distinguished.
- Implement validation using the standard library, with no new runtime dependency unless justified.
- Verify the documented error behaviour with synthetic input and record genuine CI results.
- Review each adapter against actual fixtures from its selected release before declaring Stage 2 complete.

## Acceptance criteria

Stage 1.2 is not complete until the model and validation tests exist, both Python CI jobs pass, and the results are reviewed and documented. The implementation is AI-assisted and must be reviewed and understood by the project author before merge. This document alone is not evidence of successful tests.

References: [deployment checklist](DEPLOYMENT_CHECKLIST.md), [development logbook](LOGBOOK.md), [dependency register](DEPENDENCIES.md).
