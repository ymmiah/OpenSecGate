# Common finding schema — proposed design

**Stage:** 1.2 — Common finding schema and validation  
**Status:** Proposed contract reviewed against upstream documentation on 10 December 2026; awaiting implementation and validation. No model or adapter implementation is included.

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

Only explicitly supported, scanner-specific metadata may be retained. Do not treat arbitrary JSON-compatible content as automatically safe. Adapters must redact or discard sensitive upstream data before constructing a normalised finding, and errors should identify invalid fields rather than echo untrusted values. Synthetic secret fixtures must be used for negative tests.

## Stable identity

A proposed v1 identity design uses a deterministic SHA-256 digest of a canonical, versioned representation of non-sensitive identifying fields. Candidates are scanner, rule identifier, repository-relative path, line number, package ecosystem, name and version. Explicit nulls must be distinguished from empty text. A safe occurrence discriminator (for example, a source column when available) may be necessary when several distinct findings share a line. Confirm the exact field list and canonical encoding during implementation; do not use Python's process-dependent built-in hash or hash raw secret values. The identifier is scoped to a repository/scan context and is not a guarantee of cross-repository uniqueness, persistence across code movements or cross-scanner deduplication. Test repeatability and the known collision-prone cases before claiming this requirement is satisfied.

## Scan outcome is separate from finding severity

A separate proposed scan outcome records the scanner, status (SUCCESS, FAILED or PARTIAL), findings and a sanitised diagnostic when applicable. SUCCESS means the report was valid and the scanner-specific execution outcome was accepted; a non-zero exit code alone is not sufficient to determine failure, because scanners may use it to report findings. FAILED and PARTIAL remain explicit even if some findings are present. A missing scanner result must not be interpreted as an empty successful scan. A successful scan with an empty finding list is not the same as a failed, malformed or unreadable report. The later decision layer must not interpret a failure as a clean PASS.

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

## Implementation review gates

- Confirm the required/optional fields and scanner/category pairing before implementing the model.
- Confirm the identity encoding and how repeated findings at the same location will be distinguished.
- Implement validation using the standard library, with no new runtime dependency unless justified.
- Verify the documented error behaviour with synthetic input and record genuine CI results.
- Review each adapter against actual fixtures from its selected release before declaring Stage 2 complete.

## Acceptance criteria

Stage 1.2 is not complete until the model and validation tests exist, both Python CI jobs pass, and the results are reviewed and documented. This draft is a design proposal rather than evidence that those tasks have passed.

References: [deployment checklist](DEPLOYMENT_CHECKLIST.md), [development logbook](LOGBOOK.md), [dependency register](DEPENDENCIES.md).
