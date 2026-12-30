# Native scanner JSON ingestion

OpenSecGate uses **JSON as the primary native ingestion format for all four scanners**. It does not add a new scanner or change the six context signals, policy weights, scoring, schema version, finding identity or gate. No scanner's raw output becomes report text.

| Scanner | Native input | Accepted evidence |
|---|---|---|
| Semgrep CE 1.190.0 | JSON stdout | check ID, literal relative path, exact start/end line and column, severity, actual exit, scanned paths and completeness; ephemeral SARIF corroboration |
| OSV-Scanner 2.8.1 | JSON stdout | existing exact package/version/source and advisory evidence |
| Gitleaks 8.30.1 | redacted JSON stdout | existing rule/location evidence, redacted secret/match check |
| zizmor 1.33.1 | JSON-v1 stdout | existing workflow location/severity evidence |

The Semgrep adapter is based on the actual pinned native output observed in a network-disabled disposable Linux environment. It accepts ERROR/WARNING/INFO mapped to the existing HIGH/MEDIUM/LOW contract, validates all coordinates and rejects malformed JSON, duplicate JSON keys, non-finite constants, unsafe/traversal paths, invalid rule identity, unrecognised severity, mismatched version, malformed finding, unscanned finding path, nonzero exit, skipped rules, scanner errors and incomplete coverage. Valid recoverable findings remain visible as PARTIAL rather than disappearing into a false clean result. An empty scan can only report success with explicit nonempty unique scanned paths and complete report. The native runner additionally verifies the actual snapshot path set, line bounds and the scanner-reported coverage.

Semgrep still generates ephemeral SARIF alongside JSON, as a cross-check only. The comparison uses the multiset of normalized exact finding identities, full start/end coordinates and severity, not just the count. Duplicate multiplicities are included. Different ordering does not matter. A missing, invalid, partially successful, same-count-but-different, symlinked or version-inconsistent corroboration never attests complete coverage. Raw scanner output, messages, snippets, metadata, fixes, fingerprints, credentials and tokens are never copied into normalized output. Temporary raw reports are deleted with private staging. Raw files supplied for replay remain the operator's own originals.

## Existing replay compatibility
A version-1 saved bundle without `format` retains its historical interpretation: Semgrep SARIF; the other three JSON. To explicitly replay a native Semgrep JSON report, add `"format": "json"` to its report entry, alongside scanner/version/exit_code/path/SHA-256; explicit `"format": "sarif"` also accepted for Semgrep. Other scanners accept JSON only. Existing format-omitted bundles remain unchanged, and staged evidence continues to verify supplied hashes. A replay proves only the bytes supplied, not live scanner execution/coverage; the native runner corroborates coverage separately. Use the actual scanner version and exit code, not guesses.

Native scanner orchestration is supported on Linux x86-64 only; Windows supports saved report replay and pure adapter logic. Tested on YasinMain using network-disabled pinned Docker image (no paid services; synthetic test-only advisory archive). Do not claim broad real-repository detection accuracy. The upgrade is intentionally independent from the frozen research candidate and not merged or deployed.

