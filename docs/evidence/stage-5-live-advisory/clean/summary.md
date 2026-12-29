## OpenSecGate security gate

**Decision: PASS**

All four scanner sources reported no findings in the supplied scope.

Evaluated findings: 0 (PASS 0, WARN 0, BLOCK 0).

| Scanner | Version | Status | Diagnostic |
| --- | --- | --- | --- |
| semgrep | 1.190.0 | SUCCESS | No reported diagnostic |
| osv-scanner | 2.8.1 | SUCCESS | No reported diagnostic |
| gitleaks | 8.30.1 | SUCCESS | No reported diagnostic |
| zizmor | 1.33.1 | SUCCESS | No reported diagnostic |

### Decision reasons

- All four scanner sources reported successful runs with no findings.

A result applies to the supplied scanner evidence and stated context. It is not proof that code is secure or a finding is exploitable.
