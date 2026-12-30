## OpenSecGate security gate

**Decision: BLOCK**

The policy blocks the pipeline. Review the reasons and reported findings.

Evaluated findings: 10 (PASS 0, WARN 8, BLOCK 2).

| Scanner | Version | Status | Diagnostic |
| --- | --- | --- | --- |
| semgrep | 1.190.0 | SUCCESS | No reported diagnostic |
| osv-scanner | 2.8.1 | SUCCESS | No reported diagnostic |
| gitleaks | 8.30.1 | SUCCESS | No reported diagnostic |
| zizmor | 1.33.1 | SUCCESS | No reported diagnostic |

### Decision reasons

- Highest finding decision is BLOCK.

A result applies to the supplied scanner evidence and stated context. It is not proof that code is secure or a finding is exploitable.
