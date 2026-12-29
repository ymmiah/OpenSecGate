# Stage 4 — Deterministic decision engine

## Purpose

OpenSecGate does not generate new vulnerability findings. It applies an explicit
policy to the existing normalised findings and their six groups of context from
Stages 1–3. The aim is to evaluate whether context-aware blocking improves on a
severity-only gate without increasing the high-risk miss rate. The initial
weights are hypotheses for development, not empirically validated risk estimates.

The starting source revision is
[`4dccee89f706c27dcd4769cd263bbd18db9f3cd5`](https://github.com/ymmiah/OpenSecGate/commit/4dccee89f706c27dcd4769cd263bbd18db9f3cd5).
[PR #16](https://github.com/ymmiah/OpenSecGate/pull/16) merged all six context
signals and the combined replay. Its
[development CI](https://github.com/ymmiah/OpenSecGate/actions/runs/51337979162)
and [scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/51337979158)
passed on main. The new policy is kept separate from the 60 evaluation cases.

## Decision flow

![Stage 4 decision flow](diagrams/10-decision-engine.png)

[Editable diagram source](diagrams/10-decision-engine.dot)

```mermaid
flowchart TD
    A["Four scanner reports"] --> B["Normalised, ordered findings"]
    B --> C["Six context groups + dated evidence"]
    P["Versioned policy.yml"] --> V["Validate policy and input structure"]
    C --> V
    V -->|"Invalid evidence or policy"| X["BLOCK: evidence or policy failure"]
    V -->|"Valid findings"| S["Base severity + context adjustments"]
    S --> R{"Fixed safety rule?"}
    R -->|"KEV listed or application secret"| K["BLOCK: fixed override"]
    R -->|"No"| T["Clamp score to 0–100; apply thresholds"]
    T --> U["Apply uncertainty floor if needed"]
    U --> G["Aggregate most restrictive decision; incomplete scan blocks"]
    K --> G
    X --> G
    G --> O["PASS, WARN or BLOCK with reasons and evidence"]
```

All evaluation takes place in deterministic Python code. There is no model,
external decision service or automatic remediation.

## Policy v1

[`policy.yml`](../policy.yml) uses an exact schema with a version, six base
severity values, two thresholds and eight adjustment weights. The parser rejects
unknown or missing fields, duplicate keys, anchors, aliases, explicit tags,
merge keys, invalid numeric forms, booleans, out-of-range values, oversized
files and excessive YAML structure. The validated mapping is immutable. The
semantic identity is SHA-256 over the complete policy encoded as sorted,
compact JSON with ASCII escaping. Equivalent YAML formatting has no effect on
its identity.

| Severity | Base score |
| --- | ---: |
| INFO | 0 |
| LOW | 10 |
| MEDIUM | 40 |
| HIGH | 70 |
| CRITICAL | 90 |
| UNKNOWN | 40 |

| Score | Decision |
| --- | --- |
| 0–39 | PASS |
| 40–69 | WARN |
| 70–100 | BLOCK |

Severity remains the starting evidence, not the final decision. The selected
thresholds give a Medium finding a starting WARN and a High finding a starting
BLOCK, consistent with the proposed severity-only comparator.

## Context adjustment rules

| Context | Trigger | Change | Reason and limitation |
| --- | --- | ---: | --- |
| Dependency position | Known direct dependency | +5 | A direct dependency is an explicit project choice; transitive packages can still be dangerous. |
| Dependency environment | Known production | +10 | Released dependencies may affect the application; this does not prove exposure. |
| Dependency environment | Known development-only | −10 | Reduced release relevance is a research hypothesis. Build tools still present supply-chain risk. |
| Static import | Known imported | +5 | Import presence is a proxy, not proof that vulnerable code is reachable. |
| EPSS | Highest known CVE probability | 0 to +20 | Add the floor of probability × 20 once. Percentile and multiple CVEs do not multiply the weight. Missing/zero are distinct. |
| Workflow privilege | Declared write permission | +10 | Declared privileges may increase consequences; effective privileges are not proven. |
| Workflow trigger | At least one selected risky trigger | +10 | Applied once, not per trigger; the declaration is a proxy. |
| Action references | Declared unpinned reference | +10 | Applied once, not per action; no automatic inference of compromise. |

No discount is given for a transitive dependency, absent static import, absent
KEV listing or unknown context. The development-only weight is the single
negative adjustment and requires known evidence from Stage 3's resolver
classification. Unknown or inapplicable values never manufacture proof of
safety. Applicable uncertainty and unknown severity have at least a WARN
outcome; true NOT_APPLICABLE is not uncertain. A reviewed secret fixture is
location evidence, not an exemption or proof that a credential is inert.

Sum the base and all applicable contributions; clamp the final score once to
the interval 0–100. The thresholds are inclusive at the lower bound. Retain
both raw and clamped scores in the decision record. Fixed safety and uncertainty
overrides remain separate from the numeric score.

### Fixed safety rule

- Known KEV membership for any dependency CVE produces BLOCK independently of
  policy weights, EPSS or development-only evidence.
- A Gitleaks finding in a configured application path produces BLOCK regardless
  of the score. This uses the existing application-location proxy; OpenSecGate
  does not attempt to use or validate credentials.
- A fixture or unknown secret location cannot be cleared by path alone.
- Missing scanners, failed or partial scanner output, conflicts, malformed
  evidence or invalid policy cannot result in a clean PASS.

A PASS with findings is not equivalent to a successful scan with no findings.
The build decision aggregates the most restrictive outcome (BLOCK > WARN >
PASS), with failures separately identified in the reason record. This prevents
infrastructure errors being counted as successful vulnerability decisions in
the eventual research evaluation.

## Integration and reproducibility

The engine consumes the existing typed `EnrichedReport` rather than a new
scanner format. Findings and contexts are aligned by position and ID. The
original scanner status, conflict information, dated context snapshots and
ordered evidence remain available. Positional matching preserves different
observations sharing a v1 finding ID.

```python
from pathlib import Path
from opensecgate.decision import evaluate_policy_file

result = evaluate_policy_file(enriched_report, Path("policy.yml"))
print(result.decision)
print(result.to_dict())
```

The example assumes the `enriched_report` object already exists, e.g. from
`enrich_report` as shown in [COMBINED_ENRICHMENT.md](COMBINED_ENRICHMENT.md).
It is a library interface, not the final Stage 5 command-line tool.

### Development evidence

Local commands:

```bash
python -m pip install -e '.[dev]'
python -m pip check
python -m ruff check .
python -m pytest -q
python scripts/check_decision_engine.py
bash scripts/ci.sh
```

The replay reuses the four saved positive/clean scanner reports, the synthetic
Stage 3 context inputs and deliberately incomplete inputs. It does not run
scanners, install vulnerable packages, execute any fixture workflow, or use
live credentials. The synthetic KEV membership is specifically a test of
control flow, not an assertion that the selected CVE is listed.

The [full six-scenario replay](evidence/stage-4-decision-replay.json) and
[local verification record](evidence/stage-4-verification.json) contain actual
observations, including the cases that intentionally block.

| Development scenario | Aggregate | Finding decisions |
| --- | --- | --- |
| Four successful clean reports | PASS | 0 |
| Supplied synthetic context | BLOCK | 4 BLOCK, 9 WARN |
| Malformed EPSS and missing workflow source | BLOCK | 4 BLOCK, 9 WARN; unknown context retained |
| Synthetic KEV membership and application-secret location | BLOCK | 6 BLOCK, 7 WARN |
| Missing Gitleaks report, remaining reports clean | BLOCK | 0; incomplete scan |
| Invalid policy, clean input | BLOCK | 0; invalid policy |

The synthetic KEV example has a numeric score of 60 and the application-secret
example a score of 40; both BLOCK despite being below 70. The same complete
development replay was byte-identical on Python 3.11.18 and 3.15.3. The full
shared CI script passed 998 tests on each local runtime with no skips, along
with lint, dependency checks and both replays. This is local evidence;
GitHub-hosted CI and author review are separate gates. See the [full core audit](CORE_AUDIT.md) for independently reproduced and corrected defects in the preceding stages.

## Research interpretation and limits

The proposed thresholds and weights are design choices, not NIST, CISA or
FIRST-endorsed risk values. Stage 6 will compare the context-aware policy with
the pre-specified severity-only baseline on identical stored findings. The
thresholds, policy digest and scanner versions must be frozen before the
held-out evaluation labels and results are inspected. The later ±50% sensitivity
analysis needs an explicit fractional-weight method (e.g. exact fixed-point
scaling for weights of 5) so 2.5 and 7.5 are not silently rounded. It is not
implemented or claimed in Stage 4.

The engine reasons over trusted, explicitly paired input reports and context
from one revision. It cannot independently prove that scanners inspected all
intended files, that a dependency is dynamically reachable, that workflow
declarations reflect effective privilege or that credentials are active.
Known exploitation enrichment in Stage 3 covers dependency CVEs, not all
possible code or workflow findings. Stage 5 must validate actual scanner
execution, scope, CLI exit codes and deployment. Stage 6 must establish
precision, recall, F1-score, high-risk miss rate and overhead. Passing development
tests is not evidence that all vulnerabilities are detected or that the policy
is better than the baseline.
