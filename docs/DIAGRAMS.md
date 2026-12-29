# OpenSecGate — project diagrams

**Initial diagrams reviewed: 10 December 2026.** The Stage 4 diagram was added on 28 December 2026. The diagrams distinguish the development infrastructure that is working from the security gate that is still to be implemented. The diagrams are designed in Figma FigJam and exported as repository-hosted PNG images, so they display in GitHub on mobile and desktop. Figures 1–9 have links to their editable FigJam boards. Figure 10 has an editable Graphviz source in the repository.

**Diagram key:** green = verified; amber = outstanding or in progress; grey-blue = proposed design. A passed development check is not evidence that the security gate can detect or prioritise vulnerabilities.

## Figure 1. Development progress and evidence — initial CI foundation, 10 December 2026

![Development progress: successful CI and Dependabot activation, with weekly verification and finding schema pending](diagrams/01-development-progress.png)

[Edit diagram in FigJam](https://www.figma.com/board/0sfbtAJ0MBCXz1sHG8OWRh)

The first CI run established that the package could be installed and tested. The subsequent version review established that the same two smoke tests passed on both Python 3.11.18 and 3.15.3. The initial Dependabot jobs checked for dependency updates and completed successfully. At that historical milestone the weekly run had not yet occurred; subsequent weekly runs are verified in the [acceptance record](STAGE_4_ACCEPTANCE.md). See [CI run #1](https://github.com/ymmiah/OpenSecGate/actions/runs/48515327817), [CI run #3](https://github.com/ymmiah/OpenSecGate/actions/runs/48516456340) and [PR #1](https://github.com/ymmiah/OpenSecGate/pull/1).

## Figure 2. Development CI — implemented workflow

![Implemented development CI: Python 3.15.3 and 3.11.18, dependency checks, Ruff, pytest and evidence](diagrams/03-development-ci.png)

[Edit diagram in FigJam](https://www.figma.com/board/7wQXM5dohn2pDKLPmJS0hn)

The two jobs run independently, and the overall workflow is only successful when both jobs succeed. The shared script records the commit SHA and installed dependencies before running Ruff and pytest. Available reports are uploaded even if a check fails; a failed lint step may prevent pytest from producing its JUnit report. Required merge checks have not been configured yet. This is development CI, not the final OpenSecGate GitHub Action.

## Figure 3. Grouped Dependabot update process

![Dependabot lifecycle: scheduled checks, grouped update pull requests and authorised review](diagrams/04-dependabot-lifecycle.png)

[Edit diagram in FigJam](https://www.figma.com/board/KRf2rBX2mlVgddmC9Iq7LP)

The initial activation logs confirm that the Python package and GitHub Actions version checks are operational. The grouped jobs reported no available updates for the monitored dependencies. No update pull request was needed. The first scheduled execution was due on 14 December 2026 and both ecosystems subsequently completed recurring version checks. Automatic merging is not configured. Python interpreter updates and external scanner versions require separate review. Security update grouping may follow separate GitHub rules.

## Figure 4. Planned OpenSecGate architecture

![Planned OpenSecGate architecture: four scanners, normalised findings, context, policy and PASS WARN BLOCK decisions](diagrams/02-system-architecture.png)

[Edit diagram in FigJam](https://www.figma.com/board/cJywXBnZ9DgaljKaTJTHI3)

The project uses existing scanners rather than developing new detection methods. Findings will be normalised, enriched with direct/transitive dependency status, production/development scope, import existence, known exploitation, secret location and workflow privilege, and evaluated against the configured policy. A KEV-listed vulnerability or live secret must BLOCK regardless of the weighted score. A scanner failure must not result in a clean PASS. Planned outputs include written reasons, a pull-request summary, an HTML report and SARIF findings for GitHub's Security tab. The common model has since been implemented and tested in merged PR #2 (Figure 8); the four scanner adapters and six context signals have since merged. The Stage 4 library is now verified locally; see Figure 10. This older figure remains an architecture plan rather than a current status counter.

## Figure 5. Six-stage development roadmap

![Six-stage development roadmap, current Stage 1, code freeze and evaluation](diagrams/06-development-roadmap.png)

[Edit diagram in FigJam](https://www.figma.com/board/GaNnnvwGbETc2FIVtMnW35)

The six-stage roadmap has not changed. Development CI was introduced early to help test the work as it progresses. The v1 finding model and its tests now pass CI in PR #2; PR #2 has since been merged. The halfway milestone is a proposed development checkpoint, not a claim of 50% academic completion. Evaluation will compare the context-aware gate with a severity-only gate after the code freeze.

## Figure 6. Future GitHub Actions and Jenkins compatibility

![Future Jenkins handover using the same commit and shared testing script](diagrams/05-jenkins-handover.png)

[Edit diagram in FigJam](https://www.figma.com/board/Y81Zs08XMbOVNYKtuwxnQ4)

The shared test commands are already in place. Jenkins is a future extension outside the original assessed platform scope. Before changing providers, both must test the same commit with equivalent dependencies and report status reliably. Required checks must be changed without leaving an enforcement gap. Failed tests are not a reason to switch providers automatically.

## Figure 7. Literature-selection process — PRISMA 2020-inspired outline

![PRISMA-inspired literature selection: 21 retained sources and unrecorded screening totals](diagrams/07-prisma-literature.png)

[Edit diagram in FigJam](https://www.figma.com/board/fhBy1AUBFg6IK5YV4UMLw8)

Source: the interim report, Sections 2.0 and Appendix A. The four databases are IEEE Xplore, ACM Digital Library, ScienceDirect and SpringerLink; Google Scholar was used for discovery. The search covered English-language sources published between 2021 and 2026. The report describes a critical review with elements of systematic search. It states that 21 sources were retained, including 14 peer-reviewed studies, two preprints and five standards or official sources. The methodology reference and illustrative incident are additional citations.

This outline follows the identification, screening and inclusion structure of PRISMA 2020, but is **not a complete PRISMA 2020 flow diagram**. The counts of identified records, duplicates, excluded records, reports sought and not retrieved, and reasons for full-text exclusion must be taken from the original search records before a complete diagram can be reported. No missing count has been estimated.

## Figure 8. Common finding schema — v1 merged in PR #2

![Finding schema v1: field validation, canonical SHA-256 identity, explicit scan outcomes and future adapter integration](diagrams/08-finding-schema.png)

[Edit diagram in FigJam](https://www.figma.com/board/uncsyabNnkDYKy5TcTi247) · [Exact schema contract](FINDING_SCHEMA.md)

The model validates evidence fields, derives a versioned SHA-256 identifier and distinguishes scan success, failure and partial outcomes. [CI run #15](https://github.com/ymmiah/OpenSecGate/actions/runs/48534490829) passed 73 tests on each Python version. The figure distinguishes implemented validation from the planned scanner adapters, context enrichment and policy decisions. PR #2 has since been merged.

## Figure 9. Scanner readiness and release integrity

![Scanner readiness workflow: release pins, integrity checks, synthetic smoke tests and release review](diagrams/09-scanner-readiness.png)

[Edit diagram in FigJam](https://www.figma.com/board/gpo6Ebm11HVe90kd3UsLsP) · [Scanner documentation](SCANNERS.md)

All four tools installed and passed positive and negative synthetic checks and upstream release comparison in [scanner run #6](https://github.com/ymmiah/OpenSecGate/actions/runs/48537570829). The scheduled execution and PR #3 merge were subsequently verified; see the [acceptance record](STAGE_4_ACCEPTANCE.md).

## Figure 10. Stage 4 decision engine — locally verified

![Stage 4 decision flow](diagrams/10-decision-engine.png)

[Editable diagram source](diagrams/10-decision-engine.dot) · [Decision engine specification and evidence](DECISION_ENGINE.md)

The decision engine validates the ordered scanner and context evidence before applying the versioned policy, fixed safety rules and conservative treatment of unknown evidence. The report distinguishes findings from incomplete scans and calculation errors. The research evaluation is still outstanding.

## References

- Page, M. J. et al. (2021) 'The PRISMA 2020 statement: an updated guideline for reporting systematic reviews', *BMJ*, 372, n71. [https://doi.org/10.1136/bmj.n71](https://doi.org/10.1136/bmj.n71).
- [PRISMA 2020 flow diagram and official templates](https://www.prisma-statement.org/prisma-2020-flow-diagram).
- [GitHub documentation: Creating diagrams](https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/creating-diagrams).
- [OpenSecGate development logbook](LOGBOOK.md).
