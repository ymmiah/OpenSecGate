# OpenSecGate — project diagrams

**Status reviewed: 10 December 2026.** The diagrams distinguish the development infrastructure that is working from the security gate that is still to be implemented. They are written in Mermaid so they can be viewed directly in GitHub and edited in the [Mermaid Live Editor](https://mermaid.live/).

**Diagram key:** green = verified; amber = outstanding or in progress; grey-blue = proposed design. A passed development check is not evidence that the security gate can detect or prioritise vulnerabilities.

## Figure 1. Development progress and evidence — 10 December 2026

```mermaid
flowchart TD
    A["Project setup: Python 3.11 package"] --> B["Two package smoke tests and shared CI script"]
    B --> C["First CI run: success"]
    C --> D["Pin development dependencies and add Python 3.15.3"]
    D --> E["Dual-version CI: both environments passed"]
    E --> F["PR #1: grouped Dependabot configuration"]
    F --> G["Merged to main; post-merge CI passed"]
    G --> H["Four initial Dependabot jobs: success"]
    H --> I["No eligible updates found in grouped version checks"]
    I --> J["First weekly run: 14 December, 09:00 UK time"]
    I --> K["Next development task: common finding schema and tests"]
    classDef done fill:#e8f5e9,stroke:#287447,color:#163b26;
    classDef pending fill:#fff3cd,stroke:#a16b00,color:#593900;
    class A,B,C,D,E,F,G,H,I done;
    class J,K pending;
```

The first CI run established that the package could be installed and tested. The subsequent version review established that the same two smoke tests passed on both Python 3.11.18 and 3.15.3. The initial Dependabot jobs checked for dependency updates and completed successfully. The weekly scheduled run has not yet occurred. See [CI run #1](https://github.com/ymmiah/OpenSecGate/actions/runs/48515327817), [CI run #3](https://github.com/ymmiah/OpenSecGate/actions/runs/48516456340) and [PR #1](https://github.com/ymmiah/OpenSecGate/pull/1).

## Figure 2. Development CI — implemented workflow

```mermaid
flowchart TD
    A["Push to main / pull request / manual run"] --> B["Checkout exact commit"]
    B --> C["Python 3.11.18: research baseline"]
    B --> D["Python 3.15.3: compatibility check"]
    C --> E["Install pinned pip and package dependencies; pip check"]
    D --> F["Install pinned pip and package dependencies; pip check"]
    E --> G["Shared scripts/ci.sh: Ruff and pytest"]
    F --> H["Shared scripts/ci.sh: Ruff and pytest"]
    G --> I{"All required commands successful?"}
    H --> I
    I -->|Yes| J["Workflow succeeds"]
    I -->|No| K["Workflow fails"]
    J --> L["Upload available JUnit and environment evidence"]
    K --> L
    classDef current fill:#e8f5e9,stroke:#287447,color:#163b26;
    classDef failure fill:#fce8e6,stroke:#b23b33,color:#6e251f;
    class A,B,C,D,E,F,G,H,J,L current;
    class K failure;
```

The two jobs run independently, and the overall workflow is only successful when both jobs succeed. The shared script records the commit SHA and installed dependencies before running Ruff and pytest. Available reports are uploaded even if a check fails; a failed lint step may prevent pytest from producing its JUnit report. Required merge checks have not been configured yet. This is development CI, not the final OpenSecGate GitHub Action.

## Figure 3. Grouped Dependabot update process

```mermaid
flowchart TD
    A["Merged PR #1: dependabot.yml on main"] --> B["Initial activation: 10 December, 4 jobs passed"]
    A --> C["Weekly schedule: Monday 09:00 Europe/London"]
    B --> D["Check pip and GitHub Actions ecosystems"]
    C --> D
    D --> E{"Eligible version updates available?"}
    E -->|No| F["No update PR needed"]
    E -->|Yes| G["Grouped version-update pull request"]
    G --> H["Dual-version CI and review"]
    H --> I{"Checks and review successful?"}
    I -->|Yes| J["Authorised merge"]
    I -->|No| K["Investigate; do not merge"]
    classDef verified fill:#e8f5e9,stroke:#287447,color:#163b26;
    classDef pending fill:#fff3cd,stroke:#a16b00,color:#593900;
    classDef planned fill:#e8eef5,stroke:#60758c,color:#253b50;
    class A,B,F verified;
    class C pending;
    class G,H,I,J,K planned;
```

The initial activation logs confirm that the Python package and GitHub Actions version checks are operational. The grouped jobs reported no available updates for the monitored dependencies. No update pull request was needed. The first scheduled execution is due on 14 December 2026; automatic merging is not configured. Python interpreter updates and external scanner versions require separate review. Security update grouping may follow separate GitHub rules.

## Figure 4. Planned OpenSecGate architecture

```mermaid
flowchart TD
    A["GitHub Actions: push or pull request"]
    subgraph E["Evidence layer — planned"]
        direction LR
        S["Semgrep: source code"]
        O["OSV-Scanner: dependencies"]
        G["Gitleaks: secrets"]
        Z["zizmor: workflows"]
    end
    A --> S
    A --> O
    A --> G
    A --> Z
    subgraph D["Decision layer — planned"]
        N["Normalised finding schema"]
        C["Six context signals"]
        P["policy.yml: weights and thresholds"]
        R{"Fixed safety rule or weighted decision"}
        N --> C --> P --> R
    end
    S --> N
    O --> N
    G --> N
    Z --> N
    R --> PA["PASS"]
    R --> WA["WARN"]
    R --> BL["BLOCK"]
    PA --> T["Written reasons and reporting"]
    WA --> T
    BL --> T
    classDef planned fill:#e8eef5,stroke:#60758c,color:#253b50;
    classDef safety fill:#fce8e6,stroke:#b23b33,color:#6e251f;
    class A,S,O,G,Z,N,C,P,R,PA,WA,T planned;
    class BL safety;
```

The project uses existing scanners rather than developing new detection methods. Findings will be normalised, enriched with direct/transitive dependency status, production/development scope, import existence, known exploitation, secret location and workflow privilege, and evaluated against the configured policy. A KEV-listed vulnerability or live secret must BLOCK regardless of the weighted score. A scanner failure must not result in a clean PASS. Planned outputs include written reasons, a pull-request summary, an HTML report and SARIF findings for GitHub's Security tab. None of the scanner or decision-layer modules has been implemented yet.

## Figure 5. Six-stage development roadmap

```mermaid
flowchart TD
    A["Stage 1: setup and common format — in progress"]
    A --> B["Stage 2: four scanner adapters"]
    B --> C["Stage 3: six context signals"]
    C --> M["Proposed halfway milestone"]
    M --> D["Stage 4: policy-driven decision engine"]
    D --> E["Stage 5: CLI and GitHub Action"]
    E --> F["Code freeze: 12 February 2027"]
    F --> G["Stage 6: evaluation"]
    G --> H["60 labelled cases including 10 context traps"]
    H --> I["Accuracy, sensitivity and pipeline overhead"]
    classDef current fill:#fff3cd,stroke:#a16b00,color:#593900;
    classDef planned fill:#e8eef5,stroke:#60758c,color:#253b50;
    class A current;
    class B,C,M,D,E,F,G,H,I planned;
```

The six-stage roadmap has not changed. Development CI was introduced early to help test the work as it progresses. The next task is the common finding schema and its validation tests. The halfway milestone is a proposed development checkpoint, not a claim of 50% academic completion. Evaluation will compare the context-aware gate with a severity-only gate after the code freeze.

## Figure 6. Future GitHub Actions and Jenkins compatibility

```mermaid
flowchart TD
    A["Same Git commit and pinned test environment"] --> B["GitHub Actions: current primary CI"]
    A -.-> C["Jenkins: future Linux agent"]
    B --> D["Shared scripts/ci.sh"]
    C -.-> D
    D --> E["Ruff, pytest and available test evidence"]
    E --> F{"Same commit tested successfully on both?"}
    F -->|No| G["Keep current provider active; investigate"]
    F -->|Yes| H["Verify trusted required checks and failure blocking"]
    H --> I["Authorised provider handover; record results"]
    classDef verified fill:#e8f5e9,stroke:#287447,color:#163b26;
    classDef planned fill:#e8eef5,stroke:#60758c,color:#253b50;
    class B,D verified;
    class A,C,E,F,G,H,I planned;
```

The shared test commands are already in place. Jenkins is a future extension outside the original assessed platform scope. Before changing providers, both must test the same commit with equivalent dependencies and report status reliably. Required checks must be changed without leaving an enforcement gap. Failed tests are not a reason to switch providers automatically.

## Figure 7. Literature-selection process — PRISMA 2020-inspired outline

```mermaid
flowchart TD
    A["Identification: four academic databases"]
    B["Citation searching in ResearchRabbit"]
    A --> C["Remove duplicates and apply inclusion / exclusion criteria"]
    B --> C
    C --> D["Title and abstract screening"]
    D --> E["Full-text assessment"]
    E --> F["Retained literature set: 21 sources"]
    F --> G["14 peer-reviewed studies"]
    F --> H["2 preprints"]
    F --> I["5 standards / official sources"]
    C -.-> U["Identification, duplicate and exclusion totals not supplied"]
    D -.-> V["Screening counts not supplied"]
    E -.-> W["Full-text exclusion counts and reasons not supplied"]
    classDef reported fill:#e8f5e9,stroke:#287447,color:#163b26;
    classDef missing fill:#fff3cd,stroke:#a16b00,color:#593900;
    class F,G,H,I reported;
    class U,V,W missing;
```

Source: the interim report, Sections 2.0 and Appendix A. The four databases are IEEE Xplore, ACM Digital Library, ScienceDirect and SpringerLink; Google Scholar was used for discovery. The search covered English-language sources published between 2021 and 2026. The report describes a critical review with elements of systematic search. It states that 21 sources were retained, including 14 peer-reviewed studies, two preprints and five standards or official sources. The methodology reference and illustrative incident are additional citations.

This outline follows the identification, screening and inclusion structure of PRISMA 2020, but is **not a complete PRISMA 2020 flow diagram**. The counts of identified records, duplicates, excluded records, reports sought and not retrieved, and reasons for full-text exclusion must be taken from the original search records before a complete diagram can be reported. No missing count has been estimated.

## References

- Page, M. J. et al. (2021) 'The PRISMA 2020 statement: an updated guideline for reporting systematic reviews', *BMJ*, 372, n71. [https://doi.org/10.1136/bmj.n71](https://doi.org/10.1136/bmj.n71).
- [PRISMA 2020 flow diagram and official templates](https://www.prisma-statement.org/prisma-2020-flow-diagram).
- [GitHub documentation: Creating diagrams](https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/creating-diagrams).
- [OpenSecGate development logbook](LOGBOOK.md).
