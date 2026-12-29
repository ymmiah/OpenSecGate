# Stage 5 screenshot evidence — 29 December 2026

These are genuine captures of generated OpenSecGate output, not design
mock-ups. The reports and console results came from the locally installed
Stage 5 wheel on the exact candidate tree
`781213a6f28d8aa3b7a247eaf23ee9ca98f4cf21`
([PR #20](https://github.com/ymmiah/OpenSecGate/pull/20), initial head
`3213b8684f3c52c7f5bd723fe0d4164adf522014`).
The first six HTML pages were rendered in isolated Microsoft Edge 159.0.4402.78
on a Windows computer; all PNGs are 1600 × 1200. No browser account profile,
real project data or live external target was used. Large reports are initial
viewport captures, not full-scroll images.

Each caption identifies the evidence mode explicitly. The first four
reports are **saved report replays**; screenshot 05 is the actual **offline
static scan**. Screenshot 06 renders directly captured command output.
The two subsequent screenshots (07–08) demonstrate complete scans within the supported synthetic fixture scope, not universal scanner coverage.

## 01 — PASS (saved-report replay)

All four stored scanner sources report success; zero findings, exit 0. This is not proof of a new live scan.

![01 — PASS (saved-report replay)](01-saved-replay-PASS.png)

## 02 — WARN (saved-report replay)

One normalised code finding requires review; exit 1.

![02 — WARN (saved-report replay)](02-saved-replay-WARN.png)

## 03 — BLOCK (saved-report replay)

Thirteen evaluated findings from four stored reports; policy BLOCK, exit 2. Initial report viewport.

![03 — BLOCK (saved-report replay)](03-saved-replay-BLOCK.png)

## 04 — Invalid evidence (saved-report replay)

The deliberately invalid report hash fails closed; operational BLOCK, exit 3.

![04 — Invalid evidence (saved-report replay)](04-saved-replay-invalid-evidence.png)

## 05 — Actual offline static scan: incomplete evidence

Semgrep, Gitleaks and zizmor succeeded; OSV failed because no reviewed local database was available. Five findings preserved, PARTIAL/BLOCK, exit 3. Initial report viewport.

![05 — Actual offline static scan: incomplete evidence](05-actual-offline-incomplete-BLOCK.png)

## 06 — Executed CLI output transcript

Actual console results from the installed wheel, rendered as an HTML transcript. Local private path arguments omitted. This is not a native terminal screenshot.

![06 — Executed CLI output transcript](06-executed-CLI-transcript-render.png)

## 07 — Actual live clean static scan: PASS

After explicit user approval and the narrowly scoped OSV transport correction,
the separate `packaging==26.4` synthetic test produced zero findings, all four
scanner statuses SUCCESS and exit 0. This actual live result is distinct from
screenshot 01, which uses saved reports.

![07 — Actual live clean scan, PASS](07-actual-live-clean-PASS.png)

## 08 — Actual live positive static scan: BLOCK

The `requests==2.19.0` synthetic project produced ten findings (two BLOCK,
eight WARN), all four scanner statuses SUCCESS and exit 2. This is a
successful scan with a blocked policy outcome, not a failed scan. Initial
viewport.

![08 — Actual live positive scan, BLOCK](08-actual-live-positive-BLOCK.png)

These two additional captures were produced in the same isolated Edge setup;
see [the full live verification and result files](../stage-5-live-advisory/verification.json).
No package was installed or target code executed. Advisory data is time-dependent.

## 09 — Real GitHub Actions and Jenkins provider comparison

Actual hosted GitHub Action status assertions and the actual Jenkins controller
REST build results, using archived normalised evidence from both providers.
All five scenarios have matching gate decisions and all 30 report file hashes
match. Rendered comparison evidence, not a native provider UI screenshot.

![09 — Actual GitHub Actions and Jenkins comparison](09-actual-github-jenkins-comparison.png)

## 10 — Real executed Jenkins build console transcript

Sanitised console lines from the actual final Jenkins LTS 2.580.3 controller
builds #1–#5. The offline live scan has incomplete OSV evidence and fails as
intended. Rendered transcript, not a native Jenkins browser screenshot.

![10 — Actual Jenkins console results](10-executed-Jenkins-console-transcript.png)

See [the pipeline comparison record](../../PIPELINE_COMPARISON.md), the two
original provider evidence archives and the full actual controller API result.

## Hosted CI and branch-protection evidence

The original Stage 5 code candidate passed all four hosted jobs:
[Python CI](https://github.com/ymmiah/OpenSecGate/actions/runs/52448581381),
[scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/52448581256),
[consumer Action acceptance](https://github.com/ymmiah/OpenSecGate/actions/runs/52448581376).
The disposable [negative control PR #19](https://github.com/ymmiah/OpenSecGate/pull/19)
had both failed Python checks labelled Required; the signed-in GitHub merge
button was disabled before it was closed without merging.
[Negative workflow](https://github.com/ymmiah/OpenSecGate/actions/runs/52447847086).

The live GitHub pages and saved branch rule were inspected visually, but
durable GitHub-page image export was unavailable. The links above are
the real hosted evidence; no substitute screenshot was fabricated.
