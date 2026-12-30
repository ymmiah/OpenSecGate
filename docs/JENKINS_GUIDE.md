# Optional Jenkins integration

OpenSecGate's Jenkins adapter is a separate pipeline compatibility extension, not a new scanner or part of the assessment baseline. It runs the installed Stage 5 Python CLI and the same report verifier as the GitHub Action. It does not execute the target's application, build scripts, Jenkinsfile or Git hooks.

## Administrator setup

1. Use a maintained Jenkins LTS instance with the Pipeline, Declarative Pipeline and Git plugins. Set up a dedicated Linux agent labelled `opensecgate-trusted`. The example Jenkinsfile uses the POSIX shell; Windows and macOS Jenkins agents are not claimed as tested.
2. Configure a **Pipeline script from SCM** job using a reviewed OpenSecGate revision and script path `Jenkinsfile`. Never give an untrusted target repository permission to change the pipeline or agent configuration. Limit build access to authorised users and keep credentials out of the scan process.
3. On the isolated agent, install the project into a dedicated reviewed Python 3.11.18 environment (the package also supports 3.11–3.15) from the reviewed revision. Prepare the pinned dependencies from approved local wheels, and configure the agent's PATH so `python3` resolves to that environment. Do not install dependencies from the target.
4. For static scans, provision the pinned, verified scanner binaries in the trusted OpenSecGate checkout's `.scanner-tools` directory, with local reviewed Semgrep and Gitleaks rules outside the target. Keep target files separate. For an ephemeral workspace, provision verified tools in a dedicated administrator-managed directory and set the agent-only environment variable `OSG_TRUSTED_SCANNERS` to that directory (not a build parameter). See the existing scanner setup documentation.
5. Keep the agent network disabled for offline operation. An explicit optional `OSG_ALLOW_OSV_NETWORK` parameter (default false) is only allowed for an authorised scan and sends package identifiers to OSV. This requires separate permission from the target scan and validated operator HTTP/TLS transport; do not enable it on confidential projects without that permission. Offline database availability is not assumed. If dependency data is unavailable, incomplete scanner evidence fails the gate rather than reporting a clean scan.

## Run a saved replay

Prepare independent fixtures using the existing helper (not live scanner results):

```sh
python3 scripts/stage5_demo.py --output /tmp/osg-fixtures --consumer /tmp/osg-consumer
```

Select **Build with Parameters**:
- `OSG_MODE=evaluate`
- `OSG_BUNDLE=/tmp/osg-fixtures/clean/bundle.json`

Repeat with `warn`, `block`, and `invalid`. Optionally set `OSG_CONTEXT` to a trusted, explicitly paired context JSON outside any target checkout. On a newly configured Jenkins job, the first unparameterised Build Now may register the parameters and fail closed with an empty bundle; subsequently use Build with Parameters. These are deterministic saved-report fixtures, and a successful replay proves the gate boundary, not the actual scanners' execution on a live project.

For an authorised local scan, set `OSG_MODE=scan`, provide the absolute paths to `OSG_PROJECT`, `OSG_SEMGREP_RULES`, and `OSG_GITLEAKS_CONFIG`, and tick `OSG_SCAN_ALLOWED`. The project must be separate from the trusted checkout. Set `OSG_AS_OF` only for a scan when an explicit UTC evidence date is required; otherwise the CLI uses today. `OSG_TIMEOUT` defaults to 120 seconds per scanner and accepts 1–300 seconds. Report and rule input paths are treated as data, not shell code. Never use this job for a project without permission. The runner passes only a minimal system/locale environment, with an isolated HOME and temporary directory, to the installed CLI; Jenkins tokens are not inherited. Standard operator proxy/TLS variables are forwarded only for explicit OSV network opt-in, after validation; credential-bearing proxy URLs are rejected. This opt-in was exercised by deterministic no-network tests, not an online Jenkins query.

## Build outcome contract

| CLI decision | Exit | Jenkins status | Action |
|---|---:|---|---|
| PASS | 0 | SUCCESS | Continue |
| WARN | 1 | UNSTABLE | Review; do not mistake for a clean PASS |
| BLOCK (policy) | 2 | FAILURE | Stop pipeline |
| BLOCK (operational / invalid evidence) | 3 | FAILURE | Stop pipeline |
| Unexpected exit or missing/tampered report | 3 | FAILURE | Stop pipeline |

Only fixed status values, finding counts and the generated local report location appear in the console. Detailed reports are retained in a randomly generated private directory on the build agent (under its configured temporary directory), with the verified completion marker and file hashes. No report or raw scanner output is automatically uploaded to Jenkins artifacts, GitHub or external services. Unverified report directories are removed. Treat local reports as sensitive, restrict agent access and apply a local retention/deletion policy. The console distinguishes saved replay from actual scanner evidence via the operator's selected mode; a replay never proves live execution.

WARN maps to **UNSTABLE**, so downstream deployment should require **SUCCESS** explicitly where warnings are not permitted. This example performs no deployment. GitHub commit status publication from Jenkins and provider switching are not implemented or verified.

## Direct local runner

The same Jenkins entry can be exercised without a controller, for debugging only:

```sh
OSG_MODE=evaluate OSG_BUNDLE=/tmp/osg-fixtures/warn/bundle.json \
  python3 -I scripts/jenkins_gate.py
```

The expected exit is 1. This command is **not** a Jenkins Pipeline run. Controller builds must be reported separately with actual job/build identifiers and logs.
