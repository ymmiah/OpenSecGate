"""Jenkins entry point: offline by default, installed CLI, verified local reports, fixed log fields."""

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from opensecgate.runner import _ExecutionError, _osv_network_environment

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "osg_report_verifier", ROOT / "scripts/action_entry.py"
)
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


def _required(env, name):
    value = env.get(name, "")
    if not value:
        raise ValueError("Missing required Jenkins input")
    path = Path(value).absolute()
    if any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("Symlinked input is not allowed")
    return str(path.resolve(strict=True))


def _cli_environment(env, working, target=None):
    # Never pass Jenkins credentials, build parameters, proxies, Python startup
    # configuration or repository-specific configuration to the child.
    child = {
        key: env[key] for key in ("PATH", "LANG", "LC_ALL", "SYSTEMROOT", "WINDIR") if key in env
    }
    child.update({"HOME": working, "TMPDIR": working, "TEMP": working, "TMP": working})
    return _osv_network_environment(child, target) if target is not None else child


def run(env=None):
    env = os.environ if env is None else env
    mode = env.get("OSG_MODE", "")
    decision, code, verified = "BLOCK", 3, False
    network = env.get("OSG_ALLOW_OSV_NETWORK", "false")
    try:
        timeout_text = env.get("OSG_TIMEOUT", "120")
        if not re.fullmatch(r"[0-9]{1,3}", timeout_text) or not 1 <= int(timeout_text) <= 300:
            raise ValueError("Scanner timeout must be within 1–300 seconds")
        as_of = env.get("OSG_AS_OF", "")
        if as_of and mode != "scan":
            raise ValueError("Evidence date is only available for scan")
        if network not in ("true", "false") or (network == "true" and mode != "scan"):
            raise ValueError("Network permission is only available for authorised scan")
        with tempfile.TemporaryDirectory(prefix="opensecgate-jenkins-") as working:
            # Only verified reports survive; raw CLI stdout/stderr never enters Jenkins logs.
            report_root = Path(tempfile.mkdtemp(prefix="osg-jenkins-report-"))
            reports = report_root / "reports"
            try:
                args = [
                    sys.executable,
                    "-I",
                    "-m",
                    "opensecgate",
                    mode,
                    "--policy",
                    str(ROOT / "policy.yml"),
                    "--output",
                    str(reports),
                ]
                online_target = None
                context = Path(_required(env, "OSG_CONTEXT")) if env.get("OSG_CONTEXT") else None
                if context is not None:
                    args += ["--context", str(context)]
                if env.get("OSG_CONTEXT_CACHE"):
                    args += ["--context-cache", _required(env, "OSG_CONTEXT_CACHE")]
                if mode == "evaluate":
                    args += ["--bundle", _required(env, "OSG_BUNDLE")]
                elif mode == "scan" and env.get("OSG_AUTHORISED") == "true":
                    project = Path(_required(env, "OSG_PROJECT"))
                    if project.is_relative_to(ROOT) or ROOT.is_relative_to(project):
                        raise ValueError("Target and trusted tool checkout must be separate")
                    rules = Path(_required(env, "OSG_SEMGREP_RULES"))
                    config = Path(_required(env, "OSG_GITLEAKS_CONFIG"))
                    if context is not None and context.is_relative_to(project):
                        raise ValueError("Trusted context must not come from target checkout")
                    if rules.is_relative_to(project) or config.is_relative_to(project):
                        raise ValueError("Scanner rules must not come from target checkout")
                    tools = Path(
                        _required(env, "OSG_TRUSTED_SCANNERS")
                        if env.get("OSG_TRUSTED_SCANNERS")
                        else ROOT / ".scanner-tools"
                    )
                    if tools.is_relative_to(project) or project.is_relative_to(tools):
                        raise ValueError("Trusted scanner tools must be outside the target")
                    args += [
                        "--authorised",
                        "--project",
                        str(project),
                        "--tools",
                        str(tools),
                        "--pins",
                        str(ROOT / "config/scanner-versions.json"),
                        "--semgrep-rules",
                        str(rules),
                        "--gitleaks-config",
                        str(config),
                        "--timeout",
                        timeout_text,
                    ]
                    if as_of:
                        args += ["--as-of", as_of]
                    if network == "true":
                        args.append("--allow-osv-network")
                        online_target = project
                else:
                    raise ValueError("Unsupported or unauthorised Jenkins mode")
                result = subprocess.run(
                    args,
                    cwd=working,
                    env=_cli_environment(env, working, online_target),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=4 * (int(timeout_text) + 30) + 60,
                    check=False,
                )
                decision, code, verified = verifier.verified_report(
                    reports, result.returncode, mode
                )
                if verified:
                    report = verifier._read_json(reports / "decision.json", 64 * 1024 * 1024)
                    state = report.get("scan_status")
                    evidence = state if state in ("SUCCESS", "PARTIAL", "FAILED") else "UNKNOWN"
                    print(f"OpenSecGate scanner evidence: {evidence}")
                    print(f"OpenSecGate evaluated findings: {len(report['findings'])}")
                    # Prefix and final directory are generated by tempfile; no input path is logged.
                    print(f"OpenSecGate verified reports retained locally: {reports}")
            finally:
                if not verified:
                    shutil.rmtree(report_root)
    except (OSError, ValueError, TypeError, KeyError, _ExecutionError, subprocess.SubprocessError):
        decision, code, verified = "BLOCK", 3, False
    print(f"OpenSecGate mode: {mode if mode in ('scan', 'evaluate') else 'invalid'}")
    kind = {0: "SUCCESS", 1: "UNSTABLE", 2: "FAILURE (policy)", 3: "FAILURE (operational)"}[code]
    print(f"OpenSecGate {decision} (exit {code}); Jenkins {kind}; reports verified: {verified}")
    return code


if __name__ == "__main__":
    sys.exit(run())
