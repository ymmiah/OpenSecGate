"""Read declared workflow context from explicitly paired local YAML files."""

import re
import stat
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

from .models import Category, Finding

_MAX_BYTES = 256 * 1024
_RISKY_EVENTS = frozenset({"pull_request_target", "workflow_run", "issue_comment"})
_GITHUB_USE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[^@\s]+")
_COMMIT = re.compile(r"[0-9a-fA-F]{40}")
_DIGEST = re.compile(r"sha256:[0-9a-fA-F]{64}")


class _WorkflowLoader(yaml.BaseLoader):
    """Keep GitHub's 'on' key literal and limit the supported YAML subset."""

    def compose_node(self, parent, index):
        event = self.peek_event()
        if getattr(event, "anchor", None) or getattr(event, "tag", None):
            raise ValueError("YAML anchors, aliases and explicit tags are unsupported")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key == "<<" or key in result:
                raise ValueError("Unsupported or duplicate YAML key")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


@dataclass(frozen=True, slots=True)
class WorkflowPrivilege:
    status: str
    write_permissions: bool | None = None
    risky_triggers: tuple[str, ...] | None = None
    unpinned_actions: bool | None = None


@dataclass(frozen=True, slots=True)
class WorkflowContext:
    finding_id: str
    privilege: WorkflowPrivilege

    def to_dict(self) -> dict:
        data = asdict(self.privilege)
        if data["risky_triggers"] is not None:
            data["risky_triggers"] = list(data["risky_triggers"])
        return {"finding_id": self.finding_id, **data}


def _observed(values):
    """Retain positive evidence when another declaration is unknown."""
    observed = set(values)
    if True in observed:
        return True
    return None if None in observed else False


def _writes(declaration):
    if declaration == "write-all":
        return True
    if declaration == "read-all":
        return False
    if isinstance(declaration, dict):
        return _observed(
            True if value == "write" else False if value in ("read", "none") else None
            for value in declaration.values()
        )
    return None


def _events(triggers):
    if isinstance(triggers, str):
        triggers = [triggers]
    elif isinstance(triggers, dict):
        triggers = list(triggers)
    if not isinstance(triggers, list) or not triggers:
        return None
    if any(not isinstance(event, str) or not re.fullmatch(r"[a-z_]+", event) for event in triggers):
        return None
    return tuple(sorted(set(triggers) & _RISKY_EVENTS))


def _is_unpinned(reference):
    if not isinstance(reference, str) or "${{" in reference:
        return None
    if reference.startswith("./"):
        return None if ".." in reference.split("/") else False
    if reference.startswith("docker://"):
        name, separator, digest = reference.removeprefix("docker://").partition("@")
        if not name or any(c.isspace() for c in reference):
            return None
        return not separator or not _DIGEST.fullmatch(digest)
    if _GITHUB_USE.fullmatch(reference):
        return not _COMMIT.fullmatch(reference.rsplit("@", 1)[1])
    # A repository reference with no ref is an unpinned declaration.
    if "@" not in reference and _GITHUB_USE.fullmatch(reference + "@placeholder"):
        return True
    return None


def _job_uses(job):
    if not isinstance(job, dict):
        yield None
        return
    if "uses" in job:
        yield _is_unpinned(job["uses"])
    if "steps" in job:
        if not isinstance(job["steps"], list):
            yield None
            return
        for step in job["steps"]:
            if not isinstance(step, dict):
                yield None
            elif "uses" in step:
                yield _is_unpinned(step["uses"])
    elif "uses" not in job:
        yield None


def inspect_workflow(path: str | Path) -> WorkflowPrivilege:
    """Inspect only the supplied YAML. No actions or workflows are fetched or executed."""
    try:
        path = Path(path)
        if not stat.S_ISREG(path.stat().st_mode):
            return WorkflowPrivilege("UNREADABLE")
        with path.open("rb") as stream:
            payload = stream.read(_MAX_BYTES + 1)
    except (OSError, ValueError, TypeError):
        return WorkflowPrivilege("UNREADABLE")
    if len(payload) > _MAX_BYTES:
        return WorkflowPrivilege("INVALID")
    try:
        document = yaml.load(payload, Loader=_WorkflowLoader)
    except (ValueError, yaml.YAMLError, RecursionError):
        return WorkflowPrivilege("INVALID")
    if not isinstance(document, dict):
        return WorkflowPrivilege("INVALID")
    jobs = document.get("jobs")
    root_permissions = document.get("permissions")
    root_writes = _writes(root_permissions)
    if isinstance(jobs, dict) and jobs:
        writes = _observed(
            [
                *([root_writes] if "permissions" in document else []),
                *(
                    _writes(job.get("permissions", root_permissions))
                    if isinstance(job, dict)
                    else None
                    for job in jobs.values()
                ),
            ]
        )
        pins = _observed(status for job in jobs.values() for status in _job_uses(job))
    else:
        writes = True if root_writes is True else None
        pins = None
    triggers = _events(document.get("on"))
    status = "PARTIAL" if None in (writes, triggers, pins) else "AVAILABLE"
    return WorkflowPrivilege(status, writes, triggers, pins)


def classify_workflow_privilege(
    findings: Iterable[Finding], *, workflow_files: Mapping[str, str | Path]
) -> tuple[WorkflowContext, ...]:
    """Pair normalised zizmor workflow findings with same-revision sources."""
    cache = {}
    result = []
    for finding in findings:
        if finding.category != Category.WORKFLOW:
            continue
        label = finding.file_path
        if label not in cache:
            direct_workflow = (
                label is not None
                and label.startswith(".github/workflows/")
                and label.count("/") == 2
                and label.endswith((".yaml", ".yml"))
            )
            if direct_workflow and label in workflow_files:
                cache[label] = inspect_workflow(workflow_files[label])
            else:
                cache[label] = WorkflowPrivilege("MISSING_SOURCE")
        result.append(WorkflowContext(finding.finding_id, cache[label]))
    return tuple(result)
