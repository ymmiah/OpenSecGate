"""Bounded static workflow locations, without retaining raw YAML text.

Native zizmor concrete locations use one-based UTF-8 byte columns after
normalisation. Token permissions are declarations, not deployed rights.
"""

from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

from ._bounded_io import read_bounded_bytes
from .models import Category, Finding, Scanner
from .workflow_context import (
    _COMMIT,
    _DIGEST,
    _GITHUB_USE,
    _MAX_BYTES,
    _is_unpinned,
    _WorkflowLoader,
)

# Unknown permission names/values are inconclusive rather than treating a typo
# as proof of the actual rights granted to a token.
_SCOPES = frozenset({
    "actions", "attestations", "checks", "contents", "deployments",
    "discussions", "id-token", "issues", "models", "packages", "pages",
    "pull-requests", "security-events", "statuses",
})
_MODES = frozenset({"UNKNOWN", "WRITE_ALL", "READ_ALL", "EXPLICIT"})
_LOCATION_SCOPES = frozenset({"WORKFLOW", "JOB", "STEP"})
_PERMISSION_SOURCES = frozenset({"UNDECLARED", "WORKFLOW", "JOB"})
_REFERENCE_KINDS = frozenset({"NONE", "STEP_ACTION", "REUSABLE_WORKFLOW"})
_ASSOCIATIONS = frozenset({"NONE", "DIRECT", "ENCLOSING_STEP", "ENCLOSING_JOB"})
_PIN_STATES = frozenset({"NONE", "UNKNOWN", "LOCAL", "MUTABLE", "COMMIT_SHA", "DIGEST"})


@dataclass(frozen=True, slots=True)
class WorkflowLocation:
    """Structural evidence, not a vulnerability verdict or quoted source."""

    finding_id: str
    scope: str
    job_line: int | None = None
    step_index: int | None = None
    step_line: int | None = None
    permission_source: str = "UNDECLARED"
    permission_line: int | None = None
    permission_mode: str = "UNKNOWN"
    write_scopes: tuple[str, ...] = ()
    reference_kind: str = "NONE"
    reference_association: str = "NONE"
    uses_line: int | None = None
    uses_column: int | None = None
    pin_state: str = "NONE"

    def to_dict(self):
        return asdict(self)


def _mapping(node):
    if not isinstance(node, yaml.MappingNode):
        return {}
    return {key.value: (key, value) for key, value in node.value}


def _last_mark(node):
    """Exclude trailing comments/whitespace in block mapping/sequence ranges."""
    if isinstance(node, yaml.MappingNode) and not node.flow_style and node.value:
        return _last_mark(node.value[-1][-1])
    if isinstance(node, yaml.SequenceNode) and not node.flow_style and node.value:
        return _last_mark(node.value[-1])
    return node.end_mark


def _point(mark, lines):
    if mark.line == len(lines) and mark.column == 0:
        return mark.line + 1, 1
    if mark.line >= len(lines) or mark.column > len(lines[mark.line]):
        raise ValueError("Unsupported YAML source coordinates")
    return mark.line + 1, len(lines[mark.line][:mark.column].encode("utf-8")) + 1


def _span(first, last, lines):
    return _point(first.start_mark, lines), _point(_last_mark(last), lines)


def _contains(span, start, end):
    # Scanner end is exclusive; a point at a declaration's exclusive end
    # cannot establish a match with that declaration.
    return span[0] <= start < span[1] and start <= end <= span[1]


def _finding_span(finding, lines):
    start = finding.line_number, finding.column_number
    end = finding.metadata.get("end_line"), finding.metadata.get("end_column")
    if any(type(x) is not int or x < 1 for x in start + end):
        return None
    if end < start:
        return None
    for line, column in (start, end):
        if line > len(lines) or column > len(lines[line - 1].encode("utf-8")) + 1:
            return None
        # UTF-8 scanner columns must land on actual character boundaries.
        try:
            lines[line - 1].encode("utf-8")[:column - 1].decode("utf-8")
        except UnicodeDecodeError:
            return None
    return start, end


def _permission_evidence(root, job=None):
    # A job declaration overrides the root declaration in its entirety. Absent
    # both, repository/org/default token rights are not determined from YAML.
    source = "JOB" if job and "permissions" in job else "WORKFLOW"
    item = (job if source == "JOB" else root).get("permissions")
    if item is None:
        return "UNDECLARED", None, "UNKNOWN", ()
    key, node = item
    line = key.start_mark.line + 1
    if isinstance(node, yaml.ScalarNode):
        mode = {"write-all": "WRITE_ALL", "read-all": "READ_ALL"}.get(node.value, "UNKNOWN")
        return source, line, mode, ()
    if not isinstance(node, yaml.MappingNode):
        return source, line, "UNKNOWN", ()
    writes = []
    for name, value in node.value:
        if (name.value not in _SCOPES or not isinstance(value, yaml.ScalarNode)
                or value.value not in {"read", "write", "none"}
                or (name.value == "id-token" and value.value == "read")
                or (name.value == "models" and value.value == "write")):
            return source, line, "UNKNOWN", ()
        if value.value == "write":
            writes.append(name.value)
    return source, line, "EXPLICIT", tuple(sorted(writes))


def _pin_state(value, kind):
    """Classify only supported single-line uses declarations, not arbitrary text."""
    if not value or ("$" + "{{") in value or any(c.isspace() for c in value):
        return "UNKNOWN"
    if value.startswith("./"):
        if any(part in {"", ".", ".."} for part in value[2:].split("/")) or "@" in value:
            return "UNKNOWN"
        if kind == "REUSABLE_WORKFLOW" and not (
            value.startswith("./.github/workflows/") and value.endswith((".yml", ".yaml"))
            and value.count("/") == 3
        ):
            return "UNKNOWN"
        return "LOCAL"
    if value.startswith("docker://"):
        if kind != "STEP_ACTION":
            return "UNKNOWN"
        image, sep, digest = value[9:].partition("@")
        if not image or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                           "0123456789._-:/" for c in image):
            return "UNKNOWN"
        if sep:
            return "DIGEST" if _DIGEST.fullmatch(digest) else "UNKNOWN"
        return "MUTABLE"
    if not _GITHUB_USE.fullmatch(value):
        # Missing ref invalidates GitHub syntax; don't claim it resolves.
        return "UNKNOWN"
    name, ref = value.rsplit("@", 1)
    if any(part in {".", ".."} for part in name.split("/")):
        return "UNKNOWN"
    if kind == "REUSABLE_WORKFLOW" and not (
        len(name.split("/")) == 5
        and name.split("/")[2:4] == [".github", "workflows"]
        and name.endswith((".yml", ".yaml"))
    ):
        return "UNKNOWN"
    if _COMMIT.fullmatch(ref):
        return "COMMIT_SHA"
    return "MUTABLE" if _is_unpinned(value) is True else "UNKNOWN"


def _reference(mapping, kind, start, end, lines):
    item = mapping.get("uses")
    if item is None:
        return {}
    key, node = item
    # Incompatible/ambiguous job/step forms cannot establish a call.
    if (not isinstance(node, yaml.ScalarNode) or node.style in {"|", ">"}
            or node.start_mark.line != node.end_mark.line
            or "run" in mapping or (kind == "REUSABLE_WORKFLOW" and "steps" in mapping)):
        return {}
    line, column = _point(key.start_mark, lines)
    association = (
        "DIRECT" if _contains(_span(key, node, lines), start, end)
        else "ENCLOSING_STEP" if kind == "STEP_ACTION" else "ENCLOSING_JOB"
    )
    return {
        "reference_kind": kind, "reference_association": association,
        "uses_line": line, "uses_column": column, "pin_state": _pin_state(node.value, kind),
    }


def _supported(finding):
    return (finding.scanner == Scanner.ZIZMOR and finding.category == Category.WORKFLOW
            and finding.file_path and finding.file_path.startswith(".github/workflows/")
            and finding.file_path.count("/") == 2
            and finding.file_path.endswith((".yml", ".yaml")))


class WorkflowLocator:
    """Parsed bounded source, cached per unchanged native snapshot file.

    Internal syntax and text are never serialised into report evidence.
    """

    def __init__(self, lines, root):
        self._lines = lines
        self._root = root

    def locate(self, finding: Finding) -> WorkflowLocation | None:
        """Bind a native finding only to one exact structural region."""
        if not _supported(finding):
            return None
        try:
            return self._locate(finding)
        except (ValueError, TypeError, OverflowError, RecursionError):
            return None

    def _locate(self, finding):
        root, lines = self._root, self._lines
        location = _finding_span(finding, lines)
        if location is None:
            return None
        start, end = location
        jobs = _mapping(root.get("jobs", (None, None))[1])
        matches = [(key, node) for key, node in jobs.values()
                   if _contains(_span(key, node, lines), start, end)]
        if len(matches) != 1:
            # Only an actual non-jobs top-level declaration can establish root
            # scope. Cross-job findings or trailing comments stay unscoped.
            root_matches = [(key, node) for name, (key, node) in root.items()
                            if name != "jobs" and _contains(_span(key, node, lines), start, end)]
            if len(root_matches) != 1 or matches:
                return None
            source, permission_line, mode, scopes = _permission_evidence(root)
            return WorkflowLocation(finding.finding_id, scope="WORKFLOW",
                                    permission_source=source, permission_line=permission_line,
                                    permission_mode=mode, write_scopes=scopes)
        key, node = matches[0]
        job = _mapping(node)
        if not job:
            return None
        source, permission_line, mode, scopes = _permission_evidence(root, job)
        fields = {
            "scope": "JOB", "job_line": key.start_mark.line + 1,
            "permission_source": source, "permission_line": permission_line,
            "permission_mode": mode, "write_scopes": scopes,
        }
        if "steps" in job and "uses" not in job:
            steps = job["steps"][1]
            if isinstance(steps, yaml.SequenceNode):
                matches = [(index, step) for index, step in enumerate(steps.value, 1)
                           if _contains(_span(step, step, lines), start, end)]
                if len(matches) == 1:
                    index, step = matches[0]
                    mapping = _mapping(step)
                    if mapping:
                        fields.update(scope="STEP", step_index=index,
                                      step_line=step.start_mark.line + 1)
                        fields.update(_reference(mapping, "STEP_ACTION", start, end, lines))
        elif "uses" in job and "steps" not in job:
            fields.update(_reference(job, "REUSABLE_WORKFLOW", start, end, lines))
        return WorkflowLocation(finding.finding_id, **fields)


def read_workflow_locator(path: str | Path) -> WorkflowLocator | None:
    """Prepare one strict parse of a bounded snapshot YAML, without executing it."""
    try:
        payload = read_bounded_bytes(path, _MAX_BYTES)
        if len(payload) > _MAX_BYTES:
            return None
        text = payload.decode("utf-8")
        # Avoid source coordinate ambiguities between YAML and tree-sitter.
        if (text.startswith("\ufeff") or "\r" in text.replace("\r\n", "")
                or any(c in text for c in ("\u0085", "\u2028", "\u2029"))):
            return None
        lines = text.split("\n")
        if not isinstance(yaml.load(text, Loader=_WorkflowLoader), dict):
            return None
        root = _mapping(yaml.compose(text, Loader=_WorkflowLoader))
        return WorkflowLocator(lines, root) if root else None
    except (OSError, ValueError, TypeError, OverflowError, yaml.YAMLError, RecursionError):
        return None


def workflow_location(path: str | Path, finding: Finding) -> WorkflowLocation | None:
    """Convenience for one native finding; cache the locator for repeated calls.

    None means unsupported/ambiguous evidence, never a safe workflow verdict.
    """
    if not _supported(finding):
        return None
    locator = read_workflow_locator(path)
    return locator.locate(finding) if locator is not None else None


def validate_workflow_location(fact: WorkflowLocation, finding: Finding) -> None:
    """Reject unpaired/inconsistent report structures, not verify provenance."""
    if (type(fact) is not WorkflowLocation or fact.finding_id != finding.finding_id
            or finding.scanner != Scanner.ZIZMOR or finding.category != Category.WORKFLOW
            or finding.line_number is None):
        raise ValueError("Unpaired workflow location")
    if (fact.scope not in _LOCATION_SCOPES
            or fact.permission_source not in _PERMISSION_SOURCES
            or fact.permission_mode not in _MODES
            or fact.reference_kind not in _REFERENCE_KINDS
            or fact.reference_association not in _ASSOCIATIONS
            or fact.pin_state not in _PIN_STATES):
        raise ValueError("Invalid workflow location state")
    numbers = (fact.job_line, fact.step_index, fact.step_line, fact.permission_line,
               fact.uses_line, fact.uses_column)
    if any(n is not None and (type(n) is not int or n < 1) for n in numbers):
        raise ValueError("Invalid workflow location coordinates")
    if ((fact.scope in {"JOB", "STEP"}) != (fact.job_line is not None)
            or (fact.scope == "STEP") != (fact.step_line is not None and fact.step_index is not None)
            or (fact.step_line is None) != (fact.step_index is None)
            or (fact.job_line is not None and fact.job_line > finding.line_number)
            or (fact.step_line is not None and not fact.job_line <= fact.step_line <= finding.line_number)):
        raise ValueError("Inconsistent workflow scope")
    if ((fact.permission_source == "UNDECLARED") != (fact.permission_line is None)
            or (fact.permission_source == "UNDECLARED" and fact.permission_mode != "UNKNOWN")
            or (fact.permission_source == "JOB" and fact.job_line is None)):
        raise ValueError("Inconsistent workflow permission source")
    if (type(fact.write_scopes) is not tuple
            or any(type(name) is not str or name not in _SCOPES for name in fact.write_scopes)
            or tuple(sorted(set(fact.write_scopes))) != fact.write_scopes
            or (fact.permission_mode != "EXPLICIT" and fact.write_scopes)):
        raise ValueError("Invalid workflow permission scopes")
    if fact.reference_kind == "NONE":
        if (fact.reference_association != "NONE" or fact.pin_state != "NONE"
                or fact.uses_line is not None or fact.uses_column is not None):
            raise ValueError("Inconsistent absent workflow reference")
    elif (fact.reference_association == "NONE" or fact.pin_state == "NONE"
            or fact.uses_line is None or fact.uses_column is None
            or (fact.reference_kind == "STEP_ACTION" and fact.scope != "STEP")
            or (fact.reference_kind == "REUSABLE_WORKFLOW" and fact.scope != "JOB")
            or (fact.reference_association == "ENCLOSING_STEP" and fact.scope != "STEP")
            or (fact.reference_association == "ENCLOSING_JOB" and fact.scope != "JOB")
            or (fact.reference_association == "DIRECT" and fact.uses_line != finding.line_number)
            or (fact.uses_line < (fact.step_line or fact.job_line or 1))):
        raise ValueError("Inconsistent workflow reference")
