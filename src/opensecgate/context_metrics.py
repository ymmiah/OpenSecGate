"""Six-dimensional context completeness, not a risk score or scanner coverage."""

from collections import Counter

from .context import EvidenceState

DIMENSIONS = (
    "dependency_role", "dependency_scope", "source_import", "exploitation",
    "secret_location", "workflow_privilege",
)


def _combined(states):
    states = tuple(states)
    if states and all(state == EvidenceState.NOT_APPLICABLE for state in states):
        return "NOT_APPLICABLE"
    if states and all(state == EvidenceState.KNOWN for state in states):
        return "KNOWN"
    if any(state == EvidenceState.KNOWN for state in states):
        return "PARTIAL"
    return "UNKNOWN"


def dimensions(context):
    """Use validated context rows; do not treat unobserved signals as negative."""
    exploit = context.exploitation
    epss = tuple(row.epss_probability.state for row in exploit.cves)
    if not epss:
        epss = (exploit.epss_state,)
    workflow = context.workflow_privilege
    return {
        "dependency_role": context.dependency_role.state.value,
        "dependency_scope": context.dependency_scope.state.value,
        "source_import": context.source_import.state.value,
        "exploitation": _combined((exploit.kev_listed.state, *epss)),
        "secret_location": context.secret_location.state.value,
        "workflow_privilege": _combined((workflow.write_permissions.state,
                                        workflow.risky_triggers.state,
                                        workflow.unpinned_actions.state)),
    }


def context_coverage(contexts):
    counters = {key: Counter() for key in DIMENSIONS}
    for context in contexts:
        for key, state in dimensions(context).items():
            counters[key][state] += 1
    return {
        key: {state: counters[key][state] for state in
              ("KNOWN", "PARTIAL", "UNKNOWN", "NOT_APPLICABLE")}
        for key in DIMENSIONS
    }
