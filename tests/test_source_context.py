import pytest

from opensecgate.models import Category, Finding, Scanner, Severity
from opensecgate.source_context import (
    ScopeKind,
    SourceContext,
    SourceContextStatus,
    StatementKind,
    describe_source_context,
    observe_source_context,
    validate_source_context,
)


def finding(start=3, end=None, path="sample.py", scanner=Scanner.SEMGREP):
    category = Category.CODE if scanner == Scanner.SEMGREP else Category.WORKFLOW
    return Finding(
        scanner, "test.rule", category, Severity.HIGH, "Synthetic finding",
        path, start, metadata={} if end is None else {"end_line": end},
    )


def check(source, start=3, end=None, **kwargs):
    match = finding(start, end, **kwargs)
    fact = observe_source_context(match, source.encode("utf-8"))
    validate_source_context(fact, match)
    return fact


def test_nested_function_reports_innermost_body_without_source_text():
    fact = check(
        "def outer():\n    def secret_function_name():\n"
        "        token = 'PRIVATE_MATERIAL'\n        return token\n    return 1\n",
        3,
    )
    assert fact.scope_kind == ScopeKind.FUNCTION_BODY
    assert (fact.scope_start_line, fact.scope_end_line) == (3, 4)
    assert fact.statement_kind == StatementKind.ASSIGNMENT
    report = describe_source_context(fact)
    assert "lines 3–4" in report
    assert "execution or exploitability" in report
    assert "PRIVATE_MATERIAL" not in str(fact.to_dict()) + report
    assert "secret_function_name" not in str(fact.to_dict()) + report


@pytest.mark.parametrize("source,line,scope,kind", [
    ("class T:\n    value = 1\n", 2, ScopeKind.CLASS_BODY, StatementKind.ASSIGNMENT),
    ("async def f():\n    return 1\n", 2, ScopeKind.ASYNC_FUNCTION_BODY,
     StatementKind.RETURN),
    ("def f():\n    work()\n", 2, ScopeKind.FUNCTION_BODY,
     StatementKind.CALL_EXPRESSION),
    ("import os\n", 1, ScopeKind.MODULE, StatementKind.IMPORT),
    ("@deco()\ndef f():\n    pass\n", 1, ScopeKind.MODULE, StatementKind.DEFINITION),
    ("def f(\n    arg=work()):\n    pass\n", 2, ScopeKind.MODULE, StatementKind.DEFINITION),
    ("def f():\r\n    return 1\r\n", 2, ScopeKind.FUNCTION_BODY, StatementKind.RETURN),
    ("\ufeffdef f():\n    return 1\n", 2, ScopeKind.FUNCTION_BODY, StatementKind.RETURN),
    ("def f():\n    if False:\n        work()\n", 3, ScopeKind.FUNCTION_BODY,
     StatementKind.CALL_EXPRESSION),
])
def test_precise_lexical_scope(source, line, scope, kind):
    fact = check(source, line)
    assert fact.status == SourceContextStatus.VERIFIED_SYNTAX
    assert fact.scope_kind == scope
    assert fact.statement_kind == kind


def test_same_line_statements_do_not_guess_statement():
    fact = check("def f():\n    x(); y()\n", 2)
    assert fact.scope_kind == ScopeKind.FUNCTION_BODY
    assert fact.statement_kind is None
    assert "could not be identified" in describe_source_context(fact)


@pytest.mark.parametrize("source,start,end,status", [
    ("def f(): return 1\n", 1, 1, SourceContextStatus.AMBIGUOUS_SCOPE),
    ("def f():\n    return 1\n", 1, 2, SourceContextStatus.AMBIGUOUS_SCOPE),
    ("def f():\n    return 1\n", 2, 3, SourceContextStatus.INVALID_LOCATION),
    ("def f():\n", 1, 1, SourceContextStatus.PARSE_FAILED),
    ("a = 1\rb = 2\r", 1, 1, SourceContextStatus.PARSE_FAILED),
])
def test_uncertain_bounds_or_syntax_remain_unknown(source, start, end, status):
    fact = check(source, start, end)
    assert fact.status == status
    assert fact.scope_kind is None
    assert fact.statement_kind is None


def test_non_python_and_no_location_are_unknown():
    assert check("foo()", 1, path="x.js").status == SourceContextStatus.UNSUPPORTED_LANGUAGE
    assert check("foo()", None, path=None).status == SourceContextStatus.NO_LOCATION


def test_reject_other_scanner():
    with pytest.raises(ValueError):
        observe_source_context(finding(scanner=Scanner.ZIZMOR), b"foo()")


def test_large_input_and_invalid_utf8_fail_closed():
    match = finding(1)
    assert observe_source_context(match, b"x" * 1_000_001).status == (
        SourceContextStatus.RESOURCE_LIMIT
    )
    assert observe_source_context(match, b"\xff").status == SourceContextStatus.PARSE_FAILED


@pytest.mark.parametrize("fact", [
    SourceContext("wrong", SourceContextStatus.NO_LOCATION),
    SourceContext(finding().finding_id, SourceContextStatus.NO_LOCATION, ScopeKind.MODULE),
    SourceContext(finding().finding_id, SourceContextStatus.VERIFIED_SYNTAX,
                  ScopeKind.MODULE, 2, 3),
    SourceContext(finding().finding_id, SourceContextStatus.VERIFIED_SYNTAX,
                  ScopeKind.FUNCTION_BODY, 1, 2),
    SourceContext(finding().finding_id, SourceContextStatus.VERIFIED_SYNTAX,
                  ScopeKind.MODULE, 1, 3, StatementKind.RETURN, 2, 2),
])
def test_report_rejects_inconsistent_context(fact):
    with pytest.raises(ValueError):
        validate_source_context(fact, finding())
