"""Bounded syntax-only context for Semgrep findings on an unchanged snapshot.

Never exports source text or arbitrary identifiers. Python is the only
language handled; the parser does not execute, import, or resolve project code.
"""

import ast
from dataclasses import asdict, dataclass
from enum import StrEnum

from .models import Finding, Scanner

_MAX_BYTES = 1_000_000
_MAX_NODES = 50_000
_MAX_DEPTH = 200


class SourceContextStatus(StrEnum):
    VERIFIED_SYNTAX = "VERIFIED_SYNTAX"
    UNSUPPORTED_LANGUAGE = "UNSUPPORTED_LANGUAGE"
    NO_LOCATION = "NO_LOCATION"
    INVALID_LOCATION = "INVALID_LOCATION"
    PARSE_FAILED = "PARSE_FAILED"
    RESOURCE_LIMIT = "RESOURCE_LIMIT"
    AMBIGUOUS_SCOPE = "AMBIGUOUS_SCOPE"


class ScopeKind(StrEnum):
    MODULE = "MODULE"
    FUNCTION_BODY = "FUNCTION_BODY"
    ASYNC_FUNCTION_BODY = "ASYNC_FUNCTION_BODY"
    CLASS_BODY = "CLASS_BODY"


class StatementKind(StrEnum):
    ASSIGNMENT = "ASSIGNMENT"
    CALL_EXPRESSION = "CALL_EXPRESSION"
    EXPRESSION = "EXPRESSION"
    RETURN = "RETURN"
    RAISE = "RAISE"
    IMPORT = "IMPORT"
    CONTROL_FLOW = "CONTROL_FLOW"
    DEFINITION = "DEFINITION"
    OTHER_STATEMENT = "OTHER_STATEMENT"


@dataclass(frozen=True, slots=True)
class SourceContext:
    finding_id: str
    status: SourceContextStatus
    scope_kind: ScopeKind | None = None
    scope_start_line: int | None = None
    scope_end_line: int | None = None
    statement_kind: StatementKind | None = None
    statement_start_line: int | None = None
    statement_end_line: int | None = None

    def to_dict(self):
        return asdict(self)


_SCOPE_TYPES = {
    ast.FunctionDef: ScopeKind.FUNCTION_BODY,
    ast.AsyncFunctionDef: ScopeKind.ASYNC_FUNCTION_BODY,
    ast.ClassDef: ScopeKind.CLASS_BODY,
}


def _start(node):
    # Decorators belong to declaration evaluation, rather than a function body.
    return min(
        (node.lineno, *(item.lineno for item in getattr(node, "decorator_list", ())))
    )


def _span(node):
    return _start(node), node.end_lineno


def _contains(span, start, end):
    return span[0] <= start <= end <= span[1]


def _intersects(span, start, end):
    return span[0] <= end and start <= span[1]


def _kind(node):
    if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
        return StatementKind.ASSIGNMENT
    if isinstance(node, ast.Expr):
        return (
            StatementKind.CALL_EXPRESSION
            if isinstance(node.value, ast.Call)
            else StatementKind.EXPRESSION
        )
    if isinstance(node, ast.Return):
        return StatementKind.RETURN
    if isinstance(node, ast.Raise):
        return StatementKind.RAISE
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return StatementKind.IMPORT
    if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try,
                         ast.TryStar, ast.With, ast.AsyncWith, ast.Match)):
        return StatementKind.CONTROL_FLOW
    if type(node) in _SCOPE_TYPES:
        return StatementKind.DEFINITION
    return StatementKind.OTHER_STATEMENT


def _nodes(tree):
    # An explicit bounded traversal avoids ast.walk on arbitrarily deep trees.
    stack = [(tree, 0)]
    count = 0
    while stack:
        node, depth = stack.pop()
        count += 1
        if count > _MAX_NODES or depth > _MAX_DEPTH:
            raise OverflowError
        yield node
        stack.extend((child, depth + 1) for child in ast.iter_child_nodes(node))


def observe_source_context(finding: Finding, content: bytes) -> SourceContext:
    """Return only verified line-local syntax; columns are intentionally unused.

    Call on bytes from the existing scanner snapshot, after normalised path
    validation. Do not read a live source tree or use saved reports here.
    """
    if finding.scanner != Scanner.SEMGREP:
        raise ValueError("Expected Semgrep finding")
    def unknown(status):
        return SourceContext(finding.finding_id, status)

    if finding.file_path is None or finding.line_number is None:
        return unknown(SourceContextStatus.NO_LOCATION)
    if not finding.file_path.endswith(".py"):
        return unknown(SourceContextStatus.UNSUPPORTED_LANGUAGE)
    if not isinstance(content, bytes):
        raise TypeError("Expected snapshot bytes")
    if len(content) > _MAX_BYTES:
        return unknown(SourceContextStatus.RESOURCE_LIMIT)
    # Conservative: parse only UTF-8/LF or CRLF so AST and scanner line
    # numbering have the same physical-line interpretation.
    try:
        source = content.decode("utf-8-sig")
    except UnicodeError:
        return unknown(SourceContextStatus.PARSE_FAILED)
    if "\r" in source.replace("\r\n", ""):
        return unknown(SourceContextStatus.PARSE_FAILED)
    lines = source.count("\n") + int(bool(source) and not source.endswith("\n"))
    start = finding.line_number
    end = finding.metadata.get("end_line", start)
    if not 1 <= start <= end <= lines:
        # Scanner's exclusive EOF sentinel is not a parsed statement line.
        return unknown(SourceContextStatus.INVALID_LOCATION)
    try:
        nodes = list(_nodes(ast.parse(source, mode="exec")))
    except (SyntaxError, ValueError):
        return unknown(SourceContextStatus.PARSE_FAILED)
    except (RecursionError, OverflowError, MemoryError):
        return unknown(SourceContextStatus.RESOURCE_LIMIT)

    scopes = [(ScopeKind.MODULE, (1, lines))]
    for node in nodes:
        if type(node) not in _SCOPE_TYPES:
            continue
        body_first = _start(node.body[0])
        # On a same-line definition, the header and body share a physical
        # line, and without reliable columns we cannot distinguish them.
        if body_first == node.lineno and start <= body_first <= end:
            return unknown(SourceContextStatus.AMBIGUOUS_SCOPE)
        body_span = (body_first, node.end_lineno)
        if _contains(body_span, start, end):
            scopes.append((_SCOPE_TYPES[type(node)], body_span))
        elif _intersects(body_span, start, end):
            # A multi-line match straddles a scope boundary.
            return unknown(SourceContextStatus.AMBIGUOUS_SCOPE)

    # The innermost scope has the shortest line span. Equal-width nested
    # scopes are ambiguous in a line-only representation.
    non_module = scopes[1:]
    if non_module:
        non_module.sort(key=lambda row: row[1][1] - row[1][0])
        scope_kind, scope_span = non_module[0]
        if len(non_module) > 1 and non_module[1][1] == scope_span:
            return unknown(SourceContextStatus.AMBIGUOUS_SCOPE)
    else:
        scope_kind, scope_span = scopes[0]

    statements = []
    for node in nodes:
        if not isinstance(node, ast.stmt):
            continue
        span = _span(node)
        if _contains(scope_span, *span) and _contains(span, start, end):
            statements.append((_kind(node), span))
    statements.sort(key=lambda row: row[1][1] - row[1][0])
    # If multiple statements share the smallest line range (e.g. x(); y()),
    # no single statement can be identified using just scanner line numbers.
    statement = statements[0] if statements else (None, (None, None))
    if len(statements) > 1 and statements[0][1] == statements[1][1]:
        statement = (None, (None, None))
    return SourceContext(
        finding.finding_id, SourceContextStatus.VERIFIED_SYNTAX,
        scope_kind, *scope_span, statement[0], *statement[1],
    )


def validate_source_context(context: SourceContext, finding: Finding):
    """Validate report linkage and declared bounds, not the original AST."""
    if (
        type(context) is not SourceContext
        or context.finding_id != finding.finding_id
        or finding.scanner != Scanner.SEMGREP
        or not isinstance(context.status, SourceContextStatus)
    ):
        raise ValueError("Invalid Semgrep source context")
    scope = (context.scope_start_line, context.scope_end_line)
    statement = (context.statement_start_line, context.statement_end_line)
    if context.status != SourceContextStatus.VERIFIED_SYNTAX:
        if any(x is not None for x in (context.scope_kind, *scope,
                                      context.statement_kind, *statement)):
            raise ValueError("Unknown context cannot contain source facts")
        return
    if (
        finding.file_path is None or not finding.file_path.endswith(".py")
        or finding.line_number is None
        or not isinstance(context.scope_kind, ScopeKind)
        or any(type(x) is not int or x < 1 for x in scope)
        or not _contains(scope, finding.line_number,
                         finding.metadata.get("end_line", finding.line_number))
    ):
        raise ValueError("Invalid source scope")
    if context.scope_kind == ScopeKind.MODULE and scope[0] != 1:
        raise ValueError("Invalid module scope")
    if context.statement_kind is None:
        if statement != (None, None):
            raise ValueError("Statement range without kind")
        return
    if (
        not isinstance(context.statement_kind, StatementKind)
        or any(type(x) is not int or x < 1 for x in statement)
        or not _contains(scope, *statement)
        or not _contains(statement, finding.line_number,
                         finding.metadata.get("end_line", finding.line_number))
    ):
        raise ValueError("Invalid statement scope")


def describe_source_context(context: SourceContext):
    """Plain English constrained to fixed labels, numeric lines and caveats."""
    if context.status != SourceContextStatus.VERIFIED_SYNTAX:
        reason = {
            SourceContextStatus.UNSUPPORTED_LANGUAGE: "the source language is unsupported",
            SourceContextStatus.NO_LOCATION: "the scanner gave no precise line",
            SourceContextStatus.INVALID_LOCATION: "the reported range is outside parsed lines",
            SourceContextStatus.PARSE_FAILED: "the source could not be parsed safely",
            SourceContextStatus.RESOURCE_LIMIT: "the source exceeds parser limits",
            SourceContextStatus.AMBIGUOUS_SCOPE: "the line range crosses or shares a scope",
        }[context.status]
        return f"Python syntax context is unknown because {reason}."
    kind = {
        ScopeKind.MODULE: "module",
        ScopeKind.FUNCTION_BODY: "function body",
        ScopeKind.ASYNC_FUNCTION_BODY: "asynchronous function body",
        ScopeKind.CLASS_BODY: "class body",
    }[context.scope_kind]
    result = (
        f"The reported lines fall within a Python {kind} "
        f"(lines {context.scope_start_line}–{context.scope_end_line})."
    )
    if context.statement_kind is not None:
        label = context.statement_kind.value.lower().replace("_", " ")
        result += (
            f" The smallest unambiguous enclosing statement is a {label} "
            f"(lines {context.statement_start_line}–{context.statement_end_line})."
        )
    else:
        result += " A single statement could not be identified from the reported lines."
    return result + " This is static syntax evidence, not proof of execution or exploitability."
