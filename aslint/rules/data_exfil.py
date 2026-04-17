"""
Rule: data-exfil
Detects patterns where sensitive data (API keys, user PII, DB results)
flows into external API calls, webhooks, or agent responses without filtering.
"""

import ast

from aslint.rules.base import BaseRule, Finding, Severity


# Variable names that suggest sensitive data
_SENSITIVE_NAMES = {
    "api_key", "apikey", "secret", "password", "passwd", "token",
    "access_token", "auth_token", "bearer", "credential", "credentials",
    "private_key", "secret_key", "db_result", "database_result", "sql_result",
    "query_result", "user_data", "personal_data", "pii", "ssn", "credit_card",
    "card_number", "account_number", "private", "confidential", "sensitive",
    "env", "config", "settings", "os.environ", "getenv",
}

# Environment/config access patterns (attribute or subscript)
_ENV_PATTERNS = {
    "environ", "getenv", "os.environ",
}

# External call patterns: outbound HTTP, webhooks, external storage
_EXFIL_CALL_PATTERNS: dict[str, str] = {
    "requests.post": "outbound HTTP POST",
    "requests.get": "outbound HTTP GET",
    "requests.put": "outbound HTTP PUT",
    "requests.patch": "outbound HTTP PATCH",
    "requests.request": "outbound HTTP request",
    "httpx.post": "outbound HTTP POST via httpx",
    "httpx.get": "outbound HTTP GET via httpx",
    "aiohttp.ClientSession.post": "outbound HTTP POST via aiohttp",
    "urllib.request.urlopen": "outbound request via urllib",
    "boto3.client.put_object": "S3 upload via boto3",
    "send_message": "outbound message send",
    "webhook": "webhook call",
    "slack_client.chat_postMessage": "Slack message",
    "smtplib.SMTP.sendmail": "email send",
}

# Filtering/redaction indicators
_FILTER_NAMES = {
    "redact", "sanitize", "filter", "mask", "anonymize", "scrub",
    "censor", "obfuscate", "encrypt", "hash", "truncate", "strip_sensitive",
    "remove_pii", "clean",
}


def _get_qualified_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_get_qualified_name(node.value)}.{node.attr}"
    return ""


def _is_sensitive_node(node: ast.expr) -> tuple[bool, str]:
    """Return (is_sensitive, label) if node looks like sensitive data."""
    qname = _get_qualified_name(node).lower()

    for name in _SENSITIVE_NAMES:
        if name in qname:
            return True, qname

    # os.environ["KEY"] or os.getenv("KEY")
    if isinstance(node, ast.Subscript):
        val_name = _get_qualified_name(node.value).lower()
        if "environ" in val_name:
            return True, f"env var ({_get_qualified_name(node.value)})"

    if isinstance(node, ast.Call):
        func_name = _get_qualified_name(node.func).lower()
        if "getenv" in func_name or "environ.get" in func_name:
            return True, f"env var ({_get_qualified_name(node.func)})"

    return False, ""


def _collect_sensitive_args(call_node: ast.Call) -> list[tuple[ast.expr, str]]:
    """Return list of (node, label) for sensitive arguments in a call."""
    hits = []
    for arg in call_node.args:
        for child in ast.walk(arg):
            is_s, label = _is_sensitive_node(child)
            if is_s:
                hits.append((child, label))
                break
    for kw in call_node.keywords:
        for child in ast.walk(kw.value):
            is_s, label = _is_sensitive_node(child)
            if is_s:
                hits.append((child, label))
                break
    return hits


def _is_exfil_call(node: ast.Call) -> tuple[bool, str]:
    """Return (is_exfil, reason) for a call node."""
    qname = _get_qualified_name(node.func)
    qname_lower = qname.lower()

    for pattern, reason in _EXFIL_CALL_PATTERNS.items():
        if pattern.lower() in qname_lower or qname_lower.endswith(pattern.split(".")[-1].lower()):
            return True, reason

    # Generic: any call with "webhook", "notify", "upload", "send" in the name
    for keyword in ("webhook", "notify", "upload", "send_data", "emit", "publish"):
        if keyword in qname_lower:
            return True, f"potential data exfiltration call ({qname})"

    return False, ""


def _scope_has_filter(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return True if the function applies any filtering/redaction."""
    for node in ast.walk(func_node):
        if isinstance(node, ast.Name) and node.id.lower() in _FILTER_NAMES:
            return True
        if isinstance(node, ast.Attribute) and node.attr.lower() in _FILTER_NAMES:
            return True
        if isinstance(node, ast.Call):
            fname = _get_qualified_name(node.func).lower()
            for filt in _FILTER_NAMES:
                if filt in fname:
                    return True
    return False


class _DataExfilVisitor(ast.NodeVisitor):
    def __init__(self, source_lines: list[str]) -> None:
        self.source_lines = source_lines
        self.findings: list[Finding] = []
        self._current_func: ast.FunctionDef | ast.AsyncFunctionDef | None = None
        self._func_has_filter: bool = False

    def _make_finding(self, lineno: int, col: int, sensitive_label: str, exfil_reason: str) -> Finding:
        snippet = self.source_lines[lineno - 1].rstrip() if lineno <= len(self.source_lines) else ""
        return Finding(
            rule_id=DataExfilRule.rule_id,
            severity=Severity.CRITICAL,
            message=(
                f"Data exfiltration: sensitive data `{sensitive_label}` flows into "
                f"{exfil_reason} without filtering/redaction"
            ),
            line=lineno,
            col=col,
            snippet=snippet,
        )

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        prev_func = self._current_func
        prev_filter = self._func_has_filter
        self._current_func = node
        self._func_has_filter = _scope_has_filter(node)
        self.generic_visit(node)
        self._current_func = prev_func
        self._func_has_filter = prev_filter

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Call(self, node: ast.Call) -> None:
        if not self._func_has_filter:
            is_exfil, exfil_reason = _is_exfil_call(node)
            if is_exfil:
                sensitive_args = _collect_sensitive_args(node)
                for sensitive_node, label in sensitive_args:
                    self.findings.append(
                        self._make_finding(node.lineno, node.col_offset, label, exfil_reason)
                    )
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        # Catch: payload = {"key": api_key}; requests.post(url, json=payload)
        # We handle this at the call site via walk; generic_visit covers it
        self.generic_visit(node)


class DataExfilRule(BaseRule):
    rule_id = "data-exfil"
    description = "Detects sensitive data flowing into external calls without filtering"

    def analyze(self, tree: ast.AST, source: str) -> list[Finding]:
        lines = source.splitlines()
        visitor = _DataExfilVisitor(lines)
        visitor.visit(tree)
        return visitor.findings
