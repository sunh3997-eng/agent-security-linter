"""
Rule: tool-abuse
Detects AI Agent tool definitions that call dangerous operations
(shell exec, file write, network requests) without permission checks or sandboxing.
"""

import ast

from aslint.rules.base import BaseRule, Finding, Severity


# Dangerous function calls by module.function or bare function name
_DANGEROUS_CALLS: dict[str, str] = {
    # Shell execution
    "os.system": "shell execution via os.system()",
    "os.popen": "shell execution via os.popen()",
    "subprocess.run": "subprocess execution",
    "subprocess.call": "subprocess execution",
    "subprocess.Popen": "subprocess execution via Popen",
    "subprocess.check_output": "subprocess execution via check_output",
    "subprocess.check_call": "subprocess execution via check_call",
    "eval": "arbitrary code execution via eval()",
    "exec": "arbitrary code execution via exec()",
    # File write operations
    "open": "file open (potentially write)",
    "shutil.rmtree": "destructive file operation via shutil.rmtree()",
    "shutil.copy": "file copy via shutil.copy()",
    "os.remove": "file deletion via os.remove()",
    "os.unlink": "file deletion via os.unlink()",
    "os.makedirs": "directory creation via os.makedirs()",
    "pathlib.Path.write_text": "file write via Path.write_text()",
    "pathlib.Path.write_bytes": "file write via Path.write_bytes()",
    # Network requests
    "requests.get": "HTTP GET via requests",
    "requests.post": "HTTP POST via requests",
    "requests.put": "HTTP PUT via requests",
    "requests.delete": "HTTP DELETE via requests",
    "requests.request": "HTTP request via requests",
    "urllib.request.urlopen": "network request via urllib",
    "httpx.get": "HTTP GET via httpx",
    "httpx.post": "HTTP POST via httpx",
    "aiohttp.ClientSession": "HTTP session via aiohttp",
    "socket.connect": "raw socket connection",
}

# Guard patterns: names/attributes suggesting permission or sandboxing check
_GUARD_NAMES = {
    "permission", "allowed", "authorized", "sandbox", "safe", "check",
    "validate", "verified", "approved", "guardrail", "guard", "permit",
    "whitelist", "allowlist", "is_safe", "can_execute", "has_permission",
}

# Decorator names that indicate a function is an agent tool
_TOOL_DECORATORS = {
    "tool", "Tool", "agent_tool", "function_tool", "langchain_tool",
    "crewai_tool", "skill", "action",
}


def _get_qualified_name(node: ast.expr) -> str:
    """Return dotted name for attribute chains like subprocess.run."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_get_qualified_name(node.value)}.{node.attr}"
    return ""


def _node_is_dangerous(node: ast.Call) -> tuple[bool, str]:
    """Return (is_dangerous, reason) for a Call node."""
    qname = _get_qualified_name(node.func)
    # Direct match
    if qname in _DANGEROUS_CALLS:
        return True, _DANGEROUS_CALLS[qname]
    # Partial suffix match (e.g. "run" matches "subprocess.run")
    for pattern, reason in _DANGEROUS_CALLS.items():
        if qname and qname == pattern.split(".")[-1]:
            # Only match bare names for truly unique dangerous ones
            if pattern.count(".") == 0:
                return True, reason
    # open() with write mode
    if qname == "open" and node.args:
        if len(node.args) >= 2:
            mode_arg = node.args[1]
            if isinstance(mode_arg, ast.Constant) and isinstance(mode_arg.value, str):
                if any(m in mode_arg.value for m in ("w", "a", "x")):
                    return True, "file write via open(mode='w'/'a'/'x')"
        for kw in node.keywords:
            if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
                if any(m in str(kw.value.value) for m in ("w", "a", "x")):
                    return True, "file write via open(mode='w'/'a'/'x')"
    return False, ""


def _has_guard_in_function(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return True if the function body contains an obvious permission/guard check."""
    for node in ast.walk(func_node):
        if isinstance(node, ast.Name) and node.id.lower() in _GUARD_NAMES:
            return True
        if isinstance(node, ast.Attribute) and node.attr.lower() in _GUARD_NAMES:
            return True
        # Check for raise statements (guard that raises on disallowed)
        if isinstance(node, ast.Raise):
            return True
        # Check if/assert that uses a guard-named variable
        if isinstance(node, ast.Assert):
            for child in ast.walk(node.test):
                if isinstance(child, ast.Name) and child.id.lower() in _GUARD_NAMES:
                    return True
    return False


def _is_tool_function(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    """Return True if the function is decorated as an agent tool."""
    for decorator in func_node.decorator_list:
        dname = _get_qualified_name(decorator)
        # Handle @tool, @tool(...), @some.tool
        base = dname.split(".")[-1]
        if base in _TOOL_DECORATORS:
            return True
    # Also match by naming convention: functions named run_tool, execute_*, *_tool
    fname = func_node.name.lower()
    if fname.endswith("_tool") or fname.startswith("tool_") or "execute" in fname:
        return True
    return False


class _ToolAbuseVisitor(ast.NodeVisitor):
    def __init__(self, source_lines: list[str]) -> None:
        self.source_lines = source_lines
        self.findings: list[Finding] = []
        self._current_func: ast.FunctionDef | ast.AsyncFunctionDef | None = None
        self._in_tool: bool = False
        self._current_has_guard: bool = False

    def _make_finding(self, lineno: int, col: int, reason: str) -> Finding:
        snippet = self.source_lines[lineno - 1].rstrip() if lineno <= len(self.source_lines) else ""
        return Finding(
            rule_id=ToolAbuseRule.rule_id,
            severity=Severity.HIGH,
            message=f"Tool abuse: {reason} in agent tool without permission check",
            line=lineno,
            col=col,
            snippet=snippet,
        )

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        prev_func = self._current_func
        prev_in_tool = self._in_tool
        prev_has_guard = self._current_has_guard

        self._current_func = node
        self._in_tool = _is_tool_function(node)
        self._current_has_guard = _has_guard_in_function(node)

        self.generic_visit(node)

        self._current_func = prev_func
        self._in_tool = prev_in_tool
        self._current_has_guard = prev_has_guard

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Call(self, node: ast.Call) -> None:
        if self._in_tool and not self._current_has_guard:
            is_dangerous, reason = _node_is_dangerous(node)
            if is_dangerous:
                self.findings.append(self._make_finding(node.lineno, node.col_offset, reason))
        self.generic_visit(node)


class ToolAbuseRule(BaseRule):
    rule_id = "tool-abuse"
    description = "Detects dangerous operations in agent tools without permission checks"

    def analyze(self, tree: ast.AST, source: str) -> list[Finding]:
        lines = source.splitlines()
        visitor = _ToolAbuseVisitor(lines)
        visitor.visit(tree)
        return visitor.findings
