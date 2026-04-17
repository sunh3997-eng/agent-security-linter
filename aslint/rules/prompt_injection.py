"""
Rule: prompt-injection
Detects unsanitized user input concatenated directly into LLM prompts.
"""

import ast
from dataclasses import dataclass, field
from typing import Any

from aslint.rules.base import BaseRule, Finding, Severity


# Names that suggest a variable holds user-controlled data
_USER_INPUT_NAMES = {
    "user_input", "user_message", "user_query", "user_text", "user_prompt",
    "user_data", "user_content", "message", "query", "request", "user_request",
    "input", "raw_input", "human_message", "human_input", "chat_input",
    "user", "prompt_input", "user_question", "question", "text",
}

# Names that suggest a variable holds a prompt
_PROMPT_NAMES = {
    "prompt", "system_prompt", "user_prompt", "chat_prompt", "template",
    "prompt_template", "instruction", "system_message", "messages",
    "prompt_text", "llm_prompt", "agent_prompt", "query_prompt",
}

# Dangerous call patterns: methods/functions that send content to an LLM
_LLM_CALL_ATTRS = {
    "invoke", "run", "predict", "generate", "complete", "chat", "achat",
    "arun", "ainvoke", "call", "__call__", "create", "send_message",
}

_LLM_CALL_FUNCS = {
    "ChatOpenAI", "OpenAI", "Anthropic", "ChatAnthropic", "LLMChain",
    "ConversationalChain", "AgentExecutor", "create_react_agent",
}


def _is_user_input_node(node: ast.expr) -> bool:
    """Return True if the node looks like it originates from user input."""
    if isinstance(node, ast.Name) and node.id.lower() in _USER_INPUT_NAMES:
        return True
    if isinstance(node, ast.Attribute) and node.attr.lower() in _USER_INPUT_NAMES:
        return True
    if isinstance(node, ast.Subscript):
        # e.g. request["user_input"] or data["message"]
        if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
            if node.slice.value.lower() in _USER_INPUT_NAMES:
                return True
    return False


def _fstring_contains_user_input(node: ast.JoinedStr) -> list[ast.expr]:
    """Return list of FormattedValue nodes that reference user input."""
    hits = []
    for part in node.values:
        if isinstance(part, ast.FormattedValue):
            if _is_user_input_node(part.value):
                hits.append(part.value)
            # Walk deeper for attribute access chains like user.message
            for child in ast.walk(part.value):
                if _is_user_input_node(child) and child not in hits:
                    hits.append(child)
    return hits


def _binop_contains_user_input(node: ast.BinOp) -> bool:
    """Return True if a string concatenation (a + b) involves user input."""
    if not isinstance(node.op, ast.Add):
        return False
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id.lower() in _USER_INPUT_NAMES:
            return True
        if isinstance(child, ast.Attribute) and child.attr.lower() in _USER_INPUT_NAMES:
            return True
    return False


def _format_call_contains_user_input(node: ast.Call) -> bool:
    """Return True if .format() or % formatting includes user input."""
    # str.format(user_input=...)
    if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        for arg in node.args:
            if _is_user_input_node(arg):
                return True
        for kw in node.keywords:
            if _is_user_input_node(kw.value):
                return True
    return False


def _node_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_node_name(node.value)}.{node.attr}"
    return "<expr>"


class _PromptInjectionVisitor(ast.NodeVisitor):
    def __init__(self, source_lines: list[str]) -> None:
        self.source_lines = source_lines
        self.findings: list[Finding] = []

    def _make_finding(self, lineno: int, col: int, detail: str) -> Finding:
        snippet = self.source_lines[lineno - 1].rstrip() if lineno <= len(self.source_lines) else ""
        return Finding(
            rule_id=PromptInjectionRule.rule_id,
            severity=Severity.HIGH,
            message=f"Prompt injection: {detail}",
            line=lineno,
            col=col,
            snippet=snippet,
        )

    def _check_expr(self, node: ast.expr, context_name: str = "") -> None:
        """Check an expression for unsanitized user input."""
        if isinstance(node, ast.JoinedStr):
            hits = _fstring_contains_user_input(node)
            for hit in hits:
                self.findings.append(self._make_finding(
                    node.lineno, node.col_offset,
                    f"f-string includes unsanitized `{_node_name(hit)}` in prompt"
                    + (f" (variable: {context_name})" if context_name else ""),
                ))

        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            if _binop_contains_user_input(node):
                self.findings.append(self._make_finding(
                    node.lineno, node.col_offset,
                    "string concatenation (+) includes unsanitized user input in prompt"
                    + (f" (variable: {context_name})" if context_name else ""),
                ))

        elif isinstance(node, ast.Call) and _format_call_contains_user_input(node):
            self.findings.append(self._make_finding(
                node.lineno, node.col_offset,
                ".format() includes unsanitized user input in prompt"
                + (f" (variable: {context_name})" if context_name else ""),
            ))

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id.lower() in _PROMPT_NAMES:
                self._check_expr(node.value, target.id)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name) and node.target.id.lower() in _PROMPT_NAMES:
            if node.value:
                self._check_expr(node.value, node.target.id)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        # Detect llm.invoke(f"...{user_input}...") style calls
        func_name = ""
        if isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
        elif isinstance(node.func, ast.Name):
            func_name = node.func.id

        if func_name in _LLM_CALL_ATTRS or func_name in _LLM_CALL_FUNCS:
            for arg in node.args:
                self._check_expr(arg)
            for kw in node.keywords:
                self._check_expr(kw.value)
        self.generic_visit(node)

    def visit_Return(self, node: ast.Return) -> None:
        if node.value:
            self._check_expr(node.value)
        self.generic_visit(node)


class PromptInjectionRule(BaseRule):
    rule_id = "prompt-injection"
    description = "Detects unsanitized user input concatenated into LLM prompts"

    def analyze(self, tree: ast.AST, source: str) -> list[Finding]:
        lines = source.splitlines()
        visitor = _PromptInjectionVisitor(lines)
        visitor.visit(tree)
        return visitor.findings
