"""CrewAI-specific pattern helpers."""

import ast


CREWAI_TOOL_DECORATORS = {"tool", "Task", "Agent"}
CREWAI_AGENT_CLASSES = {"Agent", "Crew", "Task", "Process"}


def is_crewai_tool_decorator(decorator: ast.expr) -> bool:
    """Return True if a decorator is a CrewAI tool decorator."""
    if isinstance(decorator, ast.Name) and decorator.id in CREWAI_TOOL_DECORATORS:
        return True
    if isinstance(decorator, ast.Attribute) and decorator.attr in CREWAI_TOOL_DECORATORS:
        return True
    if isinstance(decorator, ast.Call):
        return is_crewai_tool_decorator(decorator.func)
    return False


def is_crewai_task_description(node: ast.keyword) -> bool:
    """Return True if a keyword arg is a CrewAI task description field."""
    return node.arg in {"description", "expected_output", "goal", "backstory"}
