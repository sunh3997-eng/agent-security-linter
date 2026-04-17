"""Base classes for all aslint rules."""

import ast
from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    message: str
    line: int
    col: int
    snippet: str = ""
    file: str = ""


class BaseRule:
    rule_id: str = ""
    description: str = ""

    def analyze(self, tree: ast.AST, source: str) -> list[Finding]:
        raise NotImplementedError
