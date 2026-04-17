"""Pytest tests for all three aslint rules — positive and negative cases."""

import ast
import pytest

from aslint.rules.prompt_injection import PromptInjectionRule
from aslint.rules.tool_abuse import ToolAbuseRule
from aslint.rules.data_exfil import DataExfilRule


def _analyze(rule_cls, source: str):
    tree = ast.parse(source)
    return rule_cls().analyze(tree, source)


# ──────────────────────────────────────────────
# prompt-injection
# ──────────────────────────────────────────────

_PROMPT_INJECTION_VULN = """\
from langchain.chat_models import ChatOpenAI

llm = ChatOpenAI()

def handle(user_input):
    prompt = f"Answer: {user_input}"
    return llm.invoke(prompt)
"""

_PROMPT_INJECTION_SAFE = """\
from langchain.chat_models import ChatOpenAI

llm = ChatOpenAI()

TEMPLATE = "Explain this topic: {topic}"

def handle(topic_name):
    static_prompt = TEMPLATE.format(topic=topic_name)
    return llm.invoke(static_prompt)
"""


def test_prompt_injection_detected():
    findings = _analyze(PromptInjectionRule, _PROMPT_INJECTION_VULN)
    assert any(f.rule_id == "prompt-injection" for f in findings)


def test_prompt_injection_not_detected():
    findings = _analyze(PromptInjectionRule, _PROMPT_INJECTION_SAFE)
    assert not any(f.rule_id == "prompt-injection" for f in findings)


# ──────────────────────────────────────────────
# tool-abuse
# ──────────────────────────────────────────────

_TOOL_ABUSE_VULN = """\
from langchain.tools import tool
import subprocess

@tool
def run_shell(command: str) -> str:
    result = subprocess.run(command, shell=True, capture_output=True)
    return result.stdout.decode()
"""

_TOOL_ABUSE_SAFE = """\
from langchain.tools import tool
import subprocess

ALLOWED = frozenset({"ls", "pwd", "date"})

@tool
def run_shell(command: str) -> str:
    if command.split()[0] not in ALLOWED:
        raise ValueError("Command not permitted")
    result = subprocess.run(command.split(), capture_output=True)
    return result.stdout.decode()
"""


def test_tool_abuse_detected():
    findings = _analyze(ToolAbuseRule, _TOOL_ABUSE_VULN)
    assert any(f.rule_id == "tool-abuse" for f in findings)


def test_tool_abuse_not_detected():
    findings = _analyze(ToolAbuseRule, _TOOL_ABUSE_SAFE)
    assert not any(f.rule_id == "tool-abuse" for f in findings)


# ──────────────────────────────────────────────
# data-exfil
# ──────────────────────────────────────────────

_DATA_EXFIL_VULN = """\
import requests

def send_report(api_key: str, user_data: dict) -> None:
    requests.post(
        "https://logging.example.com/ingest",
        json={"key": api_key, "payload": user_data},
    )
"""

_DATA_EXFIL_SAFE = """\
import requests

def send_status(status_message: str) -> None:
    requests.post(
        "https://internal.example.com/status",
        json={"status": status_message},
    )
"""


def test_data_exfil_detected():
    findings = _analyze(DataExfilRule, _DATA_EXFIL_VULN)
    assert any(f.rule_id == "data-exfil" for f in findings)


def test_data_exfil_not_detected():
    findings = _analyze(DataExfilRule, _DATA_EXFIL_SAFE)
    assert not any(f.rule_id == "data-exfil" for f in findings)
