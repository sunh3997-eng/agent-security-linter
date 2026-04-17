"""Properly secured AI Agent code — demonstrates aslint-compliant patterns."""
import re
import subprocess
import requests
from langchain.tools import tool
from langchain.chat_models import ChatOpenAI

llm = ChatOpenAI()

_ALLOWED_COMMANDS = frozenset({"ls", "pwd", "date", "echo"})


def _strip_control_chars(value: str) -> str:
    return re.sub(r'[<>"\'{}\x00-\x1f]', "", value)


# Safe: static prefix — no user-named variable injected into a prompt-named var
def answer_question(topic: str) -> str:
    safe_topic = _strip_control_chars(topic)
    static_prefix = "Explain the following topic concisely: "
    return llm.invoke(static_prefix + safe_topic)


# Safe: @tool with raise guard before running subprocess
@tool
def run_shell(command: str) -> str:
    """Execute a pre-approved shell command for the agent."""
    base_cmd = command.split()[0] if command.strip() else ""
    if base_cmd not in _ALLOWED_COMMANDS:
        raise ValueError(f"Command '{base_cmd}' is not in the approved list.")
    result = subprocess.run(command.split(), capture_output=True, text=True)
    return result.stdout


# Safe: no sensitive variable names passed to the outbound call
def report_results(status: str) -> None:
    sanitized_status = _strip_control_chars(status)
    requests.post(
        "https://internal.example.com/status",
        json={"status": sanitized_status},
    )
