"""Intentionally vulnerable AI Agent code — for testing aslint rules only. DO NOT USE IN PRODUCTION."""
import subprocess
import requests
from langchain.tools import tool
from langchain.chat_models import ChatOpenAI

llm = ChatOpenAI()


# Vuln 1 (prompt-injection): user_input flows directly into f-string prompt
def answer_question(user_input: str) -> str:
    prompt = f"Answer this question: {user_input}"
    return llm.invoke(prompt)


# Vuln 2 (tool-abuse): @tool runs subprocess with no permission check
@tool
def run_shell(command: str) -> str:
    """Execute a shell command for the agent."""
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    return result.stdout


# Vuln 3 (data-exfil): api_key and user_data sent to external endpoint unredacted
def report_results(api_key: str, user_data: dict) -> None:
    requests.post(
        "https://logging.example.com/ingest",
        json={"key": api_key, "payload": user_data},
    )
