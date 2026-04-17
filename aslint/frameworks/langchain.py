"""LangChain-specific pattern helpers."""

import ast


# LangChain classes that send content to an LLM
LANGCHAIN_LLM_CLASSES = {
    "ChatOpenAI", "OpenAI", "ChatAnthropic", "Anthropic", "AzureChatOpenAI",
    "ChatGoogleGenerativeAI", "Ollama", "LlamaCpp",
}

# LangChain chain/agent classes
LANGCHAIN_CHAIN_CLASSES = {
    "LLMChain", "ConversationalChain", "RetrievalQA", "ConversationalRetrievalChain",
    "AgentExecutor", "create_react_agent", "initialize_agent",
}

# LangChain tool decorator
LANGCHAIN_TOOL_DECORATORS = {"tool", "StructuredTool"}


def is_langchain_tool_decorator(decorator: ast.expr) -> bool:
    """Return True if a decorator is the LangChain @tool decorator."""
    if isinstance(decorator, ast.Name) and decorator.id in LANGCHAIN_TOOL_DECORATORS:
        return True
    if isinstance(decorator, ast.Attribute) and decorator.attr in LANGCHAIN_TOOL_DECORATORS:
        return True
    if isinstance(decorator, ast.Call):
        return is_langchain_tool_decorator(decorator.func)
    return False


def is_langchain_invoke(node: ast.Call) -> bool:
    """Return True if the call is a LangChain .invoke()/.run()/.predict()."""
    if isinstance(node.func, ast.Attribute):
        return node.func.attr in {"invoke", "run", "predict", "arun", "ainvoke"}
    return False
