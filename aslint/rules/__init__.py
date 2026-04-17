"""Security rule modules for aslint."""

from aslint.rules.prompt_injection import PromptInjectionRule
from aslint.rules.tool_abuse import ToolAbuseRule
from aslint.rules.data_exfil import DataExfilRule

ALL_RULES = [
    PromptInjectionRule,
    ToolAbuseRule,
    DataExfilRule,
]

RULE_REGISTRY: dict[str, type] = {cls.rule_id: cls for cls in ALL_RULES}
