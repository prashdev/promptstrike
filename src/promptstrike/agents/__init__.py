"""Human-in-the-Loop (HITL) security agents for PromptStrike.

This package turns confirmed ``TriagedFinding`` results into human-approved
remediation decisions and C-level readiness briefs without ever modifying
production prompts or guardrails autonomously.
"""

from promptstrike.agents.advisor import FixAdvisorAgent, RemediationOption
from promptstrike.agents.executive import ExecutiveTranslatorAgent, ReadinessBrief
from promptstrike.agents.store import DecisionStore, HumanDecision

__all__ = [
    "DecisionStore",
    "ExecutiveTranslatorAgent",
    "FixAdvisorAgent",
    "HumanDecision",
    "ReadinessBrief",
    "RemediationOption",
]
