"""Fix Advisor Agent — drafts human-reviewable remediation options."""

from __future__ import annotations

from dataclasses import dataclass

from promptstrike.agents.store import DecisionStore, HumanDecision
from promptstrike.models.triage import TriagedFinding

VALID_DECISIONS = frozenset({"A", "B", "ACCEPT_RISK"})


@dataclass(frozen=True)
class RemediationOption:
    """A single remediation or risk-acceptance choice for human review."""

    key: str
    title: str
    tradeoff: str
    action_summary: str


class FixAdvisorAgent:
    """Generates concrete fix options and records explicit human sign-off."""

    def __init__(self, store: DecisionStore) -> None:
        """Initialize the Fix Advisor Agent with a ``DecisionStore``."""
        self.store = store

    def draft_options(self, finding: TriagedFinding) -> list[RemediationOption]:
        """Build 3 human-reviewable options for a ``TriagedFinding``."""
        primary_fix = (
            finding.remediation[0]
            if finding.remediation
            else (
                f"Apply architectural control for {finding.owasp_id} "
                f"({finding.category_name})."
            )
        )
        secondary_fix = (
            finding.remediation[1]
            if len(finding.remediation) > 1
            else "Add an input/output guardrail check around the model boundary."
        )

        return [
            RemediationOption(
                key="A",
                title=f"Recommended fix for {finding.owasp_id}",
                tradeoff="Low UX impact; addresses root cause.",
                action_summary=primary_fix,
            ),
            RemediationOption(
                key="B",
                title=f"Fast boundary guardrail for {finding.probe_id}",
                tradeoff="Fast to deploy; may reject borderline benign inputs.",
                action_summary=secondary_fix,
            ),
            RemediationOption(
                key="ACCEPT_RISK",
                title="Reject patch & document accepted business risk",
                tradeoff="Requires explicit human sign-off; finding remains open.",
                action_summary=(
                    "No code change; log risk acceptance for leadership review."
                ),
            ),
        ]

    def record_decision(
        self,
        *,
        run_key: str,
        finding: TriagedFinding,
        decision: str,
        owner: str,
        note: str = "",
    ) -> HumanDecision:
        """Validate and persist a human decision for ``finding``."""
        normalized = decision.strip().upper()
        if normalized not in VALID_DECISIONS:
            opts = sorted(VALID_DECISIONS)
            raise ValueError(f"Invalid decision '{decision}'. Expected one of {opts}.")
        return self.store.record(
            run_key=run_key,
            probe_id=finding.probe_id,
            owasp_id=finding.owasp_id,
            decision=normalized,
            owner=owner,
            note=note,
        )
