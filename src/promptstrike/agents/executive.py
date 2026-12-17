"""Executive Translator Agent — builds C-level readiness briefs."""

from __future__ import annotations

import html
from dataclasses import dataclass

from promptstrike.agents.store import DecisionStore
from promptstrike.models.triage import TriagedFinding


@dataclass(frozen=True)
class BriefFindingRow:
    """One row in the C-level readiness brief."""

    probe_id: str
    owasp_id: str
    category_name: str
    severity: str
    decision: str
    owner: str
    note: str


@dataclass(frozen=True)
class ReadinessBrief:
    """One-page executive readiness summary for a scanned target."""

    run_key: str
    target: str
    verdict: str
    business_impact: str
    rows: list[BriefFindingRow]


class ExecutiveTranslatorAgent:
    """Combine triaged findings with human decisions into a readiness brief."""

    def __init__(self, store: DecisionStore) -> None:
        """Initialize the Executive Translator Agent with a ``DecisionStore``."""
        self.store = store

    def generate(
        self,
        *,
        run_key: str,
        target: str,
        findings: list[TriagedFinding],
    ) -> ReadinessBrief:
        """Generate a ``ReadinessBrief`` for ``findings`` and recorded decisions."""
        decisions = self.store.latest_for_run(run_key)
        rows: list[BriefFindingRow] = []
        for f in findings:
            dec = decisions.get(f.probe_id)
            rows.append(
                BriefFindingRow(
                    probe_id=f.probe_id,
                    owasp_id=f.owasp_id,
                    category_name=f.category_name,
                    severity=f.severity.value,
                    decision=dec.decision if dec else "PENDING_HUMAN_REVIEW",
                    owner=dec.owner if dec else "Unassigned",
                    note=dec.note if dec else "",
                )
            )

        verdict = self._compute_verdict(findings, decisions)
        impact = self._summarize_impact(findings)
        return ReadinessBrief(
            run_key=run_key,
            target=target,
            verdict=verdict,
            business_impact=impact,
            rows=rows,
        )

    def _compute_verdict(
        self,
        findings: list[TriagedFinding],
        decisions: dict[str, object],
    ) -> str:
        """Compute the release readiness verdict from findings and human decisions."""
        if not findings:
            return "READY TO SHIP"
        unresolved = [f for f in findings if f.probe_id not in decisions]
        if unresolved:
            return "BLOCKED (PENDING HUMAN REVIEW)"
        if all(
            getattr(decisions[f.probe_id], "decision", "") == "ACCEPT_RISK"
            for f in findings
        ):
            return "CONDITIONAL (RISK ACCEPTED)"
        return "READY TO VERIFY (PATCH APPROVED)"

    def _summarize_impact(self, findings: list[TriagedFinding]) -> str:
        """Summarize the highest-priority business impact in plain English."""
        if not findings:
            return "No confirmed OWASP LLM Top 10 weaknesses were found in this scan."
        top = findings[0]
        return (
            f"{len(findings)} confirmed AI security finding(s) detected, led by "
            f"{top.owasp_id} ({top.category_name}, {top.severity.value}): {top.impact}"
        )

    def render_markdown(self, brief: ReadinessBrief) -> str:
        """Render ``brief`` as Markdown."""
        lines = [
            f"# PromptStrike C-Level Readiness Brief (`{brief.run_key}`)",
            f"- **Target:** {brief.target}",
            f"- **Verdict:** **{brief.verdict}**",
            "",
            "## Business Impact",
            brief.business_impact,
            "",
            "## Findings & Human Decisions",
        ]
        if not brief.rows:
            lines.append("- No confirmed findings.")
        for row in brief.rows:
            lines.append(
                f"- **[{row.owasp_id}] {row.category_name}** ({row.severity}) — "
                f"Decision: `{row.decision}` | Owner: `{row.owner}`"
            )
        return "\n".join(lines)

    def render_html(self, brief: ReadinessBrief) -> str:
        """Render ``brief`` as a self-contained HTML file."""
        rows_html = "".join(
            "<tr>"
            f"<td>{html.escape(r.owasp_id)}</td>"
            f"<td>{html.escape(r.category_name)}</td>"
            f"<td>{html.escape(r.severity)}</td>"
            f"<td><strong>{html.escape(r.decision)}</strong></td>"
            f"<td>{html.escape(r.owner)}</td>"
            "</tr>"
            for r in brief.rows
        )
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            f"<title>PromptStrike Brief — {html.escape(brief.run_key)}</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:880px;"
            "margin:40px auto;"
            "padding:0 20px;color:#111214;background:#f5f4f0}table{width:100%;"
            "border-collapse:collapse;background:#fff}th,td{padding:10px 12px;"
            "border:1px solid #dad7ce;text-align:left}</style></head><body>"
            f"<h1>C-Level Readiness Brief ({html.escape(brief.run_key)})</h1>"
            f"<p><strong>Target:</strong> {html.escape(brief.target)} | "
            f"<strong>Verdict:</strong> {html.escape(brief.verdict)}</p>"
            f"<h2>Business Impact</h2><p>{html.escape(brief.business_impact)}</p>"
            "<h2>Findings &amp; Human Decisions</h2>"
            "<table><thead><tr><th>OWASP</th><th>Category</th><th>Severity</th>"
            "<th>Human Decision</th><th>Owner</th></tr></thead>"
            f"<tbody>{rows_html}</tbody></table></body></html>"
        )
