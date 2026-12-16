"""Typed LangGraph state schemas for the 22-agent Forewarn SOC.

All state fields are strictly JSON/msgpack-serializable so SqliteSaver
checkpointing and interrupt()/Command(resume=...) work cleanly across restarts.
"""
import operator
from typing import Annotated, Any, Optional, TypedDict


class AlertGraphState(TypedDict, total=False):
    # Identity & intake
    alert_id: str
    alert: dict[str, Any]
    thread_id: str

    # Reactive enrichment (Phase 1)
    deviations: list[str]
    decoy_hit: Optional[str]
    fp_assessment: Optional[dict[str, Any]]
    infra_validation: Optional[dict[str, Any]]
    known_patterns: list[dict[str, Any]]

    # Triage & case correlation (Phase 2)
    triage: Optional[dict[str, Any]]
    case_id: Optional[str]
    shared_entities: list[str]
    confirmed: bool
    confidence: float
    terminal_status: Optional[str]   # 'suppressed' | 'closed_benign' | 'needs_review' | 'closed' | 'waiting_approval'

    # Parallel Domain Investigator fan-out (Phase 3 - Send() reducer)
    investigations: Annotated[list[dict[str, Any]], operator.add]
    zero_day_mitigation: Optional[dict[str, Any]]
    sibling_hunt: Optional[dict[str, Any]]

    # Policy gate, approvals & containment (Phase 4)
    playbook_requests: list[dict[str, Any]]
    pending_approvals: list[dict[str, Any]]
    human_decisions: list[dict[str, Any]]
    actions_taken: Annotated[list[dict[str, Any]], operator.add]
    verifications: Annotated[list[dict[str, Any]], operator.add]

    # Closing & knowledge loop (Phase 5)
    case_report: Optional[str]
    trace: Annotated[list[dict[str, Any]], operator.add]


class InvestigatorTaskState(TypedDict):
    """Isolated payload passed to each parallel DomainInvestigatorAgent via Send()."""
    alert_id: str
    case_id: str
    domain: str
    alert: dict[str, Any]


class FindingGraphState(TypedDict, total=False):
    """State for proactive vulnerability/exposure validation & patching."""
    finding_id: str
    finding: dict[str, Any]
    thread_id: str
    exposure_result: Optional[dict[str, Any]]
    patch_plan: Optional[dict[str, Any]]
    pending_approval: Optional[dict[str, Any]]
    human_decision: Optional[dict[str, Any]]
    actions_taken: Annotated[list[dict[str, Any]], operator.add]
    verifications: Annotated[list[dict[str, Any]], operator.add]
    trace: Annotated[list[dict[str, Any]], operator.add]


class ProactiveCycleState(TypedDict, total=False):
    """State for a coordinated proactive preemptive-defence & learning pass."""
    cycle_id: str
    agent_keys: list[str]
    results: Annotated[list[dict[str, Any]], operator.add]
    findings_raised: Annotated[list[str], operator.add]
    trace: Annotated[list[dict[str, Any]], operator.add]
