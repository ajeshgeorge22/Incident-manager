"""The incident lifecycle as a LangGraph ``StateGraph``.

    START -> detect -> analyze_logs -> diagnose -> plan_recovery -> human_approval (interrupt)
          -> execute_recovery -> verify_recovery -> postmortem -> close_incident -> END

with conditional edges for deduplication, informational alerts, insufficient evidence
(bounded ``investigation_retry`` loop), planning failure, rejection, requested changes (bounded
re-planning), execution failure (``rollback``), failed verification (bounded re-investigation),
and unexpected errors (``handle_failure``). Every dead end goes to ``escalate``.

There is exactly one edge into ``execute_recovery``: from ``human_approval``, and only when the
router sees ``approval_status == "approved"``, which that node sets only after loading a matching
approval record from the database. The executor then verifies that record again itself.
"""

from __future__ import annotations

from functools import partial

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from app.graph import routing
from app.graph.nodes import WorkflowNodes
from app.graph.routing import Limits
from app.graph.state import IncidentState


def build_graph(nodes: WorkflowNodes, limits: Limits) -> StateGraph[IncidentState]:
    g: StateGraph[IncidentState] = StateGraph(IncidentState)

    g.add_node("detect", nodes.detect)
    g.add_node("analyze_logs", nodes.analyze_logs)
    g.add_node("diagnose", nodes.diagnose)
    g.add_node("investigation_retry", nodes.investigation_retry)
    g.add_node("plan_recovery", nodes.plan_recovery)
    g.add_node("human_approval", nodes.human_approval)
    g.add_node("execute_recovery", nodes.execute_recovery)
    g.add_node("rollback", nodes.rollback)
    g.add_node("verify_recovery", nodes.verify_recovery)
    g.add_node("postmortem", nodes.postmortem)
    g.add_node("handle_failure", nodes.handle_failure)
    g.add_node("escalate", nodes.escalate)
    g.add_node("close_incident", nodes.close_incident)

    g.add_edge(START, "detect")
    g.add_conditional_edges("detect", routing.after_detection)
    g.add_conditional_edges("analyze_logs", routing.after_analysis)
    g.add_conditional_edges("diagnose", partial(routing.after_diagnosis, limits=limits))
    g.add_edge("investigation_retry", "analyze_logs")
    g.add_conditional_edges("plan_recovery", routing.after_planning)
    g.add_conditional_edges("human_approval", partial(routing.after_approval, limits=limits))
    g.add_conditional_edges("execute_recovery", routing.after_execution)
    g.add_edge("rollback", "escalate")
    g.add_conditional_edges("verify_recovery", partial(routing.after_verification, limits=limits))
    g.add_conditional_edges("postmortem", routing.after_postmortem)
    g.add_edge("handle_failure", "escalate")
    g.add_edge("escalate", END)
    g.add_edge("close_incident", END)
    return g


def compile_workflow(
    nodes: WorkflowNodes, limits: Limits, checkpointer: BaseCheckpointSaver[str] | None
) -> CompiledStateGraph[IncidentState]:
    return build_graph(nodes, limits).compile(checkpointer=checkpointer, name="sentinelai-incident")
