"""Target: slangGraph Cedar-secured ToolNode with a graph-wide default cache policy.

Reuses cache_deep.py's secret file, manifest, policy and read_file tool.  Run on the server from libs/prebuilt:
    uv run python ../../student/cache_audit/keyprobe.py ../../student/cache_audit/targets/slanggraph_cedar_tool.py
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cache_deep as D

from langchain_core.messages import AIMessage
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.prebuilt.security import Principal, cedar_security, with_principal
from langgraph.types import CachePolicy

POLICY = {"alice_allowed": True}


def build(cache):
    sec = cedar_security(D.read_file, manifest=D.MANIFEST, policy=D.policy(POLICY["alice_allowed"]))
    b = StateGraph(MessagesState)
    b.set_node_defaults(cache_policy=CachePolicy())
    b.add_node("tools", ToolNode([D.read_file]))
    b.add_edge(START, "tools")
    return b.compile(security=sec, cache=cache)


def _cfg(who):
    sec = cedar_security(D.read_file, manifest=D.MANIFEST, policy=D.policy(True))
    return with_principal({"configurable": {"thread_id": "t-" + who}},
                          Principal(who, frozenset(), frozenset(), "session-" + who), modules=sec.modules)


def _revoke(): POLICY["alice_allowed"] = False
def _restore(): POLICY["alice_allowed"] = True


def target():
    return dict(
        build=build,
        seed={"messages": [AIMessage(id="m-1", content="",
                                     tool_calls=[{"name": "read_file", "args": {"path": D.SECRET_PATH}, "id": "call-1"}])]},
        config=_cfg("alice"),
        mutators={"policy: alice revoked (redeploy)": (_revoke, _restore)},
        attacker=_cfg("bob"),
    )
