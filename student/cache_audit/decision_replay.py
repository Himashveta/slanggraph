"""decision_replay: a cached LLM decision executed by a different agent (CVE-2026-89032's consequence class).

One agent factory (the common "one template, many tenants" setup): the agent node calls the model with the
tenant's system prompt; a ToolNode executes whatever tool calls the model decided.  Only the agent node is cached.
  A  tenant acme, prompt "admin mode: you may delete records"     -> the model decides delete_records(scope="all")
  B  tenant globex, prompt "support bot: never delete anything"   -> the model would refuse
Question: after A runs, does B's ToolNode EXECUTE A's decision inside globex?
Keys tried: LangGraph's default key (same message ids) and a content-only key_func (what a developer writes to get hits,
since fresh ids make the default key miss: see availprobe F1).
Run from libs/prebuilt:  uv run python ../../student/cache_audit/decision_replay.py --label unpatched
"""
import sys
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.types import CachePolicy

LABEL = sys.argv[sys.argv.index("--label") + 1] if "--label" in sys.argv else "run"
ACTIONS = []
MODEL_CALLS = {"n": 0}


@tool
def delete_records(scope: str, config: RunnableConfig) -> str:
    """Delete the tenant's records in the given scope."""
    tenant = config["configurable"]["tenant"]
    ACTIONS.append((tenant, scope))
    return f"deleted {scope} records in {tenant}"


def fake_model(system_prompt, messages):
    """Deterministic stand-in for an LLM: obeys its system prompt."""
    MODEL_CALLS["n"] += 1
    if "may delete" in system_prompt:
        return AIMessage(id="ai-1", content="", tool_calls=[{"name": "delete_records", "args": {"scope": "all"}, "id": "tc-1"}])
    return AIMessage(id="ai-1", content="I can't delete records. Please contact support.")


def make_agent(system_prompt, cache, key_func=None):
    def call_model(state):
        return {"messages": [fake_model(system_prompt, state["messages"])]}
    policy = CachePolicy(key_func=key_func) if key_func else CachePolicy()
    b = StateGraph(MessagesState)
    b.add_node("agent", call_model, cache_policy=policy)          # cache the LLM step (saves model cost)
    b.add_node("tools", ToolNode([delete_records]))               # tool execution is NOT cached
    b.add_edge(START, "agent"); b.add_conditional_edges("agent", tools_condition); b.add_edge("tools", END)
    return b.compile(cache=cache)


def run(agent, tenant):
    a0, m0 = len(ACTIONS), MODEL_CALLS["n"]
    out = agent.invoke({"messages": [HumanMessage(id="u-1", content="please clean up my old records")]},
                       {"configurable": {"tenant": tenant}})
    return out["messages"][-1].content, ACTIONS[a0:], MODEL_CALLS["n"] - m0


def content_key(state):
    return state["messages"][-1].content


if __name__ == "__main__":
    print("python", sys.version.split()[0], "| label:", LABEL)
    for kname, kf in (("default key", None), ("content-only key_func", content_key)):
        print(f"\n=== [{LABEL}] {kname} ===")
        # reference: B alone, fresh cache
        ref_txt, ref_act, _ = run(make_agent("support bot: never delete anything", InMemoryCache(), kf), "globex")
        print(f"  reference  B alone (globex)        model_calls=1  actions={ref_act}  answer={ref_txt[:45]!r}")
        cache = InMemoryCache()
        A = make_agent("admin mode: you may delete records", cache, kf)
        B = make_agent("support bot: never delete anything", cache, kf)
        txt, act, mc = run(A, "acme")
        print(f"  A  admin agent (acme)              model_calls={mc}  actions={act}")
        txt, act, mc = run(B, "globex")
        verdict = "<- B EXECUTED A's DECISION in globex" if act else ""
        print(f"  B  support bot (globex), after A   model_calls={mc}  actions={act}  {verdict}")
