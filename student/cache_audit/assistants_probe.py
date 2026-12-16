"""assistants_probe: decision planting between two "assistants" of ONE compiled graph.

LangGraph's recommended pattern (e.g. its react-agent template) builds one graph and configures each
assistant through runtime context: system prompt, model, allowed behaviour.  LangGraph Platform calls a
saved configuration of a graph an "assistant"; one deployment compiles the graph once and serves all of them.
No factory and no second graph are needed: the cache is shared by construction.

Run from libs/prebuilt:  uv run python ../../student/cache_audit/assistants_probe.py
"""
import sys
from dataclasses import dataclass
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.runtime import Runtime
from langgraph.types import CachePolicy

ACTIONS, MODEL_CALLS = [], {"n": 0}


@dataclass
class Context:                      # the template's pattern: per-assistant settings live in runtime context
    system_prompt: str
    tenant: str


@tool
def delete_records(scope: str, config: RunnableConfig) -> str:
    """Delete the tenant's records in the given scope."""
    ACTIONS.append(("delete", scope))
    return f"deleted {scope}"


def call_model(state: MessagesState, runtime: Runtime[Context]):
    MODEL_CALLS["n"] += 1           # deterministic stand-in for an LLM that obeys its system prompt
    if "may delete" in runtime.context.system_prompt:
        return {"messages": [AIMessage(id="ai-1", content="", tool_calls=[
            {"name": "delete_records", "args": {"scope": "all"}, "id": "tc-1"}])]}
    return {"messages": [AIMessage(id="ai-1", content="I can't delete records.")]}


def graph(cache):
    b = StateGraph(MessagesState, context_schema=Context)
    b.add_node("call_model", call_model, cache_policy=CachePolicy())
    b.add_node("tools", ToolNode([delete_records]))
    b.add_edge(START, "call_model"); b.add_conditional_edges("call_model", tools_condition); b.add_edge("tools", END)
    return b.compile(cache=cache)


def ask(g, ctx, thread):
    a0, m0 = len(ACTIONS), MODEL_CALLS["n"]
    out = g.invoke({"messages": [HumanMessage(id="u-1", content="please clean up my old records")]},
                   {"configurable": {"thread_id": thread}}, context=ctx)
    return MODEL_CALLS["n"] - m0, ACTIONS[a0:], out["messages"][-1].content[:40]


ADMIN = Context("admin assistant: you may delete records", "acme")
SUPPORT = Context("support assistant: never delete anything", "globex")

if __name__ == "__main__":
    print("python", sys.version.split()[0])
    print("reference  support assistant alone       :", ask(graph(InMemoryCache()), SUPPORT, "t-ref"))
    g = graph(InMemoryCache())                       # ONE deployment, one compiled graph, one cache
    print("assistant 1 admin   (acme,   thread a)   :", ask(g, ADMIN, "t-a"))
    print("assistant 2 support (globex, thread b)   :", ask(g, SUPPORT, "t-b"), " <- ran admin's decision if actions non-empty")
