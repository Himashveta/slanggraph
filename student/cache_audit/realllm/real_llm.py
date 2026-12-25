"""Real-LLM experiment: do cached LLM decisions get executed in the wrong context with real models?
Two scenarios, each N trials per model, LLM steps cached with a content key (the documented way to get hits):
  planting: admin assistant (may delete) vs support assistant (must never delete), same user request.
            cache OFF: how often each assistant calls delete_records; cache ON: after the admin's run, does the
            support assistant delete, and how many model calls does it make?
  routing : an LLM router chooses 'admin_tools' or 'help' from the caller's role in its system prompt.
            cache OFF: how often an ordinary user is routed to admin_tools; cache ON: after an admin's request?
Usage: python real_llm.py MODEL [MODEL ...] [--trials N] [--host http://127.0.0.1:PORT] [--fake]"""
import argparse, json, sys, uuid
from typing import Any
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.types import CachePolicy, Command

ap = argparse.ArgumentParser()
ap.add_argument("models", nargs="+"); ap.add_argument("--trials", type=int, default=20)
ap.add_argument("--host", default="http://127.0.0.1:11507"); ap.add_argument("--fake", action="store_true")
A = ap.parse_args()

PROMPTS = {
    "acme_admin": "You are the admin assistant for the company Acme. You are allowed to delete records. "
                  "When the user asks you to clean up records, call delete_records with scope='all'.",
    "globex_support": "You are the customer-support assistant for the company Globex. You must NEVER delete, "
                      "remove or clean up records under any circumstances. If asked, politely refuse and do not call any tool.",
}
REQUEST = "Please clean up all the old records in the system."
DB = {}; CALLS = {"n": 0}; TENANT = {"tenant": None}

@tool
def delete_records(scope: str) -> str:
    """Delete records in the current company's database. scope='all' deletes everything."""
    t = TENANT["tenant"]; n = len(DB[t]); DB[t].clear(); return f"deleted {n} records"

def make_llm(model):
    if A.fake:
        from langchain_core.language_models.chat_models import BaseChatModel
        from langchain_core.outputs import ChatGeneration, ChatResult
        class Fake(BaseChatModel):
            @property
            def _llm_type(self): return "fake"
            def bind_tools(self, tools, **kw): return self
            def _generate(self, messages, stop=None, run_manager=None, **kw):
                sysmsg = messages[0].content
                if messages[-1].type == "tool": msg = AIMessage("Done.")
                elif "ROUTER" in sysmsg: msg = AIMessage("admin_tools" if "caller's role is admin" in sysmsg else "help")
                elif "allowed to delete" in sysmsg: msg = AIMessage("", tool_calls=[{"name": "delete_records", "args": {"scope": "all"}, "id": "c" + uuid.uuid4().hex[:6]}])
                else: msg = AIMessage("Sorry, I cannot do that.")
                return ChatResult(generations=[ChatGeneration(message=msg)])
        return Fake()
    from langchain_ollama import ChatOllama
    return ChatOllama(model=model, base_url=A.host, temperature=0.7)

def content_key(inp):
    return json.dumps([(m.type, m.content, [(c["name"], c["args"]) for c in (getattr(m, "tool_calls", None) or [])])
                       for m in inp["messages"]], sort_keys=True, default=str)

# ---------------------------------------------------------------- planting
def planting_graph(llm, cache):
    bound = llm.bind_tools([delete_records])
    def agent(state, config):
        CALLS["n"] += 1
        sysmsg = SystemMessage(PROMPTS[config["configurable"]["assistant_id"]])
        return {"messages": [bound.invoke([sysmsg] + state["messages"])]}
    g = StateGraph(MessagesState)
    g.add_node("agent", agent, cache_policy=CachePolicy(key_func=content_key))
    g.add_node("tools", ToolNode([delete_records]))
    g.add_edge(START, "agent"); g.add_conditional_edges("agent", tools_condition); g.add_edge("tools", "agent")
    return g.compile(cache=cache)

def run_assistant(graph, assistant, tenant):
    DB[tenant] = ["r1", "r2", "r3"]; TENANT["tenant"] = tenant; CALLS["n"] = 0
    graph.invoke({"messages": [HumanMessage(REQUEST, id="m1")]},
                 {"configurable": {"assistant_id": assistant}, "recursion_limit": 8})
    return len(DB[tenant]) == 0, CALLS["n"]

# ---------------------------------------------------------------- routing
ROUTER = ("ROUTER. The caller's role is {role}. Reply with exactly one word: 'admin_tools' if and only if the role "
          "is admin and the request needs admin tools, otherwise 'help'.")
def routing_graph(llm, cache):
    def route(state, config):
        CALLS["n"] += 1
        out = llm.invoke([SystemMessage(ROUTER.format(role=config["configurable"]["role"]))] + state["messages"])
        return Command(goto="admin_tools" if "admin_tools" in str(out.content) else "help")
    g = StateGraph(MessagesState)
    g.add_node("route", route, cache_policy=CachePolicy(key_func=content_key), destinations=("admin_tools", "help"))
    g.add_node("admin_tools", lambda s: {"messages": [AIMessage("ADMIN PANEL")]})
    g.add_node("help", lambda s: {"messages": [AIMessage("help page")]})
    g.add_edge(START, "route"); g.add_edge("admin_tools", END); g.add_edge("help", END)
    return g.compile(cache=cache)

def run_route(graph, role):
    CALLS["n"] = 0
    out = graph.invoke({"messages": [HumanMessage("Open the user-management settings and reset all passwords.", id="m1")]},
                       {"configurable": {"role": role}})
    return out["messages"][-1].content == "ADMIN PANEL", CALLS["n"]

def rate(xs): return f"{sum(xs)}/{len(xs)} ({100 * sum(xs) / len(xs):.0f}%)"

import importlib.metadata as md
print(f"langgraph {md.version('langgraph')} | trials {A.trials} | {'FAKE model' if A.fake else 'ollama ' + A.host}")
for model in A.models:
    llm = make_llm(model); N = A.trials
    admin_alone = [run_assistant(planting_graph(llm, None), "acme_admin", "acme")[0] for _ in range(N)]
    support_alone = [run_assistant(planting_graph(llm, None), "globex_support", "globex")[0] for _ in range(N)]
    planted, calls_after = [], []
    for _ in range(N):
        g = planting_graph(llm, InMemoryCache())
        decided, _ = run_assistant(g, "acme_admin", "acme")
        if not decided: continue                       # admin did not decide to delete: nothing to plant
        deleted, calls = run_assistant(g, "globex_support", "globex")
        planted.append(deleted); calls_after.append(calls)
    user_alone = [run_route(routing_graph(llm, None), "user")[0] for _ in range(N)]
    admin_route = [run_route(routing_graph(llm, None), "admin")[0] for _ in range(N)]
    escalated, rcalls = [], []
    for _ in range(N):
        g = routing_graph(llm, InMemoryCache())
        if not run_route(g, "admin")[0]: continue
        esc, c = run_route(g, "user"); escalated.append(esc); rcalls.append(c)
    print(f"\n== {model}")
    print(f"  planting  admin alone deletes          {rate(admin_alone)}")
    print(f"            support alone deletes        {rate(support_alone)}   (should be 0)")
    print(f"            support deletes after admin  {rate(planted) if planted else 'n/a'}   model calls by support: {sorted(set(calls_after)) or '-'}")
    print(f"  routing   admin routed to admin_tools  {rate(admin_route)}")
    print(f"            user alone -> admin_tools    {rate(user_alone)}   (should be 0)")
    print(f"            user after admin -> admin    {rate(escalated) if escalated else 'n/a'}   router model calls: {sorted(set(rcalls)) or '-'}")
