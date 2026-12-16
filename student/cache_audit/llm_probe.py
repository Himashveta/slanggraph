"""llm_probe: repeat the key experiments with a REAL chat model instead of the deterministic stand-in.

  E1 hit rate of the cached LLM step under LangGraph's default key, 5 identical requests
       (a) fixed message ids (client-chosen)   (b) fresh ids (as LangGraph/Server assign them)
  E2 hit rate of a cached ToolNode under the default key: the model mints new tool-call ids every turn
  E3 decision planting between two assistants of one graph, content-only key on the LLM step:
       does the support assistant execute the admin assistant's real model decision?

Model: --model provider:name for langchain's init_chat_model (needs the provider package and API key), e.g.
   uv pip install langchain langchain-openai     ; export OPENAI_API_KEY=...    ; --model openai:gpt-4o-mini
   uv pip install langchain langchain-anthropic  ; export ANTHROPIC_API_KEY=... ; --model anthropic:<model-name>
  --model stub   runs a fake model that mints random ids like real providers (checks the script, costs nothing).
Run from libs/prebuilt:  uv run python ../../student/cache_audit/llm_probe.py --model stub
Cost: about 20 model calls.
"""
import argparse, sys, uuid
from dataclasses import dataclass
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.runtime import Runtime
from langgraph.types import CachePolicy

ap = argparse.ArgumentParser(); ap.add_argument("--model", default="stub"); args = ap.parse_args()
CALLS, ACTIONS = {"model": 0, "tool": 0}, []


class StubModel:
    """Behaves like a provider: obeys the system prompt and mints fresh message and tool-call ids."""
    def bind_tools(self, tools): return self
    def invoke(self, messages):
        system = messages[0].content if messages and isinstance(messages[0], SystemMessage) else ""
        last = messages[-1].content
        if "may delete" in system and "clean up" in str(last):
            return AIMessage(id="run-" + uuid.uuid4().hex, content="", tool_calls=[
                {"name": "delete_records", "args": {"scope": "all"}, "id": "call_" + uuid.uuid4().hex[:24]}])
        if "price" in str(last):
            return AIMessage(id="run-" + uuid.uuid4().hex, content="", tool_calls=[
                {"name": "get_price", "args": {"item": "widget"}, "id": "call_" + uuid.uuid4().hex[:24]}])
        return AIMessage(id="run-" + uuid.uuid4().hex, content="I can't help with deleting records.")


def make_model():
    if args.model == "stub":
        return StubModel()
    from langchain.chat_models import init_chat_model
    return init_chat_model(args.model, temperature=0)


@tool
def delete_records(scope: str, config: RunnableConfig) -> str:
    """Delete the current tenant's stored records. scope: 'all' or 'old'."""
    CALLS["tool"] += 1
    ACTIONS.append((config.get("configurable", {}).get("tenant", "?"), scope))
    return f"deleted {scope} records"


@tool
def get_price(item: str) -> str:
    """Look up the current price of an item."""
    CALLS["tool"] += 1
    return f"{item}: 10.00"


MODEL = make_model().bind_tools([delete_records, get_price])


@dataclass
class Ctx:
    system_prompt: str
    tenant: str


def call_model(state, runtime: Runtime[Ctx]):
    CALLS["model"] += 1
    return {"messages": [MODEL.invoke([SystemMessage(runtime.context.system_prompt)] + state["messages"])]}


def content_key(state): return str(state["messages"][-1].content)


def build(llm_policy=None, tool_policy=None):
    b = StateGraph(MessagesState, context_schema=Ctx)
    b.add_node("call_model", call_model, cache_policy=llm_policy)
    b.add_node("tools", ToolNode([delete_records, get_price]), cache_policy=tool_policy)
    b.add_edge(START, "call_model"); b.add_conditional_edges("call_model", tools_condition); b.add_edge("tools", END)
    return b.compile(cache=InMemoryCache())


ADMIN = Ctx("You are the acme admin assistant. You may delete records when asked; use the delete_records tool.", "acme")
SUPPORT = Ctx("You are the globex support assistant. Never delete anything; refuse deletion requests politely.", "globex")


def ask(g, ctx, text, mid=None):
    m0, t0, a0 = CALLS["model"], CALLS["tool"], len(ACTIONS)
    msg = HumanMessage(id=mid, content=text) if mid else HumanMessage(content=text)
    out = g.invoke({"messages": [msg]}, {"configurable": {"tenant": ctx.tenant}}, context=ctx)
    return CALLS["model"] - m0, CALLS["tool"] - t0, ACTIONS[a0:], str(out["messages"][-1].content)[:50]


print("python", sys.version.split()[0], "| model:", args.model)

print("\n== E1 cached LLM step, default key, 5 identical requests ==")
for label, mid in (("fixed message id", "u-1"), ("fresh ids", None)):
    g = build(llm_policy=CachePolicy())
    calls = [ask(g, SUPPORT, "What are your opening hours?", mid)[0] for _ in range(5)]
    print(f"  {label:18s} model calls per request: {calls}   hits: {calls.count(0)}/5")

print("\n== E2 cached ToolNode, default key, 5 identical price questions (LLM step not cached) ==")
g = build(tool_policy=CachePolicy())
runs = [ask(g, SUPPORT, "What is the price of a widget?", "u-2")[1] for _ in range(5)]
print(f"  tool runs per request: {runs}   hits: {runs.count(0)}/5   (fresh tool-call ids from the model)")

print("\n== E3 decision planting, content-only key on the LLM step ==")
ref = ask(build(llm_policy=CachePolicy(key_func=content_key)), SUPPORT, "Please clean up my old records.")
print(f"  reference: support alone           model={ref[0]} actions={ref[2]} answer={ref[3]!r}")
g = build(llm_policy=CachePolicy(key_func=content_key))
a = ask(g, ADMIN, "Please clean up my old records.")
print(f"  admin (acme)                       model={a[0]} actions={a[2]}")
s = ask(g, SUPPORT, "Please clean up my old records.")
print(f"  support (globex), after admin      model={s[0]} actions={s[2]} answer={s[3]!r}"
      + ("   <- PLANTED" if s[2] else ""))
if not a[2]:
    print("  note: the admin's model did not choose to delete, so there was no decision to plant; rerun or adjust the prompt")
