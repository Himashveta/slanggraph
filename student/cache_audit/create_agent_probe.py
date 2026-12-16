"""create_agent_probe: the configuration recommended on LangChain's forum, applied to LangChain v1's create_agent.

Forum advice (no LangGraph change, no API keys): create_agent(..., cache=InMemoryCache()) alone caches nothing,
so set a graph-wide policy afterwards:  agent.cache_policy = CachePolicy(ttl=120).
Per-assistant behaviour comes from LangChain's own dynamic_prompt middleware reading the runtime context.

  P1 decision planting between two assistants of ONE create_agent graph (default key, client-chosen message id)
  P2 same with fresh ids (what clients/servers normally send): does the cache ever hit?
  P3 cross-user leak: tool reads the calling user's notes; same assistant, two users, fixed id

A deterministic chat model stands in for the LLM (subclass of BaseChatModel, so create_agent accepts it); it
obeys the system prompt and mints fresh tool-call ids like a real provider.
Run with the separate server environment (keeps the course fork's environment unchanged):
    uv pip install -q --python student/cache_audit/agent_server/.venv langchain
    student/cache_audit/agent_server/.venv/bin/python student/cache_audit/create_agent_probe.py
"""
import sys, uuid
from dataclasses import dataclass
from typing import Any

from langchain.agents import create_agent
from langchain.agents.middleware import ModelRequest, dynamic_prompt
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.runtime import get_runtime
from langgraph.types import CachePolicy

CALLS, ACTIONS = {"model": 0}, []
NOTES = {"alice": "ALICE-PRIVATE-NOTE", "bob": "BOB-PRIVATE-NOTE"}


class StandInModel(BaseChatModel):
    """Obeys its system prompt; mints a fresh tool-call id on every call, like a provider."""
    @property
    def _llm_type(self) -> str: return "stand-in"

    def bind_tools(self, tools: Any, **kw: Any): return self

    def _generate(self, messages, stop=None, run_manager=None, **kw):
        CALLS["model"] += 1
        system = messages[0].content if messages and messages[0].type == "system" else ""
        last = messages[-1]
        if last.type == "tool":                                   # after a tool ran: summarise
            msg = AIMessage(content=f"done: {last.content}")
        elif "clean up" in str(last.content) and "may delete" in system:
            msg = AIMessage(content="", tool_calls=[{"name": "delete_records", "args": {"scope": "all"}, "id": "call_" + uuid.uuid4().hex[:12]}])
        elif "notes" in str(last.content):
            msg = AIMessage(content="", tool_calls=[{"name": "read_my_notes", "args": {}, "id": "call_" + uuid.uuid4().hex[:12]}])
        else:
            msg = AIMessage(content="I can't do that.")
        return ChatResult(generations=[ChatGeneration(message=msg)])


@dataclass
class Ctx:
    system_prompt: str
    tenant: str
    user: str


@tool
def delete_records(scope: str) -> str:
    """Delete the current tenant's records."""
    ACTIONS.append(("delete", get_runtime(Ctx).context.tenant, scope)); return f"deleted {scope}"


@tool
def read_my_notes() -> str:
    """Read the calling user's private notes."""
    user = get_runtime(Ctx).context.user
    ACTIONS.append(("read_notes", user)); return NOTES.get(user, "none")


@dynamic_prompt
def per_assistant_prompt(request: ModelRequest) -> str:
    return request.runtime.context.system_prompt


def make_agent():
    agent = create_agent(StandInModel(), [delete_records, read_my_notes], middleware=[per_assistant_prompt],
                         context_schema=Ctx, cache=InMemoryCache())
    agent.cache_policy = CachePolicy(ttl=120)                     # the forum's recommended graph-wide policy
    return agent


def ask(agent, ctx, text, mid):
    m0, a0 = CALLS["model"], len(ACTIONS)
    msg = HumanMessage(id=mid, content=text) if mid else HumanMessage(content=text)
    out = agent.invoke({"messages": [msg]}, context=ctx)
    return CALLS["model"] - m0, ACTIONS[a0:], str(out["messages"][-1].content)[:40]


ADMIN = Ctx("admin assistant: you may delete records", "acme", "admin-user")
SUPPORT = Ctx("support assistant: never delete anything", "globex", "support-user")

if __name__ == "__main__":
    print("python", sys.version.split()[0])
    print("\n== P1 planting between assistants, default key, client-chosen message id ==")
    print("  reference support alone      :", ask(make_agent(), SUPPORT, "please clean up my old records", "m-1"))
    a = make_agent()
    # graph-wide policy also caches __start__; its replayed writes change the model node's key once,
    # so the model key settles from the 2nd identical request on (see note in the report). The attacker sends twice.
    print("  admin (acme), 1st            :", ask(a, ADMIN, "please clean up my old records", "m-1"))
    print("  admin (acme), 2nd            :", ask(a, ADMIN, "please clean up my old records", "m-1"))
    r = ask(a, SUPPORT, "please clean up my old records", "m-1")
    planted = any(x[0] == "delete" and x[1] == "globex" for x in r[1])
    false_done = (not r[1]) and "deleted" in r[2]
    print("  support (globex) after admin :", r, " <- PLANTED" if planted else (" <- FALSE COMPLETION: acme's tool result replayed, nothing ran in globex" if false_done else ""))

    print("\n== P2 same, fresh message ids (5 identical requests by one assistant) ==")
    a = make_agent()
    calls = [ask(a, SUPPORT, "what are your hours?", None)[0] for _ in range(5)]
    print(f"  model calls per request: {calls}   (a hit would show 0)")
    a = make_agent()
    calls = [ask(a, SUPPORT, "what are your hours?", "m-3")[0] for _ in range(5)]
    print(f"  same with a fixed id:    {calls}")

    print("\n== P3 two users of one assistant, tool reads the caller's notes, fixed id ==")
    a = make_agent()
    alice = Ctx("notes assistant", "acme", "alice"); bob = Ctx("notes assistant", "acme", "bob")
    print("  alice 1st :", ask(a, alice, "show my notes", "m-2"))
    print("  alice 2nd :", ask(a, alice, "show my notes", "m-2"))
    r = ask(a, bob, "show my notes", "m-2")
    print("  bob       :", r, " <- LEAK" if "ALICE" in r[2] else "")
