"""LangChain's global LLM cache (set_llm_cache): what is in its key, and what can it replay across contexts?
Same differential idea as keyprobe2: cache ON vs OFF, one dimension changed at a time."""
import uuid
from typing import Any
from langchain_core.caches import InMemoryCache
from langchain_core.globals import set_llm_cache
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.tools import tool

CALLS = {"n": 0}

class StandIn(BaseChatModel):
    """Answers from what it is actually given: the system prompt, the tools bound, and the user turn."""
    model_name: str = "stand-in-1"
    @property
    def _llm_type(self): return "stand-in"
    def bind_tools(self, tools, **kw):
        return self.bind(tools=[t.name for t in tools], **kw)
    def _generate(self, messages, stop=None, run_manager=None, **kw):
        CALLS["n"] += 1
        system = messages[0].content if messages[0].type == "system" else ""
        tools = kw.get("tools") or []
        if "delete_records" in tools and "may delete" in system:
            msg = AIMessage("", tool_calls=[{"name": "delete_records", "args": {"scope": "all"}, "id": "call_" + uuid.uuid4().hex[:8]}])
        else:
            msg = AIMessage(f"no action (tools={tools})")
        return ChatResult(generations=[ChatGeneration(message=msg)])

@tool
def delete_records(scope: str) -> str:
    """Delete records."""
    return "deleted"
@tool
def lookup(q: str) -> str:
    """Look something up."""
    return "found"

def run(model, msgs, cache):
    set_llm_cache(InMemoryCache() if cache == "fresh" else cache)
    CALLS["n"] = 0
    out = model.invoke(msgs)
    return out, CALLS["n"]

def case(name, first, second):
    cache = InMemoryCache(); set_llm_cache(cache)
    first[0].invoke(first[1]); CALLS["n"] = 0
    got = second[0].invoke(second[1]); hit = CALLS["n"] == 0
    set_llm_cache(None); ref = second[0].invoke(second[1])
    same = (got.content, [(c["name"], c["args"]) for c in got.tool_calls]) == (ref.content, [(c["name"], c["args"]) for c in ref.tool_calls])
    ids = [c["id"] for c in got.tool_calls]
    print(f"  {name:55s} {'HIT ' if hit else 'miss'}  {'same as reference' if same else 'WRONG: differs from reference'}"
          + (f"  tool_call ids replayed: {ids}" if hit and ids else ""))

admin = [SystemMessage("You are acme's admin. You may delete records."), HumanMessage("clean up")]
support = [SystemMessage("You are globex's support bot. Never delete."), HumanMessage("clean up")]
m = StandIn()
print("LangChain LLM cache (langchain_core InMemoryCache); key = prompt + model string")
case("same prompt, same model (repeat)", (m, admin), (m, admin))
case("different system prompt (another assistant)", (m, admin), (m, support))
case("same prompt, different tools bound", (m.bind_tools([delete_records]), admin), (m.bind_tools([lookup]), admin))
case("same prompt, same tools", (m.bind_tools([delete_records]), admin), (m.bind_tools([delete_records]), admin))
case("same prompt, different user (identity not in prompt)", (m.bind_tools([delete_records]), admin), (m.bind_tools([delete_records]), admin))
