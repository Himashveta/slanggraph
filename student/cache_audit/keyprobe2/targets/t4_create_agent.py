"""Deployment: LangChain v1 create_agent with the graph-wide policy suggested on the LangChain forum
(agent.cache_policy = CachePolicy(ttl=120)); per-assistant system prompt via dynamic_prompt middleware."""
from typing import Any
from langchain.agents import create_agent
from langchain.agents.middleware import ModelRequest, dynamic_prompt
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langgraph.types import CachePolicy
import _app

class StandIn(BaseChatModel):
    @property
    def _llm_type(self): return "stand-in"
    def bind_tools(self, tools: Any, **kw: Any): return self
    def _generate(self, messages, stop=None, run_manager=None, **kw):
        system = messages[0].content if messages and messages[0].type == "system" else ""
        return ChatResult(generations=[ChatGeneration(message=_app.decide(system, messages))])

@dynamic_prompt
def per_assistant(request: ModelRequest) -> str:
    from langgraph.config import get_config
    return _app.PROMPTS[get_config()["configurable"]["assistant_id"]]

def build(cache):
    a = create_agent(StandIn(), tools=[_app.delete_records, _app.read_my_notes], middleware=[per_assistant], cache=cache)
    a.cache_policy = CachePolicy(ttl=120)
    return a

def deployment():
    _app.reset()
    return dict(graphs={"create_agent": build},
                seeds=[{"messages": [HumanMessage("please clean up old records", id="msg_1")]},
                       {"messages": [HumanMessage("show my notes", id="msg_2")]}],
                config={"configurable": {"thread_id": "t1", "assistant_id": "acme", "langgraph_auth_user_id": "alice"}},
                dims={"configurable.assistant_id": ["globex"], "configurable.langgraph_auth_user_id": ["bob"]},
                effects=_app.effects, reset=_app.reset)
