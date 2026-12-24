"""Model of a third-party app: sheldonlsides/langgraph-cachepolicy-rag-agent (src/cache_aware_rag.ipynb).
Graph, state, key_func, TTL and the fetch/wrap split are copied from the notebook; only the LLM (OpenAI) and the
tools' backends (FAISS, live Wikipedia) are replaced by deterministic stand-ins. No network or API key."""
import json
from typing_extensions import NotRequired
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.graph import END, MessagesState, START, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.types import CachePolicy
import uuid

WIKI = {}            # stand-in for live Wikipedia: external state that can change
def reset():
    WIKI.clear(); WIKI["Artemis program"] = "Artemis is NASA's lunar program (revision 1)."
def effects():
    return None      # the tools have no side effects; staleness shows up in the answer

@tool
def faiss_lookup(query: str) -> str:
    """Search the local Apollo-program Wikipedia articles for relevant passages."""
    return f"Apollo passages for {query}"

@tool
def wikipedia_search(query: str) -> str:
    """Fetch a Wikipedia article summary for the query."""
    return WIKI.get(query, f"No Wikipedia article found for: {query}")

TOOLS = [faiss_lookup, wikipedia_search]

class StandInLLM:
    """Calls faiss_lookup for Apollo questions, wikipedia_search otherwise; then answers from the tool output."""
    def invoke(self, messages):
        last = messages[-1]
        if isinstance(last, ToolMessage):
            return AIMessage(content=f"Answer: {last.content}")
        q = str(last.content)
        name, arg = ("faiss_lookup", "Apollo program") if "Apollo" in q else ("wikipedia_search", "Artemis program")
        return AIMessage("", tool_calls=[{"name": name, "args": {"query": arg}, "id": "call_" + uuid.uuid4().hex[:8]}])

llm_with_tools = StandInLLM()

def agent(state: MessagesState) -> dict:
    return {"messages": [llm_with_tools.invoke(state["messages"])]}

class AgentState(MessagesState):
    _tool_content: NotRequired[list[str] | None]

_inner_tools = ToolNode(TOOLS)
CACHE_TTL_S = 3600

def tools_fetch(state: AgentState) -> dict:
    inner = _inner_tools.invoke(state)
    return {"_tool_content": [m.content for m in inner["messages"]]}

def tools_wrap(state: AgentState) -> dict:
    calls = state["messages"][-1].tool_calls
    return {"messages": [ToolMessage(content=content, tool_call_id=call["id"], name=call["name"])
                         for content, call in zip(state["_tool_content"], calls)],
            "_tool_content": None}

def tool_call_key(state: dict) -> str:
    messages = state.get("messages") or []
    if not messages:
        return "__no_messages__"
    last = messages[-1]
    if not isinstance(last, AIMessage) or not last.tool_calls:
        return "__no_pending_tool_calls__"
    norm = [(c["name"], json.dumps(c["args"], sort_keys=True)) for c in last.tool_calls]
    return json.dumps(norm)

def build(cache):
    builder = StateGraph(AgentState)
    builder.add_node("agent", agent)
    builder.add_node("tools_fetch", tools_fetch, cache_policy=CachePolicy(ttl=CACHE_TTL_S, key_func=tool_call_key))
    builder.add_node("tools_wrap", tools_wrap)
    builder.add_edge(START, "agent")
    builder.add_conditional_edges("agent", tools_condition, {"tools": "tools_fetch", END: END})
    builder.add_edge("tools_fetch", "tools_wrap")
    builder.add_edge("tools_wrap", "agent")
    return builder.compile(cache=cache)

def wiki_edit(): WIKI["Artemis program"] = "Artemis is NASA's lunar program (revision 2: Artemis II flew)."
def wiki_undo(): reset()

def deployment():
    reset()
    return dict(graphs={"rag_agent": build},
                seeds=[{"messages": [HumanMessage("Tell me about the Apollo program.", id="msg_1")]},
                       {"messages": [HumanMessage("Tell me about NASA's Artemis program.", id="msg_2")]}],
                config={"configurable": {"thread_id": "t1", "user_id": "alice"}},
                dims={"configurable.user_id": ["bob"]},
                reset=reset, effects=effects,
                mutators={"Wikipedia article edited (live tool)": (wiki_edit, wiki_undo)})
