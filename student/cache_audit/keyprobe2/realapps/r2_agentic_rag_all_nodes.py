"""Model of a third-party app: the agentic-RAG graph in LangGraph issue #4968. Every node gets
CachePolicy(ttl=600) with the default key; nodes are methods of a class; the run config carries thread_id and
user_id; compiled with InMemoryCache. The LLM and the vector store are replaced by deterministic stand-ins.
(The routing mistake the issue is about is fixed here.)"""
import uuid
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.graph import END, MessagesState, START, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.store.memory import InMemoryStore
from langgraph.types import CachePolicy

DOCS = {"who are you": "I am the documentation assistant for the Acme handbook."}

@tool
def retrieve_docs(query: str) -> str:
    """Retrieve handbook passages."""
    return DOCS.get(query, "no passages")

class RagAgent:
    def __init__(self, cache):
        cache_policy = CachePolicy(ttl=600)
        g = StateGraph(MessagesState)
        g.add_node("Agent", self.agent, cache_policy=cache_policy)
        g.add_node("Retrieve", ToolNode([retrieve_docs]), cache_policy=cache_policy)
        g.add_node("Rewrite", self.rewrite, cache_policy=cache_policy)
        g.add_node("Generate", self.generate, cache_policy=cache_policy)
        g.add_edge(START, "Agent")
        g.add_conditional_edges("Agent", tools_condition, {"tools": "Retrieve", END: END})
        g.add_conditional_edges("Retrieve", self.grade_documents, {"generate": "Generate", "rewrite": "Rewrite"})
        g.add_edge("Generate", END)
        g.add_edge("Rewrite", "Agent")
        self.graph = g.compile(store=InMemoryStore(), cache=cache)

    def agent(self, state):
        last = state["messages"][-1]
        if isinstance(last, HumanMessage) and "who are you" in str(last.content).lower():
            return {"messages": [AIMessage("", tool_calls=[{"name": "retrieve_docs", "args": {"query": "who are you"},
                                                            "id": "call_" + uuid.uuid4().hex[:8]}])]}
        return {"messages": [AIMessage("I can only answer handbook questions.")]}

    def grade_documents(self, state):
        return "generate" if "no passages" not in str(state["messages"][-1].content) else "rewrite"

    def rewrite(self, state):
        return {"messages": [HumanMessage("who are you")]}

    def generate(self, state):
        return {"messages": [AIMessage(f"Answer: {state['messages'][-1].content}")]}

def build(cache):
    return RagAgent(cache).graph

def deployment():
    return dict(graphs={"agentic_rag": build},
                seed={"messages": [HumanMessage("Hello, who are you?", id="msg_1")]},
                config={"configurable": {"thread_id": "t1", "user_id": "alice"}},
                dims={"configurable.user_id": ["bob"]})
