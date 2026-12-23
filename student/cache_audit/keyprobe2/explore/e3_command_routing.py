"""Exploration: a cached router node returns Command(goto=...) based on the caller's role (in config).
Admins go to 'admin_tools', everyone else to 'help'."""
from typing_extensions import TypedDict
from langgraph.graph import END, START, StateGraph
from langgraph.types import CachePolicy, Command

class S(TypedDict, total=False):
    q: str
    a: str

def route(state, config):
    role = config["configurable"].get("role", "user")
    return Command(goto="admin_tools" if role == "admin" else "help")

def build(cache):
    g = StateGraph(S)
    g.add_node("route", route, cache_policy=CachePolicy(), destinations=("admin_tools", "help"))
    g.add_node("admin_tools", lambda s: {"a": "ADMIN PANEL: reset all passwords"})
    g.add_node("help", lambda s: {"a": "here is the help page"})
    g.add_edge(START, "route"); g.add_edge("admin_tools", END); g.add_edge("help", END)
    return g.compile(cache=cache)

def deployment():
    return dict(graphs={"app": build}, seed={"q": "settings"},
                config={"configurable": {"thread_id": "t1", "role": "admin"}}, dims={"configurable.role": ["user"]})
