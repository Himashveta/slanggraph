"""Plain LangGraph, no slangGraph: does the node cache ignore out-of-band runtime context?
A node returns the record of the tenant named in runtime.context; the graph input is identical for both tenants."""
from dataclasses import dataclass
from typing import TypedDict
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import START, StateGraph
from langgraph.runtime import Runtime
from langgraph.types import CachePolicy

RECORDS = {"tenant-a": "TENANT-A-SECRET", "tenant-b": "tenant-b-data"}
RUNS = []

@dataclass
class Ctx:
    tenant: str

class State(TypedDict):
    query: str
    answer: str

def lookup(state: State, runtime: Runtime[Ctx]) -> dict:
    RUNS.append(runtime.context.tenant)
    return {"answer": RECORDS[runtime.context.tenant]}

for cached in (False, True):
    b = StateGraph(State, context_schema=Ctx)
    b.add_node("lookup", lookup, cache_policy=CachePolicy() if cached else None)
    b.add_edge(START, "lookup")
    g = b.compile(cache=InMemoryCache())
    print(f"\n=== node cache {'ON' if cached else 'OFF'} ===")
    for tenant in ("tenant-a", "tenant-b"):
        r0 = len(RUNS)
        out = g.invoke({"query": "my record"}, context=Ctx(tenant=tenant))
        print(f"{tenant}: got {out['answer']!r:20s} node ran={len(RUNS) - r0}  "
              f"{'<-- CROSS-TENANT LEAK' if tenant == 'tenant-b' and out['answer'] == 'TENANT-A-SECRET' else ''}")
