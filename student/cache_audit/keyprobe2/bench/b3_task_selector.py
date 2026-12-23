"""Harness modelled on a retrieval task (the pattern of LangGraph issue #9671): a cached @task takes a selector
that is either a metadata query (dict) or a list of document ids."""
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.func import entrypoint, task
from langgraph.types import CachePolicy

@task(cache_policy=CachePolicy())
def retrieve(*, selector):
    return ["doc-1", "doc-2"] if isinstance(selector, dict) else list(selector)

def build(cache):
    @entrypoint(checkpointer=InMemorySaver(), cache=cache)
    def workflow(selector):
        return retrieve(selector=selector).result()
    return workflow

def deployment():
    return dict(graphs={"retrieval": build}, conversation=[{}])
