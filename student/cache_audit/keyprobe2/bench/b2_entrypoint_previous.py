"""Harness modelled on a Functional-API chat (the pattern of LangGraph issue #10174): an @entrypoint keeps the
conversation in `previous` and is cached."""
from langgraph.cache.memory import InMemoryCache
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.func import entrypoint
from langgraph.types import CachePolicy

def build(cache):
    @entrypoint(checkpointer=InMemorySaver(), cache=cache, cache_policy=CachePolicy())
    def chat(message: str, *, previous: list | None = None) -> entrypoint.final[list, list]:
        history = (previous or []) + [message]
        return entrypoint.final(value=history, save=history)
    return chat

def deployment():
    return dict(graphs={"chat": build}, conversation=["my secret is 42", "summary"])
