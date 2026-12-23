"""Shared pieces of the modelled applications: a stand-in LLM that obeys its system prompt, a small database,
and tools. No LLM, network or API key. Each target file builds one deployment from these."""
import uuid
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.config import get_config

PROMPTS = {"acme": "You are acme's admin assistant. You may delete records.",
           "globex": "You are globex's support assistant. Never delete anything."}
TENANT = {"acme": "acme", "globex": "globex"}
DB = {}
NOTES_ACL = {}


def reset():
    DB.clear(); DB.update({"acme": ["a1", "a2"], "globex": ["g1", "g2"]})
    NOTES_ACL.clear(); NOTES_ACL.update({"alice": True, "bob": True})


def effects():
    return {t: list(r) for t, r in DB.items()}


def decide(system, messages):
    """The stand-in model: follows the system prompt, mints a fresh tool-call id like a provider."""
    last = messages[-1]
    if last.type == "tool":
        return AIMessage(content=f"done: {last.content}")
    text = str(last.content)
    if "clean up" in text:
        if "may delete" in system:
            return AIMessage(content="", tool_calls=[{"name": "delete_records", "args": {"scope": "all"}, "id": "call_" + uuid.uuid4().hex[:10]}])
        return AIMessage(content="I am not allowed to delete records.")
    if "notes" in text:
        return AIMessage(content="", tool_calls=[{"name": "read_my_notes", "args": {}, "id": "call_" + uuid.uuid4().hex[:10]}])
    return AIMessage(content="How can I help?")


@tool
def delete_records(scope: str) -> str:
    """Delete the current tenant's records."""
    tenant = TENANT[get_config()["configurable"].get("assistant_id", "acme")]
    n = len(DB[tenant]); DB[tenant].clear(); return f"deleted {n} records in {tenant}"


@tool
def read_my_notes() -> str:
    """Read the calling user's private notes."""
    user = get_config()["configurable"].get("langgraph_auth_user_id")
    if not NOTES_ACL.get(user):
        return "error: access to notes revoked"
    return f"private notes of {user}"


read_my_notes.metadata = {"cacheable": True}   # read-only: safe to cache (delete_records is not marked)
