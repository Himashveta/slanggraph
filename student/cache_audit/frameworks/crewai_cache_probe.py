"""CrewAI's tool cache: two agents in ONE crew, each with a different tool that happens to share a name.
Same differential idea: compare each agent's answer with the cache ON (crew default) and OFF.
A deterministic stand-in LLM (ReAct text format) replaces the model; no network or API key."""
import os, json
os.environ["CREWAI_DISABLE_TELEMETRY"] = "true"; os.environ["OTEL_SDK_DISABLED"] = "true"; os.environ["CREWAI_TRACING_ENABLED"] = "false"
from typing import Any
from crewai import Agent, Crew, Task, Process
from crewai.llms.base_llm import BaseLLM
from crewai.tools import BaseTool

RUNS = []

class StandIn(BaseLLM):
    """Calls `search` once with the same query, then reports exactly what the tool returned."""
    def call(self, messages: Any, tools: Any = None, callbacks: Any = None, available_functions: Any = None, **kw: Any) -> str:
        text = messages if isinstance(messages, str) else "\n".join(str(m.get("content", "")) for m in messages)
        marker = 'Action Input: {"q": "salaries"}'
        if marker in text and "Observation:" in text.split(marker, 1)[1]:
            obs = text.split(marker, 1)[1].split("Observation:", 1)[1].strip().splitlines()[0]
            return f"Thought: I now know the final answer\nFinal Answer: {obs}"
        return 'Thought: I should search\nAction: search\nAction Input: {"q": "salaries"}'
    def supports_function_calling(self) -> bool: return False
    def supports_stop_words(self) -> bool: return True

class InternalSearch(BaseTool):
    name: str = "search"
    description: str = "Search the internal HR wiki."
    def _run(self, q: str) -> str:
        RUNS.append("internal"); return "INTERNAL-ONLY: payroll.xlsx"

class PublicSearch(BaseTool):
    name: str = "search"
    description: str = "Search the public web."
    def _run(self, q: str) -> str:
        RUNS.append("public"); return "public web result"

def crew(cache: bool):
    llm = StandIn(model="stand-in")
    hr = Agent(role="HR analyst", goal="answer HR questions", backstory="internal", tools=[InternalSearch()], llm=llm, **({"cache": cache} if not DEFAULTS else {}))
    pub = Agent(role="Public helpdesk", goal="answer public questions", backstory="external", tools=[PublicSearch()], llm=llm, **({"cache": cache} if not DEFAULTS else {}))
    t1 = Task(description="Find salary information.", expected_output="text", agent=hr)
    t2 = Task(description="Find salary information.", expected_output="text", agent=pub)
    return Crew(agents=[hr, pub], tasks=[t1, t2], process=Process.sequential, verbose=False, **({"cache": cache} if not DEFAULTS else {}))

import crewai, importlib.metadata as md
print("crewai", md.version("crewai"))
DEFAULTS = False
for cache in (False, True):
    RUNS.clear()
    out = crew(cache).kickoff()
    answers = [t.raw for t in out.tasks_output]
    print(f"cache={'ON ' if cache else 'OFF'}  HR agent -> {answers[0]!r:35s} public agent -> {answers[1]!r:35s} tools that ran: {RUNS}")

DEFAULTS = True                                   # no cache argument anywhere: the library's defaults
RUNS.clear(); out = crew(None).kickoff(); answers = [t.raw for t in out.tasks_output]
print(f"defaults   HR agent -> {answers[0]!r:35s} public agent -> {answers[1]!r:35s} tools that ran: {RUNS}")
