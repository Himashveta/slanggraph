# Student work: slangGraph tool security (CSE 544, Fall 2026)

Himashveta Kumar (hkk5340@psu.edu), Penn State, CSE 544 with Dr. Arslan Khan.

This directory holds all of my code for the course project. The rest of the repository is the slangGraph /
LangGraph code base the project builds on; I did not change it except where a README below says so.

| Directory | What it is | Start here |
|---|---|---|
| [`cache_audit/`](cache_audit/) | **Main contribution.** Attacks on LangGraph's node cache (decision planting between agents and assistants, cross-user leaks on LangGraph Server, flooding, TTL, cached failures, degradation), the measurement tools (`keyprobe.py`, `availprobe.py`), the defense investigation and a prototype fix for LangGraph 1.3.3. | [`cache_audit/README.md`](cache_audit/README.md) |
| [`policy_inference/`](policy_inference/) | Earlier part: inferring a tool's authorization policy from its code and rating how faithfully slangGraph's policy language can express it, evaluated against hand-reviewed ground truth. | [`policy_inference/README.md`](policy_inference/README.md) |
| [`kernel_enforce/`](kernel_enforce/) | Earlier part: lowering a tool's declared grants to Landlock and seccomp, and measuring what the kernel layer does and does not stop. | [`kernel_enforce/README.md`](kernel_enforce/README.md) |

## Quick start

```bash
git clone https://github.com/Himashveta/slanggraph.git && cd slanggraph
git checkout himashveta/policy-inference
cd student/cache_audit/agent_server && ./run_server_test.sh     # main server result, about 1 minute
```

Requirements: Linux, Python 3.10+, [`uv`](https://docs.astral.sh/uv/). No API keys are needed; every
experiment uses a deterministic stand-in instead of an LLM. Each directory's README lists every script, the
environment it runs in, the result file it produced and the line to look for.

## Notes

- Result files (`results_*.txt`) are the outputs reported in the paper, committed as they were produced.
- The cache findings affect the current LangGraph release and are being reported privately to its maintainers;
  please keep this repository private until that report is answered.
- Use of AI assistance is described in the report's statements section.
