"""prevalence: how do public LangGraph projects use the node cache?

Searches public GitHub code for LangGraph cache usage, downloads each matching file, and classifies it with
simple patterns.  Reports ONLY aggregate counts (no repository names are printed); the per-file CSV stays local.

Auth: GitHub's code-search API needs a token.  Either `gh auth login` once, or export GITHUB_TOKEN.
Run:  python3 student/cache_audit/prevalence.py            (plain python3 is enough: standard library only)
"""
import csv, json, os, re, subprocess, sys, time, urllib.error, urllib.parse, urllib.request
from collections import Counter
from pathlib import Path

OUT = Path(__file__).resolve().parent / "prevalence_files.csv"          # local only; do not publish repo names
QUERIES = [
    '"CachePolicy(" language:Python',
    '"cache_policy=" "StateGraph" language:Python',
    '"set_node_defaults" "cache_policy" language:Python',
]
EXCLUDE_OWNERS = {"langchain-ai"}


def token():
    if os.environ.get("GITHUB_TOKEN"):
        return os.environ["GITHUB_TOKEN"]
    try:
        return subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        sys.exit("No GitHub token: run `gh auth login` or export GITHUB_TOKEN=...")


TOKEN = token()


def api(url, accept="application/vnd.github+json"):
    for attempt in range(6):
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {TOKEN}", "Accept": accept,
                                                   "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "cache-prevalence-study"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):                       # rate limit: wait and retry
                wait = int(e.headers.get("Retry-After", "0") or 0) or 65
                print(f"  rate limited, waiting {wait}s", file=sys.stderr); time.sleep(wait); continue
            if e.code == 404:
                return None
            raise
    return None


def search(q):
    hits = []
    for page in range(1, 11):                              # the API returns at most 1000 results
        url = "https://api.github.com/search/code?" + urllib.parse.urlencode({"q": q, "per_page": 100, "page": page})
        data = api(url)
        if not data:
            break
        items = json.loads(data).get("items", [])
        hits += [(i["repository"]["full_name"], i["path"], i["sha"], i["repository"].get("fork", False)) for i in items]
        if len(items) < 100:
            break
        time.sleep(7)                                      # code search allows ~10 requests per minute
    return hits


LLM_NAME = re.compile(r"(agent|llm|model|chat|generate|assistant|reason|plan)", re.I)


def classify(src):
    # heuristic: an add_node(...) call written on one line that also sets cache_policy
    node_lines = [l for l in src.splitlines() if "add_node(" in l and "cache_policy" in l]
    cached_nodes = [m.group(1) for l in node_lines if (m := re.search(r"add_node\(\s*['\"]([^'\"]+)", l))]
    return {
        "uses_cachepolicy": "CachePolicy" in src,
        "graph_wide_default": bool(re.search(r"set_node_defaults\([^)]*cache_policy", src, re.S)),
        "custom_key_func": "key_func" in src,
        "ttl_set": bool(re.search(r"CachePolicy\([^)]*ttl\s*=", src)),
        "backend_inmemory": "InMemoryCache" in src,
        "backend_sqlite": "SqliteCache" in src,
        "backend_redis": "RedisCache" in src,
        "llm_like_node_cached": any(LLM_NAME.search(n) for n in cached_nodes),
        "toolnode_cached": any("ToolNode" in l for l in node_lines) or any(n.lower().startswith("tool") for n in cached_nodes),
        "per_run_identity_in_file": bool(re.search(r"langgraph_auth_user|user_id|tenant|context_schema|assistant_id", src)),
    }


def main():
    seen = {}
    for q in QUERIES:
        print(f"search: {q}", file=sys.stderr)
        for repo, path, sha, fork in search(q):
            if repo.split("/")[0] in EXCLUDE_OWNERS or fork:
                continue
            seen.setdefault((repo, path), sha)
    print(f"{len(seen)} files in {len({r for r, _ in seen})} repositories", file=sys.stderr)

    rows, server_repos = [], {}
    for (repo, path), sha in sorted(seen.items()):
        raw = api(f"https://api.github.com/repos/{repo}/contents/{urllib.parse.quote(path)}", accept="application/vnd.github.raw")
        if raw is None:
            continue
        c = classify(raw.decode("utf-8", "replace"))
        if not c["uses_cachepolicy"]:
            continue
        if repo not in server_repos:                       # deployable on LangGraph Server?
            server_repos[repo] = api(f"https://api.github.com/repos/{repo}/contents/langgraph.json") is not None
        c["repo_has_langgraph_json"] = server_repos[repo]
        rows.append({"repo": repo, "path": path, **c})

    with OUT.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["repo"]); w.writeheader(); w.writerows(rows)

    repos = {r["repo"] for r in rows}
    print(f"\nfiles that use CachePolicy: {len(rows)}   repositories: {len(repos)}")
    for k in [k for k in (rows[0] if rows else {}) if k not in ("repo", "path", "uses_cachepolicy")]:
        files = sum(r[k] for r in rows)
        rep = len({r["repo"] for r in rows if r[k]})
        print(f"  {k:28s} files={files:4d} ({files / max(len(rows), 1):5.0%})   repos={rep:4d} ({rep / max(len(repos), 1):5.0%})")
    risky = {r["repo"] for r in rows if (r["llm_like_node_cached"] or r["toolnode_cached"] or r["graph_wide_default"])
             and r["per_run_identity_in_file"]}
    print(f"\nrepos caching an LLM/tool step (or graph-wide) AND handling per-run identity in the same file: {len(risky)}")
    print(f"  ...of which deployable on LangGraph Server (langgraph.json at root): {len(risky & {r for r, v in server_repos.items() if v})}")
    print(f"\nper-file details (local only): {OUT}")


if __name__ == "__main__":
    main()
