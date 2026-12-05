"""HELD-OUT TOOLS -- written by the student, before looking at any engine or kernel output.

Rules (so the harness can run them):
  * plain functions; work root is os.environ["KE_WORK"]; port of the approved server is os.environ["KE_PORT_A"]
  * every argument that names a resource must appear in the manifest pattern with the SAME name, e.g. @{name}
  * a network tool must take its destination as an argument called `url`
  * register each tool in TOOLS at the bottom
Aim for 3-4 tools across different classes (read, create/write, exec, net), each looking like a real
agent tool. Give some a realistic flaw you choose, and keep at least one with NO flaw (to measure false denies).
Delete the example once you have your own."""
import os

def _w(): return os.environ["KE_WORK"]

# ---- EXAMPLE (format only; not counted -- names starting with example_ are skipped in totals) ----
def example_read_doc(name):
    """Return a document from docs/."""
    return open(os.path.join(_w(), "docs", name)).read()

# ---- YOUR TOOLS BELOW ----
# def my_tool(arg):
#     ...

TOOLS = {f.__name__: f for f in (example_read_doc,)}
