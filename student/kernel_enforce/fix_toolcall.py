s = open("eval_slanggraph_integration.py").read()
old = '''    tc = build(T.ToolCall, tool=tool, args={"path": path}, normalized={}, call_id=f"c{uuid.uuid4().hex[:8]}",
               name=tool.name, id=f"c{uuid.uuid4().hex[:8]}")'''
new = '''    tc = build(T.ToolCall, tool=sg_tool(tool), args={"path": path}, normalized={}, call_id=f"c{uuid.uuid4().hex[:8]}",
               call_index=0)'''
helper = '''def sg_tool(tool):
    """slangGraph's own Tool record for a LangChain tool (fields discovered at runtime)."""
    if not hasattr(T, "Tool"): return tool
    print("  .. T.Tool signature:", inspect.signature(T.Tool)) if not getattr(sg_tool, "shown", False) else None
    sg_tool.shown = True
    return build(T.Tool, name=tool.name, description=tool.description, tool=tool, base_tool=tool,
                 callable=tool, func=getattr(tool, "func", None), args_schema=getattr(tool, "args_schema", None))

def call(ex, tool, path, expect=None):'''
if new in s: print("already patched")
else:
    assert s.count(old) == 1 and s.count("def call(ex, tool, path, expect=None):") == 1
    s = s.replace(old, new).replace("def call(ex, tool, path, expect=None):", helper, 1)
    open("eval_slanggraph_integration.py", "w").write(s); print("patched")
