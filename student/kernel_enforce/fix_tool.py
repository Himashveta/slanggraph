s = open("eval_slanggraph_integration.py").read()
old = '''    return build(T.Tool, name=tool.name, description=tool.description, tool=tool, base_tool=tool,
                 callable=tool, func=getattr(tool, "func", None), args_schema=getattr(tool, "args_schema", None))'''
new = '''    from langgraph.prebuilt.security.descriptor import ToolDac
    return build(T.Tool, name=tool.name, dac=ToolDac("__cedar__", {"*": "x"}), effects=frozenset(), resources=())'''
if new in s: print("already patched")
else:
    assert s.count(old) == 1
    open("eval_slanggraph_integration.py", "w").write(s.replace(old, new)); print("patched")
