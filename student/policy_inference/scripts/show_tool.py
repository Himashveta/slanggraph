"""Print selected functions/classes from a file with docstrings removed.

Usage: python show_tool.py FILE [NAME ...]   (no names = print everything)
"""
import ast
import sys

path, names = sys.argv[1], set(sys.argv[2:])
tree = ast.parse(open(path, encoding="utf-8").read())
for node in tree.body:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        if names and node.name not in names:
            continue
        if ast.get_docstring(node):
            node.body = node.body[1:] or [ast.Pass()]
        print(ast.unparse(node))
        print()
