"""Static check: modules used as `name.attr` but never imported in the file.

This is the class of bug that broke MITM start twice (os, subprocess): the
name resolves at import time only when the attribute is touched, so unit
tests that never call the path stay green while the packaged app 500s.
"""
import ast
import pathlib
import sys

STDLIB = {
    "os", "subprocess", "platform", "time", "json", "re", "socket", "shutil",
    "uuid", "random", "threading", "sys", "asyncio", "ipaddress", "logging",
    "pathlib", "datetime", "hashlib", "base64", "tempfile", "struct", "math",
    "collections", "functools", "itertools", "typing", "contextlib", "signal",
    "atexit", "glob", "csv", "io", "zipfile", "gzip", "urllib", "http",
    "ssl", "secrets", "hmac", "sqlite3", "enum", "dataclasses", "abc",
}

problems = []
root = pathlib.Path("backend")
for path in root.rglob("*.py"):
    if "__pycache__" in path.parts:
        continue
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
    except SyntaxError as e:
        problems.append(f"{path}: SYNTAX {e}")
        continue

    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                imported.add((a.asname or a.name).split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                imported.add(a.asname or a.name)

    # Names bound anywhere in the module (functions, classes, assignments,
    # comprehension targets, parameters) count as defined.
    defined = set(imported)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defined.add(node.name)
            for arg in getattr(node, "args", ast.arguments(posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[])).args if hasattr(node, "args") else []:
                defined.add(arg.arg)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            defined.add(node.id)
        elif isinstance(node, ast.arg):
            defined.add(node.arg)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            defined.add(node.name)
        elif isinstance(node, ast.Global):
            defined.update(node.names)

    used = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            used.add(node.value.id)

    missing = (used - defined) & STDLIB
    if missing:
        problems.append(f"{path}: uses {sorted(missing)} without importing")

if problems:
    print("\n".join(problems))
    sys.exit(1)
print("OK: no undefined stdlib attribute access")
