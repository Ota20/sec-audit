"""Análise conservadora de dados sensíveis enviados a logs em Python."""
import ast
import re

SENSITIVE = re.compile(r"(?:password|passwd|secret|senha|api_?key|access_?token|authorization|private_?key)", re.I)


def leaks(text, names=()):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return set()
    hits = set()
    names = frozenset(names)

    def block(body, tracked):
        def sensitive(expr):
            for node in ast.walk(expr):
                if isinstance(node, ast.Name) and node.id in tracked:
                    return True
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("get", "getenv"):
                    key = node.args[0] if node.args else None
                elif isinstance(node, ast.Subscript):
                    key = node.slice
                else:
                    continue
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    if SENSITIVE.search(key.value) or key.value in names:
                        return True
            return False
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                block(stmt.body, set())
                continue
            if isinstance(stmt, ast.Assign):
                tainted = sensitive(stmt.value)
                for key in stmt.targets:
                    if isinstance(key, ast.Name):
                        (tracked.add if tainted else tracked.discard)(key.id)
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                call = stmt.value
                fn = call.func
                if ((isinstance(fn, ast.Name) and fn.id == "print") or
                    (isinstance(fn, ast.Attribute) and fn.attr in ("info", "debug", "warning", "error", "critical"))):
                    if sensitive(call):
                        hits.add(call.lineno)
            for attr in ("body", "orelse", "finalbody"):
                if hasattr(stmt, attr):
                    block(getattr(stmt, attr), tracked.copy())
    block(tree.body, set())
    return hits


def learn(rows, known):
    """Aprende nomes literais com validação independente por exemplo."""
    if not isinstance(rows, list) or not rows:
        raise ValueError
    candidates, seen = set(), set()
    for r in rows:
        key = r["key"]
        if not re.fullmatch("[A-Z][A-Z0-9_]{3,63}", key) or r["split"] not in ("train", "test"):
            raise ValueError
        if type(r["sensitive"]) is not bool or r["id"] in seen:
            raise ValueError
        seen.add(r["id"])
        if r["sensitive"] and r["split"] == "train":
            candidates.add(key)
    accepted = set(known)
    for key in candidates:
        examples = [r for r in rows if r["key"] == key]
        if all(r["sensitive"] for r in examples) and all(
                sum(r["split"] == split for r in examples) >= 2 for split in ("train", "test")):
            accepted.add(key)
    if len(accepted) > 256:
        raise ValueError
    return sorted(accepted)
