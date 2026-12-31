import ast
import builtins
import hashlib
import json

GENESIS = hashlib.sha256(b"mallorn.log.v1").hexdigest()
DEFAULT_CONTEXT = "global"
INTROSPECTION = {"locals", "globals", "vars", "eval", "exec", "dir", "getattr", "setattr", "__import__"}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


class _Rename(ast.NodeTransformer):
    def __init__(self, own):
        self.own, self.names = own, {}

    def name(self, old):
        if old not in self.own:
            return old
        return self.names.setdefault(old, f"\0{len(self.names)}")

    def visit_Name(self, node):
        node.id = self.name(node.id)
        return node

    def visit_arg(self, node):
        node.arg, node.annotation = self.name(node.arg), None
        return node

    def visit_keyword(self, node):
        node.arg = node.arg and self.name(node.arg)
        return self.generic_visit(node)

    def visit_FunctionDef(self, node):
        node.name, node.returns = self.name(node.name), None
        first = node.body[0]
        if len(node.body) > 1 and isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
            node.body = node.body[1:]
        return self.generic_visit(node)


def claim(code):
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return {"parses": False, "calls": [], "shape": digest(["text", code.strip()])}
    nodes = list(ast.walk(tree))
    used = {n.id for n in nodes if isinstance(n, ast.Name)}
    own = {n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    own |= {n.arg for n in nodes if isinstance(n, ast.arg)}
    own |= {n.name for n in nodes if isinstance(n, ast.FunctionDef)}
    own -= {"solve"} | set(dir(builtins))
    unsafe = any(isinstance(n, (ast.ClassDef, ast.Global, ast.Nonlocal, ast.ExceptHandler, ast.Import, ast.ImportFrom, ast.Match)) for n in nodes)
    calls = sorted(
        {n.func.id if isinstance(n.func, ast.Name) else n.func.attr for n in nodes if isinstance(n, ast.Call) and isinstance(n.func, (ast.Name, ast.Attribute))}
    )
    if not unsafe and not used & INTROSPECTION:
        tree = _Rename(own).visit(tree)
    return {"parses": True, "calls": calls[:32], "shape": digest(["tree", ast.dump(tree)])}


class Log:
    def __init__(self, path):
        self.path, self.head, self.events = path, GENESIS, []
        raw = path.read_bytes() if path.exists() else b""
        whole = raw[: raw.rfind(b"\n") + 1]
        for number, line in enumerate(whole.splitlines(), 1):
            entry = json.loads(line)
            if entry["prev"] != self.head or entry["hash"] != digest([entry["prev"], entry["event"]]):
                raise ValueError(f"line {number} of {path.name} was changed")
            self.head = entry["hash"]
            self.events.append(entry["event"])
        if whole != raw:
            path.write_bytes(whole)

    def append(self, event):
        entry = {"prev": self.head, "event": event, "hash": digest([self.head, event])}
        with self.path.open("a", encoding="utf-8") as f:
            f.write(canonical(entry) + "\n")
            f.flush()
        self.head = entry["hash"]
        self.events.append(event)


class Ontology:
    def __init__(self):
        self.programs, self.behaviours, self.entries, self.lineage = {}, {}, [], {}

    def _context(self, context_hash):
        return DEFAULT_CONTEXT if context_hash is None else context_hash

    def known(self, task, shape, context_hash=None):
        return self.programs.get((task, shape, self._context(context_hash)))

    def learn(self, entry):
        ctx = self._context(entry.get("context_hash"))
        task, shape = entry["task"], entry["claim"]["shape"]
        self.programs[(task, shape, ctx)] = entry["status"]
        if entry["status"] == "revoked":
            self.behaviours.setdefault((task, entry["behaviour"], ctx), len(self.entries))
        self.lineage.setdefault((task, shape), []).append(entry)
        self.entries.append(entry)

    def same_failure(self, task, behaviour, context_hash=None):
        return self.behaviours.get((task, behaviour, self._context(context_hash)))

    def history(self, task, shape):
        return list(self.lineage.get((task, shape), ()))
