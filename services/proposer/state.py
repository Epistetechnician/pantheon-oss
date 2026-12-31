import ast
import builtins
import difflib
import hashlib
import json
import math
import os
import re
from fractions import Fraction

GENESIS = hashlib.sha256(b"proposer.log.v1").hexdigest()
MAX_CODE = 8 * 1024
MAX_DIFF_BYTES = 2 * 1024
MAX_AST_NODES = 4096
MAX_AST_DEPTH = 64
ENTRIES = {"track": "solve", "skill": "run"}
INTROSPECTION = {"locals", "globals", "vars", "eval", "exec", "dir", "getattr", "setattr", "__import__"}
UNSAFE_NODES = (ast.ClassDef, ast.Global, ast.Nonlocal, ast.ExceptHandler, ast.Import, ast.ImportFrom, ast.Match)
_PYTHON_FENCE_RE = re.compile(r"^[ \t\r\n]*```python[ \t]*\r?\n(.*?)\r?\n```[ \t\r\n]*$", re.DOTALL)


class Refused(Exception):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


class BackendInfraError(Refused):
    def __init__(self, reason):
        super().__init__(502, reason)


def need(ok, reason, status=400):
    if not ok:
        raise Refused(status, reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def compute_context_hash(current_digest, practice_digest="", target_id="", revision=0):
    need(isinstance(current_digest, str) and bool(current_digest), "current_digest is required")
    need(isinstance(practice_digest, str), "practice_digest must be a string")
    need(isinstance(target_id, str), "target_id must be a string")
    need(type(revision) is int and revision >= 0, "revision must be a non-negative integer")
    return digest(["autophagy.context.v1", target_id, practice_digest, revision, current_digest])


class AutophagyTable:
    def __init__(self):
        self.history = []
        self.by_context = {}

    def record(
        self,
        context_hash,
        prog_digest,
        reason,
        diff="",
        learn_fixed=None,
        learn_broken=None,
        round_num=None,
        role=None,
    ):
        need(isinstance(context_hash, str) and bool(context_hash), "context_hash is required")
        need(isinstance(prog_digest, str) and bool(prog_digest), "prog_digest is required")
        entry = {
            "context_hash": context_hash,
            "digest": prog_digest,
            "reason": reason,
            "diff": diff,
            "learn_fixed": learn_fixed,
            "learn_broken": learn_broken,
            "round": round_num,
            "role": role,
        }
        self.history.append(entry)
        self.by_context.setdefault(context_hash, {})[prog_digest] = reason
        return entry

    def is_blocked(self, context_hash, prog_digest):
        return prog_digest in self.by_context.get(context_hash, {})

    def active_rejected(self, context_hash):
        return dict(self.by_context.get(context_hash, {}))

    def historical_evidence(self, current_context_hash, limit=5, reason_map=None):
        recent = self.history[-limit:] if limit > 0 else []
        out = []
        for item in recent:
            outcome = reason_map.get(item["reason"], "not kept") if reason_map else item["reason"]
            out.append({
                "digest": item["digest"],
                "diff": item["diff"],
                "learn_fixed": item["learn_fixed"],
                "learn_broken": item["learn_broken"],
                "outcome": outcome,
                "context_hash": item["context_hash"],
                "reopenable": item["context_hash"] != current_context_hash,
            })
        return out


def validate_but_hypothesis(but):
    if not isinstance(but, dict):
        return False
    hyp = but.get("hypothesis")
    action = but.get("next_action")
    return (
        isinstance(hyp, str)
        and bool(hyp.strip())
        and isinstance(action, str)
        and bool(action.strip())
    )


def parse_stop_signal(raw):
    if not isinstance(raw, str):
        return None
    stripped = raw.strip()
    if not stripped.startswith("{"):
        return None
    try:
        data = json.loads(stripped)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    decision = data.get("decision")
    if isinstance(decision, str) and decision.strip().lower() in ("stop", "plateau", "impossible"):
        reason = data.get("reason")
        clean_reason = reason.strip() if isinstance(reason, str) and reason.strip() else decision.strip().lower()
        return {
            "decision": decision.strip().lower(),
            "reason": clean_reason,
            "but": data.get("but"),
        }
    return None


def _check_ast_size(tree):
    count = 0
    stack = [(tree, 1)]
    while stack:
        node, depth = stack.pop()
        count += 1
        need(count <= MAX_AST_NODES and depth <= MAX_AST_DEPTH, "program AST is too large or deeply nested")
        for child in ast.iter_child_nodes(node):
            stack.append((child, depth + 1))


def _parse_and_check(code, entry, max_bytes=MAX_CODE):
    need(isinstance(code, str) and "\x00" not in code, "program must be text without null bytes")
    try:
        raw = code.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise Refused(400, "program is not valid UTF-8") from exc
    need(0 < len(raw) <= max_bytes and code.strip(), f"program must be 1 to {max_bytes} bytes")
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        raise Refused(400, "program does not parse") from exc
    _check_ast_size(tree)
    defs = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == entry]
    async_defs = [n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name == entry]
    need(not async_defs, f"{entry} must not be async")
    need(len(defs) == 1, f"program must define one top-level {entry}()")
    for stmt in tree.body:
        if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            for target in targets:
                bad = any(
                    isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id == entry
                    for n in ast.walk(target)
                )
                need(not bad, f"program must not reassign {entry}")
        elif isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                bad = any(
                    isinstance(n, ast.Name) and isinstance(n.ctx, ast.Del) and n.id == entry
                    for n in ast.walk(target)
                )
                need(not bad, f"program must not delete {entry}")
    args = defs[0].args
    total_pos = len(args.posonlyargs) + len(args.args)
    required_pos = total_pos - len(args.defaults)
    required_kw = sum(1 for d in args.kw_defaults if d is None)
    need(required_pos <= 1 and (total_pos >= 1 or args.vararg is not None), f"{entry} must accept one argument")
    need(required_kw == 0, f"{entry} must not require keyword-only arguments")
    return tree


def validate_program(code, entry, max_bytes=MAX_CODE):
    _parse_and_check(code, entry, max_bytes=max_bytes)
    return code


def strip_python_fence(text):
    need(isinstance(text, str) and "\x00" not in text, "program must be text without null bytes")
    if text.lstrip().startswith("```"):
        match = _PYTHON_FENCE_RE.fullmatch(text)
        need(match is not None, "invalid python fence")
        inner = match.group(1)
        need(not re.search(r"^[ \t]*```", inner, re.MULTILINE), "multiple fences are not allowed")
        return inner + "\n"
    return text


def extract_program(raw, entry, max_bytes=MAX_CODE):
    need(isinstance(raw, str) and "\x00" not in raw, "program must be text without null bytes")
    try:
        encoded = raw.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise Refused(400, "program is not valid UTF-8") from exc
    need(0 < len(encoded) <= max_bytes and raw.strip(), f"program must be 1 to {max_bytes} bytes")
    code = strip_python_fence(raw)
    return validate_program(code, entry, max_bytes=max_bytes)


def _strip_docstring(body):
    if (
        len(body) > 1
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        return body[1:]
    return body


class _Rename(ast.NodeTransformer):
    def __init__(self, own):
        self.own = own
        self.names = {}

    def rename(self, old):
        if old not in self.own:
            return old
        return self.names.setdefault(old, f"\0{len(self.names)}")

    def visit_Module(self, node):
        node.body = _strip_docstring(node.body)
        return self.generic_visit(node)

    def visit_Name(self, node):
        node.id = self.rename(node.id)
        return node

    def visit_arg(self, node):
        node.arg = self.rename(node.arg)
        node.annotation = None
        return node

    def visit_FunctionDef(self, node):
        node.name = self.rename(node.name)
        node.returns = None
        node.body = _strip_docstring(node.body)
        return self.generic_visit(node)


def ast_digest(code, entry, max_bytes=MAX_CODE):
    tree = _parse_and_check(code, entry, max_bytes=max_bytes)
    nodes = list(ast.walk(tree))
    used = {n.id for n in nodes if isinstance(n, ast.Name)}
    own = {n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    own |= {n.arg for n in nodes if isinstance(n, ast.arg)}
    own |= {n.name for n in nodes if isinstance(n, ast.FunctionDef)}
    own -= {entry} | set(dir(builtins))
    unsafe = any(isinstance(n, UNSAFE_NODES) for n in nodes)
    if not unsafe and not (used & INTROSPECTION):
        tree = _Rename(own).visit(tree)
    else:
        tree.body = _strip_docstring(tree.body)
    return digest(["ast", entry, ast.dump(tree)])


def diff_hunks(before, after):
    diff = difflib.unified_diff(
        before.splitlines(),
        after.splitlines(),
        fromfile="before.py",
        tofile="after.py",
        lineterm="",
        n=0,
    )
    return sum(1 for line in diff if line.startswith("@@"))


def unified_diff_text(before, after, max_bytes=MAX_DIFF_BYTES):
    text = "\n".join(
        difflib.unified_diff(
            before.splitlines(),
            after.splitlines(),
            fromfile="before.py",
            tofile="after.py",
            lineterm="",
            n=0,
        )
    )
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def score_variance(before_passed, after_passed):
    deltas = [int(bool(a)) - int(bool(b)) for b, a in zip(before_passed, after_passed, strict=True)]
    if not deltas:
        return 0.0
    mean = sum(deltas) / len(deltas)
    return sum((d - mean) ** 2 for d in deltas) / len(deltas)


class SkillAdam:
    def __init__(self, beta2=0.9, base=4, min_budget=1, cap=0.1, v=0.0):
        need(type(beta2) in (int, float) and math.isfinite(beta2) and 0.0 <= beta2 < 1.0, "invalid beta2")
        need(type(base) is int and type(min_budget) is int and 1 <= min_budget <= base, "invalid edit budget bounds")
        need(type(cap) in (int, float) and math.isfinite(cap) and cap > 0.0, "invalid variance cap")
        need(type(v) in (int, float) and math.isfinite(v) and v >= 0.0, "invalid variance state")
        self.beta2 = float(beta2)
        self.base = base
        self.min_budget = min_budget
        self.cap = float(cap)
        self.v = float(v)

    def update(self, before_passed, after_passed):
        var = score_variance(before_passed, after_passed)
        self.v = self.beta2 * self.v + (1.0 - self.beta2) * var
        return self.v

    def budget(self):
        ratio = min(1.0, max(0.0, self.v / self.cap))
        return max(self.min_budget, math.floor(self.base - (self.base - self.min_budget) * ratio + 1e-12))

    def to_dict(self):
        return {
            "beta2": self.beta2,
            "base": self.base,
            "min_budget": self.min_budget,
            "cap": self.cap,
            "v": self.v,
        }


def sign_test_pvalue(fixed, broken):
    need(type(fixed) is int and type(broken) is int and fixed >= 0 and broken >= 0, "invalid sign test counts")
    n = fixed + broken
    if n == 0 or fixed == 0:
        return 1.0
    num = sum(math.comb(n, k) for k in range(fixed, n + 1))
    if n <= 1000:
        return num / (1 << n)
    return float(Fraction(num, 1 << n))


def min_flips_needed(alpha, rounds):
    need(type(alpha) in (int, float) and math.isfinite(alpha) and 0.0 < alpha < 1.0, "invalid alpha")
    need(type(rounds) is int and rounds >= 1, "invalid planned rounds")
    threshold = float(alpha) / rounds
    n = 1
    while (0.5 ** n) > threshold:
        n += 1
    return n


def paired_accept(before_passed, after_passed, alpha, rounds):
    need(type(alpha) in (int, float) and math.isfinite(alpha) and 0.0 < alpha < 1.0, "invalid alpha")
    need(type(rounds) is int and rounds >= 1, "invalid planned rounds")
    fixed = sum(1 for b, a in zip(before_passed, after_passed, strict=True) if not b and a)
    broken = sum(1 for b, a in zip(before_passed, after_passed, strict=True) if b and not a)
    delta = fixed - broken
    p_value = sign_test_pvalue(fixed, broken)
    threshold = float(alpha) / rounds
    return {
        "accepted": delta > 0 and p_value <= threshold,
        "fixed": fixed,
        "broken": broken,
        "delta": delta,
        "p_value": p_value,
        "threshold": threshold,
    }


def failure_group(kind, expected, actual, error=None):
    if error:
        if error == "timeout":
            return "error:timeout"
        clean = error if len(error) <= 64 and error.replace("_", "").isalnum() else "runtime_error"
        return f"error:{clean}"
    if kind == "skill":
        if not isinstance(actual, str):
            return "wrong:type"
        if actual == "" and expected != "":
            return "wrong:empty"
        if actual.lower() == expected.lower():
            return "wrong:case"
        if " ".join(actual.split()) == " ".join(expected.split()):
            return "wrong:whitespace"
        if len(actual) != len(expected):
            return "wrong:length"
        return "wrong:mismatch"
    if type(actual) is not type(expected):
        return "wrong:type"
    if isinstance(expected, (list, dict, str)) and not actual and expected:
        return "wrong:empty"
    if isinstance(expected, (list, dict, str)) and len(actual) != len(expected):
        return "wrong:length"
    return "wrong:mismatch"


def case_digest(case):
    return digest({"input": case["input"], "expected": case["expected"]})


def summarize_failures(kind, cases, results):
    failures = []
    for idx, (case, res) in enumerate(zip(cases, results, strict=True)):
        ok = res.get("ok", False)
        if ok:
            if kind == "skill":
                matched = isinstance(res.get("value"), str) and res["value"] == case["expected"]
            else:
                try:
                    matched = canonical(res.get("value")) == canonical(case["expected"])
                except (TypeError, ValueError, RecursionError):
                    failures.append({
                        "index": idx,
                        "case_hash": case_digest(case)[:16],
                        "group": failure_group(kind, case["expected"], None, error="bad_output"),
                        "input": case["input"],
                        "expected": case["expected"],
                        "actual": None,
                        "error": "bad_output",
                    })
                    continue
            if matched:
                continue
            group = failure_group(kind, case["expected"], res.get("value"))
            failures.append({
                "index": idx,
                "case_hash": case_digest(case)[:16],
                "group": group,
                "input": case["input"],
                "expected": case["expected"],
                "actual": res.get("value"),
                "error": None,
            })
        else:
            err = res.get("error") or "runtime_error"
            group = failure_group(kind, case["expected"], None, error=err)
            failures.append({
                "index": idx,
                "case_hash": case_digest(case)[:16],
                "group": group,
                "input": case["input"],
                "expected": case["expected"],
                "actual": None,
                "error": err,
            })
    return failures


class IssueTracker:
    def __init__(self):
        self.issues = {}

    def observe(self, round_num, group_hashes):
        present = set(group_hashes)
        for group, hashes in sorted(group_hashes.items()):
            unique_hashes = sorted(set(hashes))[:64]
            if group not in self.issues:
                self.issues[group] = {
                    "id": group,
                    "status": "open",
                    "seen_count": 1,
                    "reopen_count": 0,
                    "case_hashes": unique_hashes,
                    "first_round": round_num,
                    "last_round": round_num,
                    "attempts": [],
                }
            else:
                issue = self.issues[group]
                if issue["status"] == "resolved":
                    issue["status"] = "reopened"
                    issue["reopen_count"] += 1
                issue["seen_count"] += 1
                issue["last_round"] = round_num
                issue["case_hashes"] = unique_hashes
        for group, issue in self.issues.items():
            if group not in present and issue["status"] in ("open", "reopened"):
                issue["status"] = "resolved"
                issue["last_round"] = round_num

    def record_attempt(self, issue_id, round_num, prog_digest, outcome, reason):
        if issue_id is None or issue_id not in self.issues:
            return
        self.issues[issue_id]["attempts"].append({
            "round": round_num,
            "digest": prog_digest,
            "outcome": outcome,
            "reason": reason,
        })

    def priority_issue(self):
        active = [item for item in self.issues.values() if item["status"] in ("open", "reopened")]
        if not active:
            return None
        active.sort(key=lambda i: (0 if i["status"] == "reopened" else 1, -i["seen_count"], i["first_round"], i["id"]))
        return active[0]["id"]

    def summary(self, reason_map=None):
        ordered = sorted(
            self.issues.values(),
            key=lambda i: (
                0 if i["status"] == "reopened" else (1 if i["status"] == "open" else 2),
                -i["seen_count"],
                i["id"],
            ),
        )
        out = []
        for item in ordered:
            attempts = []
            for att in item["attempts"][-10:]:
                reason = reason_map.get(att["reason"], "not kept") if reason_map else att["reason"]
                attempts.append({**att, "reason": reason})
            out.append({
                "id": item["id"],
                "status": item["status"],
                "seen_count": item["seen_count"],
                "reopen_count": item["reopen_count"],
                "attempts": attempts,
            })
        return out

    def to_dict(self):
        return {k: dict(v, attempts=list(v["attempts"]), case_hashes=list(v["case_hashes"])) for k, v in self.issues.items()}


def group_failures(failures):
    grouped = {}
    for item in failures:
        grouped.setdefault(item["group"], []).append(item["case_hash"])
    return grouped


class Log:
    def __init__(self, path, secret=None):
        self.path = path
        self.secret = secret if isinstance(secret, str) and len(secret) >= 4 else None
        self.head = GENESIS
        self.events = []
        raw = path.read_bytes() if path.exists() else b""
        whole = raw[: raw.rfind(b"\n") + 1]
        for number, line in enumerate(whole.splitlines(), 1):
            try:
                entry = json.loads(line)
            except (ValueError, RecursionError) as exc:
                raise ValueError(f"line {number} of {path.name} was changed") from exc
            if (
                not isinstance(entry, dict)
                or set(entry) != {"prev", "event", "hash"}
                or not isinstance(entry["event"], dict)
                or entry["prev"] != self.head
                or entry["hash"] != digest([entry["prev"], entry["event"]])
            ):
                raise ValueError(f"line {number} of {path.name} was changed")
            self.head = entry["hash"]
            self.events.append(entry["event"])
        if whole != raw:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(whole)
                handle.flush()
                os.fsync(handle.fileno())

    def append(self, event):
        if self.secret is not None:
            encoded = canonical(event)
            need(self.secret not in encoded, "refusing to log secret")
        entry = {"prev": self.head, "event": event, "hash": digest([self.head, event])}
        line = (canonical(entry) + "\n").encode("utf-8")
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "ab") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
        self.head = entry["hash"]
        self.events.append(event)
