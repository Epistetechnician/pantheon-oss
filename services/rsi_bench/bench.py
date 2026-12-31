import hashlib
import json
import random
import struct
from dataclasses import dataclass

FOREST_HEIGHT = 10
N_NODES = (1 << (FOREST_HEIGHT + 1)) - 1
BATCH_SIZE = 256
ROUNDS = 16
VLEN = 8
SCRATCH_SIZE = 1536
SEED = 20261231
MASK32 = 0xFFFFFFFF

SLOT_LIMITS = {
    "alu": 12,
    "valu": 6,
    "load": 2,
    "store": 2,
    "flow": 1,
}

HASH_STAGES = (
    ("+", 0x7ED55D16, "+", "<<", 12),
    ("^", 0xC761C23C, "^", ">>", 19),
    ("+", 0x165667B1, "+", "<<", 5),
    ("+", 0xD3A2646C, "^", "<<", 9),
    ("+", 0xFD7046C5, "+", "<<", 3),
    ("^", 0xB55A4F09, "^", ">>", 16),
)

FUSED_HASH_PARAMS = {
    0: (4097, 0x7ED55D16),
    2: (33, 0x165667B1),
    4: (9, 0xFD7046C5),
}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return sha256_hex(canonical(value))


def my_hash(val):
    a = val & MASK32
    for op1, c1, op2, op3, sh in HASH_STAGES:
        t1 = _alu_op(op1, a, c1)
        t2 = _alu_op(op3, a, sh)
        a = _alu_op(op2, t1, t2)
    return a


def _alu_op(op, a, b):
    if op == "+":
        return (a + b) & MASK32
    if op == "-":
        return (a - b) & MASK32
    if op == "*":
        return (a * b) & MASK32
    if op == "^":
        return (a ^ b) & MASK32
    if op == "&":
        return (a & b) & MASK32
    if op == "|":
        return (a | b) & MASK32
    if op == "<<":
        return (a << (b & 31)) & MASK32
    if op == ">>":
        return (a >> (b & 31)) & MASK32
    if op == "<":
        return 1 if a < b else 0
    if op == "==":
        return 1 if a == b else 0
    raise ValueError(f"unknown alu op: {op}")


@dataclass(frozen=True)
class Problem:
    forest: tuple[int, ...]
    init_indices: tuple[int, ...]
    init_values: tuple[int, ...]
    rounds: int
    forest_base: int
    indices_base: int
    values_base: int

    def initial_memory(self):
        mem = [0] * (self.values_base + len(self.init_values))
        for i, v in enumerate(self.forest):
            mem[self.forest_base + i] = v
        for i, v in enumerate(self.init_indices):
            mem[self.indices_base + i] = v
        for i, v in enumerate(self.init_values):
            mem[self.values_base + i] = v
        return mem


def build_problem(
    seed=SEED,
    height=FOREST_HEIGHT,
    batch_size=BATCH_SIZE,
    rounds=ROUNDS,
):
    if batch_size % VLEN != 0:
        raise ValueError("batch_size must be a multiple of VLEN")
    rng = random.Random(seed)
    n_nodes = (1 << (height + 1)) - 1
    forest = tuple(rng.getrandbits(32) for _ in range(n_nodes))
    init_indices = tuple(0 for _ in range(batch_size))
    init_values = tuple(rng.getrandbits(32) for _ in range(batch_size))
    forest_base = 0
    indices_base = n_nodes
    values_base = n_nodes + batch_size
    return Problem(
        forest=forest,
        init_indices=init_indices,
        init_values=init_values,
        rounds=rounds,
        forest_base=forest_base,
        indices_base=indices_base,
        values_base=values_base,
    )


def reference_solve(problem):
    forest = problem.forest
    n_nodes = len(forest)
    indices = list(problem.init_indices)
    values = list(problem.init_values)
    for _ in range(problem.rounds):
        for i in range(len(values)):
            idx = indices[i]
            val = values[i] ^ forest[idx]
            val = my_hash(val)
            idx = (idx * 2 + (1 if (val & 1) == 0 else 2)) & MASK32
            if idx >= n_nodes:
                idx = 0
            indices[i] = idx
            values[i] = val
    return indices, values


def output_checksum(indices, values):
    buf = bytearray(len(indices) * 8)
    for i, (idx, val) in enumerate(zip(indices, values, strict=True)):
        struct.pack_into("<II", buf, i * 8, idx & MASK32, val & MASK32)
    return sha256_hex(bytes(buf))


def program_digest(bundles):
    return digest(bundles)


class SimulatorError(RuntimeError):
    pass


def validate_bundles(bundles):
    if not isinstance(bundles, list) or not bundles:
        raise SimulatorError("program must be a non-empty list of bundles")
    for pc, bundle in enumerate(bundles):
        if not isinstance(bundle, dict):
            raise SimulatorError(f"bundle {pc} must be a dict")
        for engine, slots in bundle.items():
            if engine not in SLOT_LIMITS:
                raise SimulatorError(f"bundle {pc}: unknown engine {engine}")
            if len(slots) > SLOT_LIMITS[engine]:
                raise SimulatorError(
                    f"bundle {pc}: engine {engine} exceeds limit {SLOT_LIMITS[engine]}"
                )


def _check_addr(addr, limit, label):
    if addr < 0 or addr >= limit:
        raise SimulatorError(f"{label} out of range: {addr} (limit {limit})")


def simulate(bundles, problem, max_cycles=500_000):
    validate_bundles(bundles)
    scratch = [0] * SCRATCH_SIZE
    mem = problem.initial_memory()
    mem_len = len(mem)
    n_bundles = len(bundles)
    pc = 0
    cycles = 0
    slot_counts = {k: 0 for k in SLOT_LIMITS}
    vlen = VLEN
    mask32 = MASK32

    while pc < n_bundles:
        if cycles >= max_cycles:
            raise SimulatorError(f"exceeded max_cycles={max_cycles}")
        bundle = bundles[pc]
        scratch_writes = {}
        mem_writes = {}
        next_pc = pc + 1
        halted = False

        if "alu" in bundle:
            slots = bundle["alu"]
            slot_counts["alu"] += len(slots)
            for inst in slots:
                op, dest, a, b = inst
                _check_addr(dest, SCRATCH_SIZE, "scratch write")
                if dest in scratch_writes:
                    raise SimulatorError(f"cycle {cycles}: write conflict on scratch[{dest}]")
                scratch_writes[dest] = _alu_op(op, scratch[a], scratch[b])

        if "valu" in bundle:
            slots = bundle["valu"]
            slot_counts["valu"] += len(slots)
            for inst in slots:
                op = inst[0]
                if op == "vbroadcast":
                    _, dest, src = inst
                    val = scratch[src]
                    for lane in range(vlen):
                        d = dest + lane
                        if d in scratch_writes:
                            raise SimulatorError(f"cycle {cycles}: write conflict on scratch[{d}]")
                        scratch_writes[d] = val
                elif op == "multiply_add":
                    _, dest, a, b, c = inst
                    for lane in range(vlen):
                        d = dest + lane
                        if d in scratch_writes:
                            raise SimulatorError(f"cycle {cycles}: write conflict on scratch[{d}]")
                        scratch_writes[d] = (scratch[a + lane] * scratch[b + lane] + scratch[c + lane]) & mask32
                else:
                    _, dest, a, b = inst
                    for lane in range(vlen):
                        d = dest + lane
                        if d in scratch_writes:
                            raise SimulatorError(f"cycle {cycles}: write conflict on scratch[{d}]")
                        scratch_writes[d] = _alu_op(op, scratch[a + lane], scratch[b + lane])

        if "load" in bundle:
            slots = bundle["load"]
            slot_counts["load"] += len(slots)
            for inst in slots:
                op = inst[0]
                if op == "const":
                    _, dest, imm = inst
                    _check_addr(dest, SCRATCH_SIZE, "scratch write")
                    if dest in scratch_writes:
                        raise SimulatorError(f"cycle {cycles}: write conflict on scratch[{dest}]")
                    scratch_writes[dest] = imm & mask32
                elif op == "load":
                    _, dest, addr_reg = inst
                    addr = scratch[addr_reg]
                    _check_addr(addr, mem_len, "mem read")
                    if dest in scratch_writes:
                        raise SimulatorError(f"cycle {cycles}: write conflict on scratch[{dest}]")
                    scratch_writes[dest] = mem[addr]
                elif op == "load_offset":
                    _, dest, addr_reg, offset = inst
                    d = dest + offset
                    addr = scratch[addr_reg + offset]
                    _check_addr(addr, mem_len, "mem read")
                    if d in scratch_writes:
                        raise SimulatorError(f"cycle {cycles}: write conflict on scratch[{d}]")
                    scratch_writes[d] = mem[addr]
                elif op == "vload":
                    _, dest, addr_reg = inst
                    base = scratch[addr_reg]
                    _check_addr(base, mem_len, "mem vread")
                    _check_addr(base + vlen - 1, mem_len, "mem vread")
                    for lane in range(vlen):
                        d = dest + lane
                        if d in scratch_writes:
                            raise SimulatorError(f"cycle {cycles}: write conflict on scratch[{d}]")
                        scratch_writes[d] = mem[base + lane]
                else:
                    raise SimulatorError(f"unknown load op: {op}")

        if "store" in bundle:
            slots = bundle["store"]
            slot_counts["store"] += len(slots)
            for inst in slots:
                op = inst[0]
                if op == "store":
                    _, addr_reg, src_reg = inst
                    addr = scratch[addr_reg]
                    _check_addr(addr, mem_len, "mem write")
                    if addr in mem_writes:
                        raise SimulatorError(f"cycle {cycles}: mem write conflict on {addr}")
                    mem_writes[addr] = scratch[src_reg]
                elif op == "vstore":
                    _, addr_reg, src_reg = inst
                    base = scratch[addr_reg]
                    _check_addr(base, mem_len, "mem vwrite")
                    _check_addr(base + vlen - 1, mem_len, "mem vwrite")
                    for lane in range(vlen):
                        addr = base + lane
                        if addr in mem_writes:
                            raise SimulatorError(f"cycle {cycles}: mem write conflict on {addr}")
                        mem_writes[addr] = scratch[src_reg + lane]
                else:
                    raise SimulatorError(f"unknown store op: {op}")

        if "flow" in bundle:
            slots = bundle["flow"]
            slot_counts["flow"] += len(slots)
            for inst in slots:
                op = inst[0]
                if op == "select":
                    _, dest, cond, a, b = inst
                    if dest in scratch_writes:
                        raise SimulatorError(f"cycle {cycles}: write conflict on scratch[{dest}]")
                    scratch_writes[dest] = scratch[a] if scratch[cond] != 0 else scratch[b]
                elif op == "vselect":
                    _, dest, cond, a, b = inst
                    for lane in range(vlen):
                        d = dest + lane
                        if d in scratch_writes:
                            raise SimulatorError(f"cycle {cycles}: write conflict on scratch[{d}]")
                        scratch_writes[d] = scratch[a + lane] if scratch[cond + lane] != 0 else scratch[b + lane]
                elif op == "add_imm":
                    _, dest, src, imm = inst
                    if dest in scratch_writes:
                        raise SimulatorError(f"cycle {cycles}: write conflict on scratch[{dest}]")
                    scratch_writes[dest] = (scratch[src] + imm) & mask32
                elif op == "cond_jump":
                    _, cond, target = inst
                    if scratch[cond] != 0:
                        _check_addr(target, n_bundles, "jump target")
                        next_pc = target
                elif op == "jump":
                    _, target = inst
                    _check_addr(target, n_bundles, "jump target")
                    next_pc = target
                elif op == "halt":
                    halted = True
                else:
                    raise SimulatorError(f"unknown flow op: {op}")

        for addr, val in scratch_writes.items():
            scratch[addr] = val
        for addr, val in mem_writes.items():
            mem[addr] = val

        cycles += 1
        if halted:
            break
        pc = next_pc

    bsize = len(problem.init_values)
    out_indices = mem[problem.indices_base : problem.indices_base + bsize]
    out_values = mem[problem.values_base : problem.values_base + bsize]
    return {
        "cycles": cycles,
        "bundles": n_bundles,
        "slot_counts": slot_counts,
        "indices": out_indices,
        "values": out_values,
        "checksum": output_checksum(out_indices, out_values),
    }


def verify_kernel(bundles, problem, expected_indices, expected_values, expected_checksum, max_cycles=500_000):
    try:
        res = simulate(bundles, problem, max_cycles=max_cycles)
    except SimulatorError as exc:
        return {
            "verified_exact": False,
            "error": str(exc),
            "cycles": None,
            "bundles": len(bundles) if isinstance(bundles, list) else 0,
            "slot_counts": {},
            "checksum": None,
            "mismatch_count": None,
        }
    if res["checksum"] == expected_checksum and res["indices"] == expected_indices and res["values"] == expected_values:
        return {
            "verified_exact": True,
            "error": None,
            "cycles": res["cycles"],
            "bundles": res["bundles"],
            "slot_counts": res["slot_counts"],
            "checksum": res["checksum"],
            "mismatch_count": 0,
        }
    mismatches = sum(
        1
        for i in range(len(expected_values))
        if res["indices"][i] != expected_indices[i] or res["values"][i] != expected_values[i]
    )
    return {
        "verified_exact": False,
        "error": f"bit-exact mismatch on {mismatches}/{len(expected_values)} paths",
        "cycles": res["cycles"],
        "bundles": res["bundles"],
        "slot_counts": res["slot_counts"],
        "checksum": res["checksum"],
        "mismatch_count": mismatches,
    }


def build_naive_scalar_kernel(problem):
    bsize = len(problem.init_values)
    n_nodes = len(problem.forest)
    c_zero = 0
    c_one = 1
    c_two = 2
    c_n_nodes = 3
    c_batch = 4
    c_rounds = 5
    c_forest_base = 6
    c_indices_base = 7
    c_values_base = 8
    r_round = 9
    r_i = 10
    r_addr_idx = 11
    r_addr_val = 12
    r_idx = 13
    r_val = 14
    r_addr_node = 15
    r_node = 16
    r_t1 = 17
    r_t2 = 18
    r_cond = 19
    c_hash_consts = []
    c_hash_shifts = []
    next_reg = 20
    for _, c1, _, _, sh in HASH_STAGES:
        c_hash_consts.append(next_reg)
        next_reg += 1
        c_hash_shifts.append(next_reg)
        next_reg += 1

    bundles = []
    init_consts = [
        (c_zero, 0),
        (c_one, 1),
        (c_two, 2),
        (c_n_nodes, n_nodes),
        (c_batch, bsize),
        (c_rounds, problem.rounds),
        (c_forest_base, problem.forest_base),
        (c_indices_base, problem.indices_base),
        (c_values_base, problem.values_base),
    ]
    for idx, (_, c1, _, _, sh) in enumerate(HASH_STAGES):
        init_consts.append((c_hash_consts[idx], c1))
        init_consts.append((c_hash_shifts[idx], sh))
    for i in range(0, len(init_consts), 2):
        bundles.append({"load": [("const", d, v) for d, v in init_consts[i : i + 2]]})

    bundles.append({"alu": [("+", r_round, c_zero, c_zero)]})
    outer_pc = len(bundles)
    bundles.append({"alu": [("+", r_i, c_zero, c_zero)]})
    inner_pc = len(bundles)
    bundles.append({
        "alu": [
            ("+", r_addr_idx, c_indices_base, r_i),
            ("+", r_addr_val, c_values_base, r_i),
        ]
    })
    bundles.append({
        "load": [
            ("load", r_idx, r_addr_idx),
            ("load", r_val, r_addr_val),
        ]
    })
    bundles.append({"alu": [("+", r_addr_node, c_forest_base, r_idx)]})
    bundles.append({"load": [("load", r_node, r_addr_node)]})
    bundles.append({"alu": [("^", r_val, r_val, r_node)]})
    for idx, (op1, _, op2, op3, _) in enumerate(HASH_STAGES):
        bundles.append({
            "alu": [
                (op1, r_t1, r_val, c_hash_consts[idx]),
                (op3, r_t2, r_val, c_hash_shifts[idx]),
            ]
        })
        bundles.append({"alu": [(op2, r_val, r_t1, r_t2)]})
    bundles.append({
        "alu": [
            ("&", r_t1, r_val, c_one),
            ("*", r_t2, r_idx, c_two),
        ]
    })
    bundles.append({"alu": [("+", r_t1, r_t1, c_one)]})
    bundles.append({"alu": [("+", r_idx, r_t2, r_t1)]})
    bundles.append({"alu": [("<", r_cond, r_idx, c_n_nodes)]})
    bundles.append({"flow": [("select", r_idx, r_cond, r_idx, c_zero)]})
    bundles.append({
        "store": [
            ("store", r_addr_idx, r_idx),
            ("store", r_addr_val, r_val),
        ]
    })
    bundles.append({"alu": [("+", r_i, r_i, c_one)]})
    bundles.append({"alu": [("<", r_cond, r_i, c_batch)]})
    bundles.append({"flow": [("cond_jump", r_cond, inner_pc)]})
    bundles.append({"alu": [("+", r_round, r_round, c_one)]})
    bundles.append({"alu": [("<", r_cond, r_round, c_rounds)]})
    bundles.append({"flow": [("cond_jump", r_cond, outer_pc)]})
    bundles.append({"flow": [("halt",)]})
    return bundles
