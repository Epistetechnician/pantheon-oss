from dataclasses import dataclass, replace

from bench import (
    FUSED_HASH_PARAMS,
    HASH_STAGES,
    SCRATCH_SIZE,
    SLOT_LIMITS,
    VLEN,
)


@dataclass(frozen=True)
class KernelConfig:
    mode: str = "simd"
    scratch_resident: bool = False
    fuse_hash: bool = False
    depth0_2_mux: bool = False
    depth3_valu_mux: bool = False
    depth3_flow_vselect: bool = False
    cross_round_pipeline: bool = False
    alu_bit_extract_depth3: bool = False
    alu_stage5_offload: bool = False
    alu_hash_offload_full: bool = False
    exact_wrap_round: bool = False
    wave_size: int = 8
    inter_group_temps: int = 16
    bug: str | None = None

    def to_dict(self):
        return {
            "mode": self.mode,
            "scratch_resident": self.scratch_resident,
            "fuse_hash": self.fuse_hash,
            "depth0_2_mux": self.depth0_2_mux,
            "depth3_valu_mux": self.depth3_valu_mux,
            "depth3_flow_vselect": self.depth3_flow_vselect,
            "cross_round_pipeline": self.cross_round_pipeline,
            "alu_bit_extract_depth3": self.alu_bit_extract_depth3,
            "alu_stage5_offload": self.alu_stage5_offload,
            "alu_hash_offload_full": self.alu_hash_offload_full,
            "exact_wrap_round": self.exact_wrap_round,
            "wave_size": self.wave_size,
            "inter_group_temps": self.inter_group_temps,
            "bug": self.bug,
        }


class _Allocator:
    def __init__(self, limit=SCRATCH_SIZE):
        self.limit = limit
        self.cursor = 0

    def alloc(self, size=1):
        addr = self.cursor
        self.cursor += size
        if self.cursor > self.limit:
            raise ValueError(f"scratch overflow: {self.cursor} > {self.limit}")
        return addr

    def alloc_vec(self):
        return self.alloc(VLEN)


def _vec_range(base):
    return tuple(range(base, base + VLEN))


def pack_bundles(ops, skip_war=False):
    bundles = []
    bundle_writes = []
    last_write = {}
    last_read = {}
    last_mem_write = -1
    last_mem_read = -1
    last_barrier = -1

    for item in ops:
        if item == "BARRIER":
            top = len(bundles) - 1
            last_barrier = max(last_barrier, top)
            continue
        engine, inst, reads, writes, mem_read, mem_write = item
        earliest = last_barrier + 1
        for r in reads:
            lw = last_write.get(r, -1)
            if lw + 1 > earliest:
                earliest = lw + 1
        for w in writes:
            lw = last_write.get(w, -1)
            if lw + 1 > earliest:
                earliest = lw + 1
            if not skip_war:
                lr = last_read.get(w, -1)
                if lr > earliest:
                    earliest = lr
        if mem_read and last_mem_write + 1 > earliest:
            earliest = last_mem_write + 1
        if mem_write:
            dep = max(last_mem_read, last_mem_write) + 1
            if dep > earliest:
                earliest = dep

        c = earliest
        limit = SLOT_LIMITS[engine]
        write_set = set(writes)
        while True:
            while len(bundles) <= c:
                bundles.append({})
                bundle_writes.append(set())
            slots = bundles[c].get(engine)
            if (slots is None or len(slots) < limit) and not (bundle_writes[c] & write_set):
                if slots is None:
                    bundles[c][engine] = [inst]
                else:
                    slots.append(inst)
                bundle_writes[c].update(write_set)
                break
            c += 1

        for r in reads:
            if c > last_read.get(r, -1):
                last_read[r] = c
        for w in writes:
            if c > last_write.get(w, -1):
                last_write[w] = c
        if mem_read and c > last_mem_read:
            last_mem_read = c
        if mem_write and c > last_mem_write:
            last_mem_write = c

    bundles.append({"flow": [("halt",)]})
    return bundles


def _emit_alu(ops, op, d, a, b):
    ops.append(("alu", (op, d, a, b), (a, b), (d,), False, False))


def _emit_valu(ops, op, d, a, b):
    ops.append(("valu", (op, d, a, b), _vec_range(a) + _vec_range(b), _vec_range(d), False, False))


def _emit_vbroadcast(ops, d, s):
    ops.append(("valu", ("vbroadcast", d, s), (s,), _vec_range(d), False, False))


def _emit_madd(ops, d, a, b, c):
    ops.append((
        "valu",
        ("multiply_add", d, a, b, c),
        _vec_range(a) + _vec_range(b) + _vec_range(c),
        _vec_range(d),
        False,
        False,
    ))


def _emit_const(ops, d, imm):
    ops.append(("load", ("const", d, imm), (), (d,), False, False))


def _emit_load(ops, d, addr_reg):
    ops.append(("load", ("load", d, addr_reg), (addr_reg,), (d,), True, False))


def _emit_load_offset(ops, d, addr_reg, offset):
    ops.append(("load", ("load_offset", d, addr_reg, offset), (addr_reg + offset,), (d + offset,), True, False))


def _emit_vload(ops, d, addr_reg):
    ops.append(("load", ("vload", d, addr_reg), (addr_reg,), _vec_range(d), True, False))


def _emit_vstore(ops, addr_reg, src_reg):
    ops.append(("store", ("vstore", addr_reg, src_reg), (addr_reg,) + _vec_range(src_reg), (), False, True))


def _emit_vselect(ops, d, cond, a, b):
    ops.append((
        "flow",
        ("vselect", d, cond, a, b),
        _vec_range(cond) + _vec_range(a) + _vec_range(b),
        _vec_range(d),
        False,
        False,
    ))


def _emit_store(ops, addr_reg, src_reg):
    ops.append(("store", ("store", addr_reg, src_reg), (addr_reg, src_reg), (), False, True))


def _build_alu_scalar_unroll_kernel(problem, config):
    alloc = _Allocator()
    ops = []
    bsize = len(problem.init_values)
    n_nodes = len(problem.forest)
    c_zero = alloc.alloc()
    c_one = alloc.alloc()
    c_two = alloc.alloc()
    c_n_nodes = alloc.alloc()
    c_forest_base = alloc.alloc()
    _emit_const(ops, c_zero, 0)
    _emit_const(ops, c_one, 1)
    _emit_const(ops, c_two, 2)
    _emit_const(ops, c_n_nodes, n_nodes)
    _emit_const(ops, c_forest_base, problem.forest_base)

    hc = []
    hs = []
    for _, c1, _, _, sh in HASH_STAGES:
        rc = alloc.alloc()
        rs = alloc.alloc()
        _emit_const(ops, rc, c1)
        _emit_const(ops, rs, sh)
        hc.append(rc)
        hs.append(rs)

    r_idx = [alloc.alloc() for _ in range(bsize)]
    r_val = [alloc.alloc() for _ in range(bsize)]
    r_addr = alloc.alloc()
    for i in range(bsize):
        _emit_const(ops, r_addr, problem.indices_base + i)
        _emit_load(ops, r_idx[i], r_addr)
        _emit_const(ops, r_addr, problem.values_base + i)
        _emit_load(ops, r_val[i], r_addr)

    unroll = 4
    tmp_node = [alloc.alloc() for _ in range(unroll)]
    tmp_addr = [alloc.alloc() for _ in range(unroll)]
    tmp_t1 = [alloc.alloc() for _ in range(unroll)]
    tmp_t2 = [alloc.alloc() for _ in range(unroll)]
    tmp_cond = [alloc.alloc() for _ in range(unroll)]

    for _ in range(problem.rounds):
        for start in range(0, bsize, unroll):
            for k in range(unroll):
                i = start + k
                _emit_alu(ops, "+", tmp_addr[k], c_forest_base, r_idx[i])
                _emit_load(ops, tmp_node[k], tmp_addr[k])
                _emit_alu(ops, "^", r_val[i], r_val[i], tmp_node[k])
                for s, (op1, _, op2, op3, _) in enumerate(HASH_STAGES):
                    _emit_alu(ops, op1, tmp_t1[k], r_val[i], hc[s])
                    _emit_alu(ops, op3, tmp_t2[k], r_val[i], hs[s])
                    _emit_alu(ops, op2, r_val[i], tmp_t1[k], tmp_t2[k])
                _emit_alu(ops, "&", tmp_t1[k], r_val[i], c_one)
                _emit_alu(ops, "*", tmp_t2[k], r_idx[i], c_two)
                _emit_alu(ops, "+", tmp_t1[k], tmp_t1[k], c_one)
                _emit_alu(ops, "+", r_idx[i], tmp_t2[k], tmp_t1[k])
                _emit_alu(ops, "<", tmp_cond[k], r_idx[i], c_n_nodes)
                ops.append(("flow", ("select", r_idx[i], tmp_cond[k], r_idx[i], c_zero), (tmp_cond[k], r_idx[i], c_zero), (r_idx[i],), False, False))

    for i in range(bsize):
        _emit_const(ops, r_addr, problem.indices_base + i)
        _emit_store(ops, r_addr, r_idx[i])
        _emit_const(ops, r_addr, problem.values_base + i)
        _emit_store(ops, r_addr, r_val[i])

    return pack_bundles(ops, skip_war=(config.bug == "bad_scheduler_skip_war"))


def build_kernel(problem, config):
    if config.mode == "alu_unroll":
        return _build_alu_scalar_unroll_kernel(problem, config)

    alloc = _Allocator()
    ops = []
    bsize = len(problem.init_values)
    n_groups = bsize // VLEN
    n_nodes = len(problem.forest)
    wrap_threshold = n_nodes + 1 if config.bug == "bad_wrap_bounds" else n_nodes

    s_zero = alloc.alloc()
    s_one = alloc.alloc()
    s_two = alloc.alloc()
    s_n_nodes = alloc.alloc()
    s_forest_base = alloc.alloc()
    _emit_const(ops, s_zero, 0)
    _emit_const(ops, s_one, 1)
    _emit_const(ops, s_two, 2)
    _emit_const(ops, s_n_nodes, wrap_threshold)
    _emit_const(ops, s_forest_base, problem.forest_base)

    v_zero = alloc.alloc_vec()
    v_one = alloc.alloc_vec()
    v_two = alloc.alloc_vec()
    v_n_nodes = alloc.alloc_vec()
    v_forest_base = alloc.alloc_vec()
    _emit_vbroadcast(ops, v_zero, s_zero)
    _emit_vbroadcast(ops, v_one, s_one)
    _emit_vbroadcast(ops, v_two, s_two)
    _emit_vbroadcast(ops, v_n_nodes, s_n_nodes)
    _emit_vbroadcast(ops, v_forest_base, s_forest_base)

    v_three = None
    v_seven = None
    if config.depth0_2_mux:
        s_three = alloc.alloc()
        _emit_const(ops, s_three, 3)
        v_three = alloc.alloc_vec()
        _emit_vbroadcast(ops, v_three, s_three)
    if config.depth3_valu_mux or config.depth3_flow_vselect:
        s_seven = alloc.alloc()
        _emit_const(ops, s_seven, 7)
        v_seven = alloc.alloc_vec()
        _emit_vbroadcast(ops, v_seven, s_seven)

    need_scalar_hash = config.alu_stage5_offload or config.alu_hash_offload_full
    s_addr = alloc.alloc()
    s_tmp = alloc.alloc()
    s_hash_c = []
    s_hash_s = []
    v_hash_c = []
    v_hash_s = []
    v_hash_mul = {}
    for s_idx, (_, c1, _, _, sh) in enumerate(HASH_STAGES):
        if config.bug == "bad_hash_const" and s_idx == 0:
            c1 = (c1 + 1) & 0xFFFFFFFF
        sc = alloc.alloc() if need_scalar_hash else s_tmp
        ss = alloc.alloc() if need_scalar_hash else s_addr
        _emit_const(ops, sc, c1)
        _emit_const(ops, ss, sh)
        s_hash_c.append(sc)
        s_hash_s.append(ss)
        vc = alloc.alloc_vec()
        vs = alloc.alloc_vec()
        _emit_vbroadcast(ops, vc, sc)
        _emit_vbroadcast(ops, vs, ss)
        v_hash_c.append(vc)
        v_hash_s.append(vs)
        if config.fuse_hash and s_idx in FUSED_HASH_PARAMS:
            mul, _ = FUSED_HASH_PARAMS[s_idx]
            vm = alloc.alloc_vec()
            _emit_const(ops, s_tmp, mul)
            _emit_vbroadcast(ops, vm, s_tmp)
            v_hash_mul[s_idx] = vm

    depth_nodes = {}
    depth2_diffs = {}
    depth3_diffs = {}
    if config.depth0_2_mux:
        for k in range(7):
            _emit_const(ops, s_addr, problem.forest_base + k)
            _emit_load(ops, s_tmp, s_addr)
            vn = alloc.alloc_vec()
            _emit_vbroadcast(ops, vn, s_tmp)
            depth_nodes[k] = vn
        d12 = alloc.alloc_vec()
        _emit_valu(ops, "-", d12, depth_nodes[2], depth_nodes[1])
        depth2_diffs["d12"] = d12
        d34 = alloc.alloc_vec()
        d56 = alloc.alloc_vec()
        _emit_valu(ops, "-", d34, depth_nodes[4], depth_nodes[3])
        _emit_valu(ops, "-", d56, depth_nodes[6], depth_nodes[5])
        depth2_diffs["d34"] = d34
        depth2_diffs["d56"] = d56

    if config.depth3_valu_mux or config.depth3_flow_vselect:
        base_offset = 8 if config.bug == "bad_depth3_offset" else 7
        for k in range(8):
            _emit_const(ops, s_addr, problem.forest_base + base_offset + k)
            _emit_load(ops, s_tmp, s_addr)
            vn = alloc.alloc_vec()
            _emit_vbroadcast(ops, vn, s_tmp)
            depth_nodes[7 + k] = vn
        if config.depth3_valu_mux:
            for pair in range(4):
                lo = depth_nodes[7 + pair * 2]
                hi = depth_nodes[7 + pair * 2 + 1]
                vd = alloc.alloc_vec()
                _emit_valu(ops, "-", vd, hi, lo)
                depth3_diffs[pair] = vd

    if config.scratch_resident:
        g_idx = [alloc.alloc_vec() for _ in range(n_groups)]
        g_val = [alloc.alloc_vec() for _ in range(n_groups)]
        idx_addrs = [alloc.alloc() for _ in range(n_groups)]
        val_addrs = [alloc.alloc() for _ in range(n_groups)]
        for g in range(n_groups):
            _emit_const(ops, idx_addrs[g], problem.indices_base + g * VLEN)
            _emit_const(ops, val_addrs[g], problem.values_base + g * VLEN)
            _emit_vload(ops, g_idx[g], idx_addrs[g])
            _emit_vload(ops, g_val[g], val_addrs[g])
    else:
        g_idx = [alloc.alloc_vec() for _ in range(config.inter_group_temps)]
        g_val = [alloc.alloc_vec() for _ in range(config.inter_group_temps)]
        idx_addrs = [alloc.alloc() for _ in range(config.inter_group_temps)]
        val_addrs = [alloc.alloc() for _ in range(config.inter_group_temps)]

    n_temps = min(n_groups, config.inter_group_temps if config.cross_round_pipeline else config.wave_size)
    if config.depth3_valu_mux or config.depth3_flow_vselect:
        max_temps = max(1, (SCRATCH_SIZE - alloc.cursor) // (6 * VLEN))
        n_temps = min(n_temps, max_temps)
    t_node = [alloc.alloc_vec() for _ in range(n_temps)]
    t_a = [alloc.alloc_vec() for _ in range(n_temps)]
    t_b = [alloc.alloc_vec() for _ in range(n_temps)]
    t_c = [alloc.alloc_vec() for _ in range(n_temps)]
    t_d = [alloc.alloc_vec() for _ in range(n_temps)]
    t_e = [alloc.alloc_vec() for _ in range(n_temps)] if (config.depth3_valu_mux or config.depth3_flow_vselect) else None

    def emit_group_round(r, g):
        ti = g % n_temps
        gi = g if config.scratch_resident else ti
        idx_v = g_idx[gi]
        val_v = g_val[gi]
        node_v = t_node[ti]
        ta = t_a[ti]
        tb = t_b[ti]
        tc = t_c[ti]
        td = t_d[ti]

        if not config.scratch_resident:
            _emit_const(ops, idx_addrs[ti], problem.indices_base + g * VLEN)
            _emit_const(ops, val_addrs[ti], problem.values_base + g * VLEN)
            _emit_vload(ops, idx_v, idx_addrs[ti])
            _emit_vload(ops, val_v, val_addrs[ti])

        depth = r % (len(problem.forest).bit_length())
        if config.depth0_2_mux and depth == 0:
            node_src = depth_nodes[0]
        elif config.depth0_2_mux and depth == 1:
            _emit_valu(ops, "-", ta, idx_v, v_one)
            _emit_madd(ops, node_v, ta, depth2_diffs["d12"], depth_nodes[1])
            node_src = node_v
        elif config.depth0_2_mux and depth == 2:
            _emit_valu(ops, "-", ta, idx_v, v_three)
            _emit_valu(ops, "&", tb, ta, v_one)
            _emit_valu(ops, ">>", tc, ta, v_one)
            _emit_madd(ops, ta, tb, depth2_diffs["d34"], depth_nodes[3])
            _emit_madd(ops, tb, tb, depth2_diffs["d56"], depth_nodes[5])
            _emit_valu(ops, "-", td, tb, ta)
            _emit_madd(ops, node_v, tc, td, ta)
            node_src = node_v
        elif config.depth3_valu_mux and depth == 3:
            te = t_e[ti]
            _emit_valu(ops, "-", te, idx_v, v_seven)
            if config.alu_bit_extract_depth3:
                for lane in range(VLEN):
                    _emit_alu(ops, "&", tb + lane, te + lane, s_one)
                    _emit_alu(ops, ">>", tc + lane, te + lane, s_one)
                    _emit_alu(ops, "&", tc + lane, tc + lane, s_one)
                    _emit_alu(ops, ">>", td + lane, te + lane, s_two)
            else:
                _emit_valu(ops, "&", tb, te, v_one)
                _emit_valu(ops, ">>", tc, te, v_one)
                _emit_valu(ops, "&", tc, tc, v_one)
                _emit_valu(ops, ">>", td, te, v_two)
            _emit_madd(ops, ta, tb, depth3_diffs[0], depth_nodes[7])
            _emit_madd(ops, te, tb, depth3_diffs[1], depth_nodes[9])
            _emit_valu(ops, "-", te, te, ta)
            _emit_madd(ops, ta, tc, te, ta)
            _emit_madd(ops, node_v, tb, depth3_diffs[2], depth_nodes[11])
            _emit_madd(ops, te, tb, depth3_diffs[3], depth_nodes[13])
            _emit_valu(ops, "-", te, te, node_v)
            _emit_madd(ops, node_v, tc, te, node_v)
            _emit_valu(ops, "-", te, node_v, ta)
            _emit_madd(ops, node_v, td, te, ta)
            node_src = node_v
        elif config.depth3_flow_vselect and depth == 3:
            te = t_e[ti]
            _emit_valu(ops, "-", te, idx_v, v_seven)
            _emit_valu(ops, "&", tb, te, v_one)
            _emit_valu(ops, ">>", tc, te, v_one)
            _emit_valu(ops, "&", tc, tc, v_one)
            _emit_valu(ops, ">>", td, te, v_two)
            _emit_vselect(ops, ta, tb, depth_nodes[8], depth_nodes[7])
            _emit_vselect(ops, te, tb, depth_nodes[10], depth_nodes[9])
            _emit_vselect(ops, ta, tc, te, ta)
            _emit_vselect(ops, node_v, tb, depth_nodes[12], depth_nodes[11])
            _emit_vselect(ops, te, tb, depth_nodes[14], depth_nodes[13])
            _emit_vselect(ops, node_v, tc, te, node_v)
            _emit_vselect(ops, node_v, td, node_v, ta)
            node_src = node_v
        else:
            _emit_valu(ops, "+", ta, v_forest_base, idx_v)
            for lane in range(VLEN):
                _emit_load_offset(ops, node_v, ta, lane)
            node_src = node_v

        if config.bug == "bad_depth2_xor_order" and depth == 2:
            _emit_valu(ops, "+", val_v, val_v, node_src)
        else:
            _emit_valu(ops, "^", val_v, val_v, node_src)

        for s_idx, (op1, _, op2, op3, _) in enumerate(HASH_STAGES):
            use_alu = (config.alu_stage5_offload and s_idx == 5) or (
                config.alu_hash_offload_full and s_idx in (1, 5)
            )
            if use_alu:
                for lane in range(VLEN):
                    _emit_alu(ops, op1, ta + lane, val_v + lane, s_hash_c[s_idx])
                    _emit_alu(ops, op3, tb + lane, val_v + lane, s_hash_s[s_idx])
                for lane in range(VLEN):
                    _emit_alu(ops, op2, val_v + lane, ta + lane, tb + lane)
            elif config.fuse_hash and s_idx in FUSED_HASH_PARAMS:
                _emit_madd(ops, val_v, val_v, v_hash_mul[s_idx], v_hash_c[s_idx])
            else:
                _emit_valu(ops, op1, ta, val_v, v_hash_c[s_idx])
                _emit_valu(ops, op3, tb, val_v, v_hash_s[s_idx])
                _emit_valu(ops, op2, val_v, ta, tb)

        _emit_valu(ops, "&", ta, val_v, v_one)
        if config.fuse_hash:
            _emit_valu(ops, "+", ta, ta, v_one)
            _emit_madd(ops, idx_v, idx_v, v_two, ta)
        else:
            _emit_valu(ops, "*", tb, idx_v, v_two)
            _emit_valu(ops, "+", ta, ta, v_one)
            _emit_valu(ops, "+", idx_v, tb, ta)

        if depth == len(problem.forest).bit_length() - 1:
            _emit_valu(ops, "<", tc, idx_v, v_n_nodes)
            _emit_valu(ops, "*", idx_v, idx_v, tc)
        elif not config.exact_wrap_round and not (config.depth0_2_mux and depth in (0, 1, 2)):
            _emit_valu(ops, "<", tc, idx_v, v_n_nodes)
            _emit_valu(ops, "*", idx_v, idx_v, tc)

        if not config.scratch_resident:
            _emit_vstore(ops, idx_addrs[ti], idx_v)
            _emit_vstore(ops, val_addrs[ti], val_v)

    if config.cross_round_pipeline:
        for r in range(problem.rounds):
            for g in range(n_groups):
                emit_group_round(r, g)
    else:
        for r in range(problem.rounds):
            for g in range(n_groups):
                emit_group_round(r, g)
            ops.append("BARRIER")

    if config.scratch_resident:
        for g in range(n_groups):
            if config.bug == "bad_final_store_mask" and g == n_groups - 1:
                continue
            _emit_vstore(ops, idx_addrs[g], g_idx[g])
            _emit_vstore(ops, val_addrs[g], g_val[g])

    return pack_bundles(ops, skip_war=(config.bug == "bad_scheduler_skip_war"))


def with_config(base, **overrides):
    return replace(base, **overrides)
