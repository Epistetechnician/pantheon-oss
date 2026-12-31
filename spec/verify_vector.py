#!/usr/bin/env python3
import base64
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

SPEC_DIR = Path(__file__).resolve().parent
VECTORS_DIR = SPEC_DIR / "vectors"

V1_RECEIPT_TAG = "pantheon.receipt.v1"
V1_CHECKPOINT_TAG = "pantheon.ledger-checkpoint.v1"
V1_HISTORY_SCHEMA = "pantheon.history-bundle.v1"
V1_HYBRID_ALG = "Ed25519+SLH-DSA-SHA2-128f"
V1_SLH_CONTEXT = b"pantheon.lorien.v1"

V2_RECEIPT_TAG = b"pantheon.receipt.v2"
V2_SLH_CONTEXT = b"pantheon.sig.v2"
SLH_PK_LEN = 32
SLH_SIG_LEN = 17088
GENESIS_HEX = "0" * 64

TIER_SNAKE_TO_DEBUG = {
    "classical": "Classical",
    "lattice_pq": "LatticePq",
    "hash_pqai": "HashPqai",
    "info_theoretic_otp": "InfoTheoreticOtp",
}
TIER_CODE_TO_NAME = {
    0: "classical",
    1: "lattice_pq",
    2: "hash_pqai",
    3: "info_theoretic_otp",
}

BLAKE3_IV = [
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
]
BLAKE3_MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
B3_CHUNK_START = 1
B3_CHUNK_END = 2
B3_PARENT = 4
B3_ROOT = 8
B3_BLOCK_LEN = 64
B3_CHUNK_LEN = 1024

ED_P = 2**255 - 19
ED_L = 2**252 + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, ED_P - 2, ED_P)) % ED_P
ED_I = pow(2, (ED_P - 1) // 4, ED_P)

SLH_N = 16
SLH_H = 66
SLH_D = 22
SLH_HP = 3
SLH_A = 6
SLH_K = 33
SLH_LG_W = 4
SLH_W = 16
SLH_M = 34
SLH_LEN1 = 32
SLH_LEN2 = 3
SLH_LEN = 35
SLH_PAD = b"\x00" * (64 - SLH_N)


class VectorError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _b3_g(state: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _b3_round(state: list[int], m: list[int]) -> None:
    _b3_g(state, 0, 4, 8, 12, m[0], m[1])
    _b3_g(state, 1, 5, 9, 13, m[2], m[3])
    _b3_g(state, 2, 6, 10, 14, m[4], m[5])
    _b3_g(state, 3, 7, 11, 15, m[6], m[7])
    _b3_g(state, 0, 5, 10, 15, m[8], m[9])
    _b3_g(state, 1, 6, 11, 12, m[10], m[11])
    _b3_g(state, 2, 7, 8, 13, m[12], m[13])
    _b3_g(state, 3, 4, 9, 14, m[14], m[15])


def _b3_compress(
    cv: list[int], block_bytes: bytes, block_len: int, counter: int, flags: int
) -> list[int]:
    padded = block_bytes + b"\x00" * (B3_BLOCK_LEN - len(block_bytes))
    m = list(struct.unpack("<16I", padded))
    state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter & 0xFFFFFFFF,
        (counter >> 32) & 0xFFFFFFFF,
        block_len,
        flags,
    ]
    for r in range(7):
        _b3_round(state, m)
        if r != 6:
            m = [m[i] for i in BLAKE3_MSG_PERM]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state


def _b3_output_root_bytes(
    input_cv: list[int], block_bytes: bytes, block_len: int, counter: int, flags: int
) -> bytes:
    words = _b3_compress(input_cv, block_bytes, block_len, counter, flags | B3_ROOT)
    return struct.pack("<8I", *words[:8])


def _b3_chunk_output(chunk_bytes: bytes, chunk_idx: int) -> tuple[list[int], bytes, int, int, int]:
    cv = list(BLAKE3_IV)
    if len(chunk_bytes) == 0:
        return (cv, b"", 0, chunk_idx, B3_CHUNK_START | B3_CHUNK_END)
    offset = 0
    block_idx = 0
    while offset < len(chunk_bytes):
        block = chunk_bytes[offset : offset + B3_BLOCK_LEN]
        is_first = block_idx == 0
        is_last = offset + B3_BLOCK_LEN >= len(chunk_bytes)
        flags = (B3_CHUNK_START if is_first else 0) | (B3_CHUNK_END if is_last else 0)
        if is_last:
            return (cv, block, len(block), chunk_idx, flags)
        cv = _b3_compress(cv, block, len(block), chunk_idx, flags)[:8]
        offset += B3_BLOCK_LEN
        block_idx += 1
    raise AssertionError("unreachable")


def blake3_digest(data: bytes) -> bytes:
    if len(data) <= B3_CHUNK_LEN:
        cv, block, blen, ctr, flags = _b3_chunk_output(data, 0)
        return _b3_output_root_bytes(cv, block, blen, ctr, flags)

    cv_stack: list[list[int]] = []
    total_chunks = 0
    offset = 0
    while offset < len(data):
        chunk = data[offset : offset + B3_CHUNK_LEN]
        offset += B3_CHUNK_LEN
        is_last_chunk = offset >= len(data)
        cv, block, blen, ctr, flags = _b3_chunk_output(chunk, total_chunks)
        if is_last_chunk:
            out_cv, out_block, out_blen, out_ctr, out_flags = cv, block, blen, ctr, flags
            while cv_stack:
                left = cv_stack.pop()
                right = _b3_compress(out_cv, out_block, out_blen, out_ctr, out_flags)[:8]
                out_cv = list(BLAKE3_IV)
                out_block = struct.pack("<8I8I", *left, *right)
                out_blen = B3_BLOCK_LEN
                out_ctr = 0
                out_flags = B3_PARENT
            return _b3_output_root_bytes(out_cv, out_block, out_blen, out_ctr, out_flags)
        new_cv = _b3_compress(cv, block, blen, ctr, flags)[:8]
        total_chunks += 1
        t = total_chunks
        while t & 1 == 0:
            left = cv_stack.pop()
            parent_block = struct.pack("<8I8I", *left, *new_cv)
            new_cv = _b3_compress(list(BLAKE3_IV), parent_block, B3_BLOCK_LEN, 0, B3_PARENT)[:8]
            t >>= 1
        cv_stack.append(new_cv)
    raise AssertionError("unreachable")


def _ed_xrecover(y: int) -> int:
    xx = ((y * y - 1) * pow(ED_D * y * y + 1, ED_P - 2, ED_P)) % ED_P
    x = pow(xx, (ED_P + 3) // 8, ED_P)
    if (x * x - xx) % ED_P != 0:
        x = (x * ED_I) % ED_P
    if (x * x - xx) % ED_P != 0:
        raise ValueError("not on curve")
    if x % 2 != 0:
        x = ED_P - x
    return x


def _ed_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % ED_P
    b = ((y1 + x1) * (y2 + x2)) % ED_P
    c = (2 * ED_D * t1 * t2) % ED_P
    d = (2 * z1 * z2) % ED_P
    e = (b - a) % ED_P
    f = (d - c) % ED_P
    g = (d + c) % ED_P
    h = (b + a) % ED_P
    return ((e * f) % ED_P, (g * h) % ED_P, (f * g) % ED_P, (e * h) % ED_P)


def _ed_mul(s: int, p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    q = (0, 1, 1, 0)
    cur = p
    while s > 0:
        if s & 1:
            q = _ed_add(q, cur)
        cur = _ed_add(cur, cur)
        s >>= 1
    return q


def _ed_point_equal(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> bool:
    if (p[0] * q[2] - q[0] * p[2]) % ED_P != 0:
        return False
    if (p[1] * q[2] - q[1] * p[2]) % ED_P != 0:
        return False
    return True


def _ed_decode_point(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = (raw[31] >> 7) & 1
    if y >= ED_P:
        return None
    try:
        x = _ed_xrecover(y)
    except ValueError:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = ED_P - x
    return (x, y, 1, (x * y) % ED_P)


def _ed_encode_point(p: tuple[int, int, int, int]) -> bytes:
    zi = pow(p[2], ED_P - 2, ED_P)
    x = (p[0] * zi) % ED_P
    y = (p[1] * zi) % ED_P
    out = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        out[31] |= 0x80
    return bytes(out)


ED_BY = (4 * pow(5, ED_P - 2, ED_P)) % ED_P
ED_BX = _ed_xrecover(ED_BY)
ED_B = (ED_BX, ED_BY, 1, (ED_BX * ED_BY) % ED_P)


def ed25519_verify_strict(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    if len(pubkey) != 32 or len(signature) != 64:
        return False
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= ED_L:
        return False
    a_pt = _ed_decode_point(pubkey)
    r_pt = _ed_decode_point(r_bytes)
    if a_pt is None or r_pt is None:
        return False
    if _ed_point_equal(_ed_mul(8, a_pt), (0, 1, 1, 0)):
        return False
    if _ed_point_equal(_ed_mul(8, r_pt), (0, 1, 1, 0)):
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + pubkey + message).digest(), "little") % ED_L
    lhs = _ed_mul(s, ED_B)
    rhs = _ed_add(r_pt, _ed_mul(k, a_pt))
    return _ed_point_equal(lhs, rhs)


def _mgf1_sha256(seed: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:length])


def _slh_adrs_c(
    layer: int, tree: int, typ: int, kp: int = 0, chain: int = 0, hash_idx: int = 0
) -> bytes:
    return (
        bytes([layer])
        + tree.to_bytes(8, "big")
        + bytes([typ])
        + kp.to_bytes(4, "big")
        + chain.to_bytes(4, "big")
        + hash_idx.to_bytes(4, "big")
    )


def _slh_hash_f(pk_seed: bytes, adrs_c: bytes, msg: bytes) -> bytes:
    return hashlib.sha256(pk_seed + SLH_PAD + adrs_c + msg).digest()[:SLH_N]


def _slh_hash_msg(r: bytes, pk_seed: bytes, pk_root: bytes, msg: bytes) -> bytes:
    inner = hashlib.sha256(r + pk_seed + pk_root + msg).digest()
    return _mgf1_sha256(r + pk_seed + inner, SLH_M)


def _base_2b(data: bytes, b: int, out_len: int) -> list[int]:
    in_idx = 0
    bits = 0
    total = 0
    mask = (1 << b) - 1
    out: list[int] = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + data[in_idx]
            in_idx += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & mask)
    return out


def _wots_chain(x: bytes, i: int, s: int, pk_seed: bytes, layer: int, tree: int, kp: int, ch: int) -> bytes:
    tmp = x
    for j in range(i, i + s):
        tmp = _slh_hash_f(pk_seed, _slh_adrs_c(layer, tree, 0, kp, ch, j), tmp)
    return tmp


def _wots_pk_from_sig(
    sig: bytes, msg: bytes, pk_seed: bytes, layer: int, tree: int, kp: int
) -> bytes:
    csum = 0
    msg_vals = _base_2b(msg, SLH_LG_W, SLH_LEN1)
    for v in msg_vals:
        csum += SLH_W - 1 - v
    csum <<= (8 - ((SLH_LEN2 * SLH_LG_W) % 8)) % 8
    csum_bytes = csum.to_bytes((SLH_LEN2 * SLH_LG_W + 7) // 8, "big")
    msg_vals.extend(_base_2b(csum_bytes, SLH_LG_W, SLH_LEN2))
    tmp = bytearray()
    for i in range(SLH_LEN):
        part = sig[i * SLH_N : (i + 1) * SLH_N]
        tmp.extend(_wots_chain(part, msg_vals[i], SLH_W - 1 - msg_vals[i], pk_seed, layer, tree, kp, i))
    return _slh_hash_f(pk_seed, _slh_adrs_c(layer, tree, 1, kp, 0, 0), bytes(tmp))


def _xmss_node_from_sig(
    idx: int, sig_wots: bytes, auth: bytes, msg: bytes, pk_seed: bytes, layer: int, tree: int
) -> bytes:
    node = _wots_pk_from_sig(sig_wots, msg, pk_seed, layer, tree, idx)
    for k in range(SLH_HP):
        auth_k = auth[k * SLH_N : (k + 1) * SLH_N]
        if (idx >> k) & 1 == 0:
            left, right = node, auth_k
        else:
            left, right = auth_k, node
        node = _slh_hash_f(pk_seed, _slh_adrs_c(layer, tree, 2, 0, k + 1, idx >> (k + 1)), left + right)
    return node


def _fors_pk_from_sig(
    sig_fors: bytes, md: bytes, pk_seed: bytes, tree: int, kp: int
) -> bytes:
    indices = _base_2b(md, SLH_A, SLH_K)
    roots = bytearray()
    stride = (SLH_A + 1) * SLH_N
    for i in range(SLH_K):
        chunk = sig_fors[i * stride : (i + 1) * stride]
        sk = chunk[:SLH_N]
        auth = chunk[SLH_N:]
        idx_leaf = i * (1 << SLH_A) + indices[i]
        node = _slh_hash_f(pk_seed, _slh_adrs_c(0, tree, 3, kp, 0, idx_leaf), sk)
        for j in range(SLH_A):
            auth_j = auth[j * SLH_N : (j + 1) * SLH_N]
            parent_idx = idx_leaf >> (j + 1)
            if (indices[i] >> j) & 1 == 0:
                left, right = node, auth_j
            else:
                left, right = auth_j, node
            node = _slh_hash_f(pk_seed, _slh_adrs_c(0, tree, 3, kp, j + 1, parent_idx), left + right)
        roots.extend(node)
    return _slh_hash_f(pk_seed, _slh_adrs_c(0, tree, 4, kp, 0, 0), bytes(roots))


def slh_dsa_sha2_128f_verify(pk: bytes, message: bytes, sig: bytes, ctx: bytes) -> bool:
    if len(pk) != SLH_PK_LEN or len(sig) != SLH_SIG_LEN or len(ctx) > 255:
        return False
    m_prime = b"\x00" + bytes([len(ctx)]) + ctx + message
    pk_seed = pk[:SLH_N]
    pk_root = pk[SLH_N:]
    r = sig[:SLH_N]
    fors_len = SLH_K * (SLH_A + 1) * SLH_N
    sig_fors = sig[SLH_N : SLH_N + fors_len]
    sig_ht = sig[SLH_N + fors_len :]

    digest = _slh_hash_msg(r, pk_seed, pk_root, m_prime)
    ka_bytes = (SLH_K * SLH_A + 7) // 8
    tree_bytes = (SLH_H - SLH_HP + 7) // 8
    leaf_bytes = (SLH_HP + 7) // 8
    md = digest[:ka_bytes]
    tmp_tree = digest[ka_bytes : ka_bytes + tree_bytes]
    tmp_leaf = digest[ka_bytes + tree_bytes : ka_bytes + tree_bytes + leaf_bytes]
    idx_tree = int.from_bytes(tmp_tree, "big") & ((1 << (SLH_H - SLH_HP)) - 1)
    idx_leaf = int.from_bytes(tmp_leaf, "big") & ((1 << SLH_HP) - 1)

    node = _fors_pk_from_sig(sig_fors, md, pk_seed, idx_tree, idx_leaf)
    xmss_len = (SLH_LEN + SLH_HP) * SLH_N
    cur_tree = idx_tree
    cur_leaf = idx_leaf
    for layer in range(SLH_D):
        xmss_sig = sig_ht[layer * xmss_len : (layer + 1) * xmss_len]
        sig_wots = xmss_sig[: SLH_LEN * SLH_N]
        auth = xmss_sig[SLH_LEN * SLH_N :]
        node = _xmss_node_from_sig(cur_leaf, sig_wots, auth, node, pk_seed, layer, cur_tree)
        cur_leaf = cur_tree & ((1 << SLH_HP) - 1)
        cur_tree >>= SLH_HP
    return node == pk_root


def merkle_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def merkle_join(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _merkle_split(size: int) -> int:
    p = 1
    while p < size:
        p <<= 1
    return p >> 1


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    k = _merkle_split(len(leaves))
    return merkle_join(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def verify_consistency(old: int, new: int, first: bytes, second: bytes, path: list[bytes]) -> bool:
    if old > new:
        return False
    if old == new:
        return len(path) == 0 and first == second
    if old == 0:
        return len(path) == 0 and first == hashlib.sha256(b"").digest()
    work = list(path)
    if old & (old - 1) == 0:
        work.insert(0, first)
    if not work:
        return False
    f, s = old - 1, new - 1
    while f & 1:
        f >>= 1
        s >>= 1
    a = b = work[0]
    for c in work[1:]:
        if s == 0:
            return False
        if (f & 1) or f == s:
            a = merkle_join(c, a)
            b = merkle_join(c, b)
            while (f & 1) == 0 and f != 0:
                f >>= 1
                s >>= 1
        else:
            b = merkle_join(b, c)
        f >>= 1
        s >>= 1
    return a == first and b == second and s == 0


def verify_inclusion(leaf_hash: bytes, index: int, size: int, path: list[bytes], expected_root: bytes) -> bool:
    if index >= size:
        return False
    place, last, h = index, size - 1, leaf_hash
    for step in path:
        if last == 0:
            return False
        if (place & 1) or place == last:
            h = merkle_join(step, h)
            while (place & 1) == 0 and place != 0:
                place >>= 1
                last >>= 1
        else:
            h = merkle_join(h, step)
        place >>= 1
        last >>= 1
    return last == 0 and h == expected_root


def _read_cbor_arg(buf: bytes, pos: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, pos
    if ai == 24:
        if pos + 1 > len(buf):
            raise VectorError("cbor_truncated", "truncated 1-byte argument")
        val = buf[pos]
        if val < 24:
            raise VectorError("cbor_non_canonical_int", f"uint {val} encoded with 1 byte")
        return val, pos + 1
    if ai == 25:
        if pos + 2 > len(buf):
            raise VectorError("cbor_truncated", "truncated 2-byte argument")
        val = int.from_bytes(buf[pos : pos + 2], "big")
        if val < 256:
            raise VectorError("cbor_non_canonical_int", f"uint {val} encoded with 2 bytes")
        return val, pos + 2
    if ai == 26:
        if pos + 4 > len(buf):
            raise VectorError("cbor_truncated", "truncated 4-byte argument")
        val = int.from_bytes(buf[pos : pos + 4], "big")
        if val < 65536:
            raise VectorError("cbor_non_canonical_int", f"uint {val} encoded with 4 bytes")
        return val, pos + 4
    if ai == 27:
        if pos + 8 > len(buf):
            raise VectorError("cbor_truncated", "truncated 8-byte argument")
        val = int.from_bytes(buf[pos : pos + 8], "big")
        if val < (1 << 32):
            raise VectorError("cbor_non_canonical_int", f"uint {val} encoded with 8 bytes")
        return val, pos + 8
    if ai == 31:
        raise VectorError("cbor_indefinite_length", "indefinite-length encoding forbidden")
    raise VectorError("cbor_invalid_ai", f"reserved additional info {ai}")


def _decode_cbor_item(buf: bytes, pos: int) -> tuple[Any, int]:
    if pos >= len(buf):
        raise VectorError("cbor_truncated", "unexpected end of input")
    initial = buf[pos]
    mt = initial >> 5
    ai = initial & 0x1F
    pos += 1
    if mt == 7:
        if ai in (25, 26, 27):
            raise VectorError("cbor_float_forbidden", f"IEEE-754 float (ai={ai}) forbidden")
        if ai == 31:
            raise VectorError("cbor_indefinite_length", "unexpected break byte 0xff")
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai == 22:
            return None, pos
        raise VectorError("cbor_invalid_simple", f"disallowed simple value ai={ai}")

    val, pos = _read_cbor_arg(buf, pos, ai)
    if mt == 0:
        return val, pos
    if mt == 1:
        return -1 - val, pos
    if mt == 2:
        if pos + val > len(buf):
            raise VectorError("cbor_truncated", "truncated byte string")
        return buf[pos : pos + val], pos + val
    if mt == 3:
        if pos + val > len(buf):
            raise VectorError("cbor_truncated", "truncated text string")
        raw = buf[pos : pos + val]
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise VectorError("cbor_invalid_utf8", str(exc)) from exc
        return text, pos + val
    if mt == 4:
        arr = []
        for _ in range(val):
            item, pos = _decode_cbor_item(buf, pos)
            arr.append(item)
        return arr, pos
    if mt == 5:
        out: dict[Any, Any] = {}
        seen_raw: set[bytes] = set()
        prev_raw: bytes | None = None
        for _ in range(val):
            k_start = pos
            k_val, pos = _decode_cbor_item(buf, pos)
            k_raw = buf[k_start:pos]
            if isinstance(k_val, (list, dict)):
                raise VectorError("cbor_invalid_key_type", "container map keys forbidden")
            if k_raw in seen_raw or (type(k_val), k_val) in {(type(k), k) for k in out}:
                raise VectorError("cbor_duplicate_key", f"duplicate map key {k_val!r}")
            if prev_raw is not None and k_raw <= prev_raw:
                raise VectorError("cbor_unsorted_keys", f"map key {k_val!r} out of deterministic order")
            seen_raw.add(k_raw)
            prev_raw = k_raw
            v_val, pos = _decode_cbor_item(buf, pos)
            out[k_val] = v_val
        return out, pos
    if mt == 6:
        raise VectorError("cbor_tag_forbidden", f"CBOR tag {val} forbidden in deterministic envelope")
    raise VectorError("cbor_invalid_mt", f"unknown major type {mt}")


def decode_cbor_deterministic(buf: bytes) -> Any:
    value, pos = _decode_cbor_item(buf, 0)
    if pos != len(buf):
        raise VectorError("cbor_trailing_bytes", f"{len(buf) - pos} trailing bytes")
    return value


def _encode_cbor_head(mt: int, n: int) -> bytes:
    prefix = mt << 5
    if n < 24:
        return bytes([prefix | n])
    if n < 256:
        return bytes([prefix | 24, n])
    if n < 65536:
        return bytes([prefix | 25]) + n.to_bytes(2, "big")
    if n < (1 << 32):
        return bytes([prefix | 26]) + n.to_bytes(4, "big")
    return bytes([prefix | 27]) + n.to_bytes(8, "big")


def encode_cbor_deterministic(val: Any) -> bytes:
    if isinstance(val, bool):
        return b"\xf5" if val else b"\xf4"
    if val is None:
        return b"\xf6"
    if isinstance(val, int):
        if val >= 0:
            return _encode_cbor_head(0, val)
        return _encode_cbor_head(1, -1 - val)
    if isinstance(val, bytes):
        return _encode_cbor_head(2, len(val)) + val
    if isinstance(val, str):
        enc = val.encode("utf-8")
        return _encode_cbor_head(3, len(enc)) + enc
    if isinstance(val, list):
        return _encode_cbor_head(4, len(val)) + b"".join(encode_cbor_deterministic(x) for x in val)
    if isinstance(val, dict):
        encoded_items = []
        for k, v in val.items():
            encoded_items.append((encode_cbor_deterministic(k), encode_cbor_deterministic(v)))
        encoded_items.sort(key=lambda pair: pair[0])
        for i in range(1, len(encoded_items)):
            if encoded_items[i][0] == encoded_items[i - 1][0]:
                raise VectorError("cbor_duplicate_key", "duplicate key while encoding")
        return _encode_cbor_head(5, len(encoded_items)) + b"".join(k + v for k, v in encoded_items)
    if isinstance(val, float):
        raise VectorError("cbor_float_forbidden", "floats forbidden in deterministic CBOR")
    raise VectorError("cbor_unsupported_type", str(type(val)))


def load_strict_json(raw: str) -> Any:
    def reject_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise VectorError("json_duplicate_key", f"duplicate JSON key {k!r}")
            obj[k] = v
        return obj

    def reject_float(token: str) -> Any:
        raise VectorError("json_float_forbidden", f"floating-point token {token!r} forbidden")

    return json.loads(raw, object_pairs_hook=reject_dups, parse_float=reject_float)


def _decode_hex_exact(label: str, value: str, expected_len: int | None = None) -> bytes:
    if not isinstance(value, str):
        raise VectorError("encoding_invalid", f"{label} must be hex string")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise VectorError("encoding_invalid", f"{label} invalid hex") from exc
    if value != raw.hex():
        raise VectorError("encoding_invalid", f"{label} must be lowercase canonical hex")
    if expected_len is not None and len(raw) != expected_len:
        raise VectorError("encoding_invalid", f"{label} expected {expected_len} bytes, got {len(raw)}")
    return raw


def _v1_canonical_line(entry: dict[str, Any]) -> str:
    tier = entry["tier"]
    tier_debug = TIER_SNAKE_TO_DEBUG.get(tier)
    if tier_debug is None:
        raise VectorError("invalid_tier", f"unknown tier {tier!r}")
    return (
        f"{V1_RECEIPT_TAG}|{entry['seq']}|{entry['prev_hash_hex']}|"
        f"{entry['subsystem']}|{entry['action']}|{tier_debug}|{entry['payload_digest_hex']}"
    )


def _verify_v1_hybrid_sig(
    message: bytes, sig: dict[str, Any], signer: dict[str, Any], require_pq: bool
) -> bool:
    if sig.get("algorithm") != V1_HYBRID_ALG:
        raise VectorError("unsupported_algorithm", f"got {sig.get('algorithm')!r}")
    if (
        sig.get("key_id") != signer.get("key_id")
        or sig.get("ed25519_pubkey_hex") != signer.get("ed25519_pubkey_hex")
        or sig.get("slh_dsa_pubkey_hex") != signer.get("slh_dsa_pubkey_hex")
    ):
        raise VectorError("untrusted_signer", "signature key material does not match signer")
    msg_sha = hashlib.sha256(message).hexdigest()
    if sig.get("message_sha256_hex") != msg_sha:
        raise VectorError("signature_digest_mismatch", "message_sha256_hex mismatch")
    ed_pk = _decode_hex_exact("ed25519_pubkey_hex", sig["ed25519_pubkey_hex"], 32)
    ed_sig = _decode_hex_exact("ed25519_sig_hex", sig["ed25519_sig_hex"], 64)
    if not ed25519_verify_strict(ed_pk, message, ed_sig):
        raise VectorError("ed25519_invalid", "Ed25519 verification failed")
    slh_pk = _decode_hex_exact("slh_dsa_pubkey_hex", sig["slh_dsa_pubkey_hex"], SLH_PK_LEN)
    slh_b64 = sig.get("slh_dsa_sig_b64")
    if slh_b64 is not None:
        try:
            slh_sig = base64.b64decode(slh_b64, validate=True)
        except Exception as exc:
            raise VectorError("encoding_invalid", "invalid slh_dsa_sig_b64") from exc
        if len(slh_sig) != SLH_SIG_LEN:
            raise VectorError("encoding_invalid", f"slh_dsa_sig length {len(slh_sig)}")
        if hashlib.sha256(slh_sig).hexdigest() != sig.get("slh_dsa_sig_sha256_hex"):
            raise VectorError("slh_dsa_invalid", "slh_dsa_sig_sha256_hex mismatch")
        if not slh_dsa_sha2_128f_verify(slh_pk, message, slh_sig, V1_SLH_CONTEXT):
            raise VectorError("slh_dsa_invalid", "FIPS 205 SLH-DSA-SHA2-128f verification failed")
        return True
    if require_pq:
        raise VectorError("pq_claim_without_full_slh_dsa", "full SLH-DSA-SHA2-128f signature required")
    return False


def verify_v1_chain_bundle(doc: dict[str, Any]) -> None:
    if doc.get("schema") != V1_HISTORY_SCHEMA:
        raise VectorError("schema_mismatch", f"got {doc.get('schema')!r}")
    entries = doc["entries"]
    lines = doc.get("canonical_lines")
    if lines is not None and len(lines) != len(entries):
        raise VectorError("canonical_line_count_mismatch", "canonical_lines length mismatch")

    expected_prev = GENESIS_HEX
    leaf_hashes: list[bytes] = []
    for idx, entry in enumerate(entries):
        if entry["seq"] != idx:
            raise VectorError("non_contiguous_seq", f"expected seq {idx}, got {entry['seq']}")
        if entry["prev_hash_hex"] != expected_prev:
            raise VectorError("broken_prev_hash", f"seq {idx} prev_hash mismatch")
        if "|" in entry["subsystem"] or "|" in entry["action"]:
            raise VectorError("delimiter_collision", "pipe delimiter inside v1 field")
        rebuilt_line = _v1_canonical_line(entry)
        if lines is not None:
            raw_line = lines[idx]
            if raw_line != rebuilt_line:
                raise VectorError("canonical_line_mismatch", f"seq {idx} canonical_line mismatch")
            line_bytes = raw_line.encode("utf-8")
        else:
            line_bytes = rebuilt_line.encode("utf-8")
        computed = blake3_digest(line_bytes).hex()
        if entry["entry_hash_hex"] != computed:
            raise VectorError("entry_hash_mismatch", f"seq {idx} entry_hash_hex mismatch")
        leaf_hashes.append(merkle_leaf(line_bytes))
        expected_prev = computed

    if "expected_head_hash_hex" in doc and doc["expected_head_hash_hex"] is not None:
        if expected_prev != doc["expected_head_hash_hex"]:
            raise VectorError("head_hash_mismatch", "expected_head_hash_hex mismatch")

    tree_size = len(leaf_hashes)
    signer = doc.get("signer")
    for cp in doc.get("checkpoints", []):
        if signer is None:
            raise VectorError("missing_signer", "checkpoint present without signer")
        claimed_pq = cp.get("claimed_pq_verified", True)
        pq_ok = _verify_v1_hybrid_sig(
            cp["canonical_payload"].encode("utf-8"),
            cp["hybrid_signature"],
            signer,
            require_pq=bool(claimed_pq),
        )
        if claimed_pq and not pq_ok:
            raise VectorError("pq_claim_without_full_slh_dsa", "claimed PQ without verified SLH-DSA")
        parts = cp["canonical_payload"].split("|")
        if len(parts) != 4 or parts[0] != V1_CHECKPOINT_TAG:
            raise VectorError("invalid_checkpoint", "bad checkpoint format")
        if not parts[1].startswith("size=") or not parts[2].startswith("root=") or not parts[3].startswith("epoch="):
            raise VectorError("invalid_checkpoint", "bad checkpoint fields")
        cp_size = int(parts[1][5:])
        cp_root = _decode_hex_exact("checkpoint root", parts[2][5:], 32)
        int(parts[3][6:])
        if cp_size > tree_size:
            raise VectorError("truncated_chain", f"checkpoint size {cp_size} > entries {tree_size}")
        actual_root = merkle_root(leaf_hashes[:cp_size])
        if actual_root != cp_root:
            raise VectorError("merkle_root_mismatch", f"signed root != computed root at size {cp_size}")

    for pf in doc.get("consistency_proofs", []):
        first = pf["first"]
        second = pf["second"]
        if first > second or second > tree_size:
            raise VectorError("consistency_out_of_bounds", f"{first}->{second} > {tree_size}")
        first_root = _decode_hex_exact("first_root", pf["first_root"], 32)
        second_root = _decode_hex_exact("second_root", pf["second_root"], 32)
        path = [_decode_hex_exact("path node", p, 32) for p in pf["path"]]
        if merkle_root(leaf_hashes[:first]) != first_root:
            raise VectorError("invalid_consistency_proof", "first_root mismatch")
        if merkle_root(leaf_hashes[:second]) != second_root:
            raise VectorError("invalid_consistency_proof", "second_root mismatch")
        if not verify_consistency(first, second, first_root, second_root, path):
            raise VectorError("invalid_consistency_proof", "RFC 9162 consistency check failed")

    for inc in doc.get("inclusion_proofs", []):
        idx = inc["index"]
        size = inc["size"]
        if size > tree_size or idx >= size:
            raise VectorError("invalid_inclusion_proof", "index/size out of bounds")
        root = _decode_hex_exact("inclusion root", inc["root"], 32)
        path = [_decode_hex_exact("inclusion node", p, 32) for p in inc["path"]]
        if not verify_inclusion(leaf_hashes[idx], idx, size, path, root):
            raise VectorError("invalid_inclusion_proof", "RFC 9162 inclusion check failed")


def verify_v1_collision_pair(doc: dict[str, Any]) -> None:
    a = doc["a"]
    b = doc["b"]
    if (a["subsystem"], a["action"]) != (b["subsystem"], b["action"]):
        if a["canonical_line"] == b["canonical_line"] or a["entry_hash_hex"] == b["entry_hash_hex"]:
            raise VectorError("delimiter_collision", "distinct v1 fields produced identical canonical bytes")


def verify_v1_attenuation(doc: dict[str, Any]) -> None:
    grants = doc["grants"]
    if not grants:
        raise VectorError("empty_grant_chain", "no grants")
    prev = grants[0]
    for g in grants[1:]:
        if g["room_id"] != prev["room_id"]:
            raise VectorError("capability_widened", "room_id mismatch")
        if g["subject"] != prev["subject"]:
            raise VectorError("capability_widened", "subject mismatch")
        if g["max_cpu_millis"] > prev["max_cpu_millis"]:
            raise VectorError("capability_widened", "max_cpu_millis widened")
        if g["max_mem_mib"] > prev["max_mem_mib"]:
            raise VectorError("capability_widened", "max_mem_mib widened")
        if g["max_timeout_secs"] > prev["max_timeout_secs"]:
            raise VectorError("capability_widened", "max_timeout_secs widened")
        if g["allow_egress"] and not prev["allow_egress"]:
            raise VectorError("capability_widened", "allow_egress widened")
        if g["expires_epoch_s"] > prev["expires_epoch_s"]:
            raise VectorError("capability_widened", "expires_epoch_s widened")
        if g["attenuation_depth"] != prev["attenuation_depth"] + 1:
            raise VectorError("invalid_attenuation_depth", "attenuation_depth must increment by 1")
        prev = g


def _len_prefix(item: bytes) -> bytes:
    return struct.pack(">I", len(item)) + item


def v2_canonical_bytes(
    seq: int,
    prev_hash: bytes,
    subsystem: str,
    action: str,
    tier_code: int,
    payload_digest: bytes,
    capability_digest: bytes | None,
) -> bytes:
    fields = [
        struct.pack(">Q", seq),
        prev_hash,
        subsystem.encode("utf-8"),
        action.encode("utf-8"),
        bytes([tier_code]),
        payload_digest,
    ]
    if capability_digest is not None:
        fields.append(capability_digest)
    out = bytearray(_len_prefix(V2_RECEIPT_TAG))
    out.extend(struct.pack(">I", len(fields)))
    for f in fields:
        out.extend(_len_prefix(f))
    return bytes(out)


def verify_v2_envelope_obj(obj: dict[str, Any]) -> None:
    if not isinstance(obj, dict):
        raise VectorError("v2_invalid_shape", "top-level envelope must be a map")
    if obj.get("domain") != V2_RECEIPT_TAG.decode("utf-8"):
        raise VectorError("schema_mismatch", f"unexpected domain {obj.get('domain')!r}")
    seq = obj["seq"]
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise VectorError("v2_invalid_field", "seq must be unsigned int")
    prev_hash = obj["prev_hash"]
    if isinstance(prev_hash, str):
        prev_hash = _decode_hex_exact("prev_hash", prev_hash, 32)
    elif not isinstance(prev_hash, bytes) or len(prev_hash) != 32:
        raise VectorError("v2_invalid_field", "prev_hash must be 32 bytes")
    payload_digest = obj["payload_digest"]
    if isinstance(payload_digest, str):
        payload_digest = _decode_hex_exact("payload_digest", payload_digest, 32)
    elif not isinstance(payload_digest, bytes) or len(payload_digest) != 32:
        raise VectorError("v2_invalid_field", "payload_digest must be 32 bytes")
    cap_digest = obj.get("capability_digest")
    if cap_digest is not None:
        if isinstance(cap_digest, str):
            cap_digest = _decode_hex_exact("capability_digest", cap_digest, 32)
        elif not isinstance(cap_digest, bytes) or len(cap_digest) != 32:
            raise VectorError("v2_invalid_field", "capability_digest must be 32 bytes")
    tier = obj["tier"]
    if not isinstance(tier, int) or isinstance(tier, bool) or tier not in TIER_CODE_TO_NAME:
        raise VectorError("invalid_tier", f"invalid v2 tier {tier!r}")
    subsystem = obj["subsystem"]
    action = obj["action"]
    if not isinstance(subsystem, str) or not isinstance(action, str):
        raise VectorError("v2_invalid_field", "subsystem and action must be text")
    rebuilt = v2_canonical_bytes(seq, prev_hash, subsystem, action, tier, payload_digest, cap_digest)
    raw_canon = obj["canonical_bytes"]
    if isinstance(raw_canon, str):
        raw_canon = _decode_hex_exact("canonical_bytes", raw_canon)
    if raw_canon != rebuilt:
        raise VectorError("v2_canonical_bytes_mismatch", "canonical_bytes do not match length-prefixed encoding")
    entry_hash = obj["entry_hash"]
    if isinstance(entry_hash, str):
        entry_hash = _decode_hex_exact("entry_hash", entry_hash, 32)
    if blake3_digest(raw_canon) != entry_hash:
        raise VectorError("entry_hash_mismatch", "BLAKE3(canonical_bytes) != entry_hash")

    sig = obj["signature"]
    ed_pk = sig["ed25519_pubkey"]
    if isinstance(ed_pk, str):
        ed_pk = _decode_hex_exact("ed25519_pubkey", ed_pk, 32)
    ed_sig = sig["ed25519_sig"]
    if isinstance(ed_sig, str):
        ed_sig = _decode_hex_exact("ed25519_sig", ed_sig, 64)
    if not ed25519_verify_strict(ed_pk, raw_canon, ed_sig):
        raise VectorError("ed25519_invalid", "v2 Ed25519 verification failed")

    slh_pk = sig["slh_dsa_pubkey"]
    if isinstance(slh_pk, str):
        slh_pk = _decode_hex_exact("slh_dsa_pubkey", slh_pk, SLH_PK_LEN)
    expected_kid = "pk-" + blake3_digest(ed_pk + slh_pk).hex()[:16]
    if sig.get("key_id") != expected_kid:
        raise VectorError("untrusted_signer", f"key_id {sig.get('key_id')!r} != {expected_kid!r}")
    claimed_pq = obj.get("claimed_pq_verified", False)
    if not isinstance(claimed_pq, bool):
        raise VectorError("v2_invalid_field", "claimed_pq_verified must be bool")
    slh_sig = sig.get("slh_dsa_sig")
    if slh_sig is not None:
        if isinstance(slh_sig, str):
            slh_sig = base64.b64decode(slh_sig, validate=True)
        if not isinstance(slh_sig, bytes) or len(slh_sig) != SLH_SIG_LEN:
            raise VectorError("slh_dsa_invalid", "bad SLH-DSA signature length")
        if not slh_dsa_sha2_128f_verify(slh_pk, raw_canon, slh_sig, V2_SLH_CONTEXT):
            raise VectorError("slh_dsa_invalid", "v2 SLH-DSA-SHA2-128f verification failed")
        pq_verified = True
    else:
        pq_verified = False
    if claimed_pq and not pq_verified:
        raise VectorError("pq_claim_without_full_slh_dsa", "Ed25519-only receipt falsely claims PQ verification")


def verify_v2_no_collision_cbor(obj: Any) -> None:
    if not isinstance(obj, dict) or "a" not in obj or "b" not in obj:
        raise VectorError("v2_invalid_shape", "expected collision pair map")
    a = obj["a"]
    b = obj["b"]
    ca = v2_canonical_bytes(
        a["seq"], a["prev_hash"], a["subsystem"], a["action"], a["tier"], a["payload_digest"], None
    )
    cb = v2_canonical_bytes(
        b["seq"], b["prev_hash"], b["subsystem"], b["action"], b["tier"], b["payload_digest"], None
    )
    if ca != a["canonical_bytes"] or cb != b["canonical_bytes"]:
        raise VectorError("v2_canonical_bytes_mismatch", "pair canonical_bytes mismatch")
    if ca == cb:
        raise VectorError("delimiter_collision", "v2 canonical bytes collided")
    ha = blake3_digest(ca)
    hb = blake3_digest(cb)
    if ha != a["entry_hash"] or hb != b["entry_hash"]:
        raise VectorError("entry_hash_mismatch", "pair entry_hash mismatch")
    if ha == hb:
        raise VectorError("delimiter_collision", "v2 entry hashes collided")


def run_vector(entry: dict[str, Any]) -> None:
    path = VECTORS_DIR / entry["file"]
    kind = entry["kind"]
    if kind == "v1_chain":
        doc = load_strict_json(path.read_text(encoding="utf-8"))
        verify_v1_chain_bundle(doc)
    elif kind == "v1_collision":
        doc = load_strict_json(path.read_text(encoding="utf-8"))
        verify_v1_collision_pair(doc)
    elif kind == "v1_attenuation":
        doc = load_strict_json(path.read_text(encoding="utf-8"))
        verify_v1_attenuation(doc)
    elif kind == "v2_json":
        doc = load_strict_json(path.read_text(encoding="utf-8"))
        verify_v2_envelope_obj(doc)
    elif kind == "v2_cbor_hex":
        raw = bytes.fromhex(path.read_text(encoding="utf-8").strip())
        obj = decode_cbor_deterministic(raw)
        if encode_cbor_deterministic(obj) != raw:
            raise VectorError("cbor_non_canonical_reencode", "re-encoded CBOR differs")
        verify_v2_envelope_obj(obj)
    elif kind == "v2_cbor_bin":
        raw = path.read_bytes()
        obj = decode_cbor_deterministic(raw)
        if encode_cbor_deterministic(obj) != raw:
            raise VectorError("cbor_non_canonical_reencode", "re-encoded CBOR differs")
        verify_v2_envelope_obj(obj)
    elif kind == "v2_cbor_pair_hex":
        raw = bytes.fromhex(path.read_text(encoding="utf-8").strip())
        obj = decode_cbor_deterministic(raw)
        verify_v2_no_collision_cbor(obj)
    elif kind == "v2_cbor_raw_hex":
        raw = bytes.fromhex(path.read_text(encoding="utf-8").strip())
        obj = decode_cbor_deterministic(raw)
        if encode_cbor_deterministic(obj) != raw:
            raise VectorError("cbor_non_canonical_reencode", "re-encoded CBOR differs")
    else:
        raise VectorError("unknown_vector_kind", kind)


def main() -> int:
    manifest_path = VECTORS_DIR / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    passed = 0
    failed = 0
    pos_count = 0
    neg_count = 0

    for item in manifest["vectors"]:
        expect = item["expect"]
        if expect == "pass":
            pos_count += 1
        else:
            neg_count += 1
        try:
            run_vector(item)
            if expect == "pass":
                passed += 1
                print(f"PASS [positive] {item['file']}")
            else:
                failed += 1
                print(
                    f"FAIL [negative] {item['file']}: unexpectedly passed (expected {item['expected_error']})"
                )
        except VectorError as exc:
            if expect == "fail" and exc.code == item["expected_error"]:
                passed += 1
                print(f"PASS [negative] {item['file']} -> {exc.code}")
            elif expect == "fail":
                failed += 1
                print(
                    f"FAIL [negative] {item['file']}: got {exc.code} ({exc.detail}), expected {item['expected_error']}"
                )
            else:
                failed += 1
                print(f"FAIL [positive] {item['file']}: {exc}")

    print(f"Summary: {passed}/{passed + failed} vectors passed ({pos_count} positive, {neg_count} negative)")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
