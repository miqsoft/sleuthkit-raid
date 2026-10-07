#!/usr/bin/env python3
"""Reference vectors for tsk/raid's [raidstreams] tests, from our Dissect extension (a cross-check, not an independent reference).

Run in dissect.volume's venv, twice (two builds of the extension's dissect.volume):
  PYTHONPATH=<dissect.volume, RAID456 read_partial build> python gen_vectors.py wh   > wh.json
  PYTHONPATH=<dissect.volume, main build>                 python gen_vectors.py main > main.json
then  python gen_vectors.py inc wh.json main.json > raidstreams_vectors.inc

The `wh` build is the oracle for RAID456Stream.read_partial; `main` for RAID0Stream.read_partial,
RAID10Stream.read_partial and every failure_ranges(). In `main`, RAID0 / RAID10 re-read a failed span
per 512-byte sector; earlier vectors took the RAID10 oracle from the `wh` build. Members are
synthetic and deterministic (splitmix64 words), regenerated identically by the C++ test; bad
sectors are member-absolute byte ranges whose overlapping reads fail (FlakyFile below).
Opens nothing but in-memory buffers.
"""
import io
import json
import sys

MASK = (1 << 64) - 1


def splitmix64(x):
    x = (x + 0x9E3779B97F4A7C15) & MASK
    z = x
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK
    return z ^ (z >> 31)


def member_bytes(seed, m, size):
    out = bytearray(size)
    for w in range((size + 7) // 8):
        v = splitmix64((seed << 40) ^ (m << 32) ^ w)
        out[w * 8 : w * 8 + 8] = v.to_bytes(8, "little")[: max(0, min(8, size - w * 8))]
    return out


def fnv64(b):
    h = 0xCBF29CE484222325
    for x in b:
        h ^= x
        h = (h * 0x100000001B3) & MASK
    return h


class FlakyFile:
    """A file whose reads overlapping a bad range raise OSError("simulated bad sector: ...")."""

    def __init__(self, fh, bad_ranges):
        self._fh = fh
        self._bad = sorted(bad_ranges)

    def seek(self, offset, whence=0):
        return self._fh.seek(offset, whence)

    def tell(self):
        return self._fh.tell()

    def read(self, size=-1):
        start = self._fh.tell()
        end = start + size if size and size > 0 else start
        for bs, be in self._bad:
            if start < be and end > bs:
                raise OSError(f"simulated bad sector: read [{start}:{end}) overlaps [{bs}:{be})")
        return self._fh.read(size)


# ------------------------------------------------------------------------------------- cases
# kind, level, layout, chunk, n, member_sizes (list), data_offset, seed, missing, bad {m: [(s,e)]},
# vd_size (None = derived), consistent

def cases():
    out = []
    ck = 16384
    msz = 6 * ck + 4096  # 6 chunks of data after a 4 KiB data offset
    # RAID4/5/6 layouts
    l5 = [0, 1, 2, 3, 4, 5]
    l6 = [0, 1, 2, 3, 4, 5, 8, 9, 10, 16, 17, 18, 19, 20]
    seed = 1
    for level, layouts, ns in ((5, l5, (3, 4)), (4, [0], (3,)), (6, l6, (4, 5))):
        for lay in layouts:
            for n in ns:
                md = 2 if level == 6 else 1
                base = dict(kind="raid456", level=level, layout=lay, chunk=ck, n=n, sizes=[msz] * n,
                            data_offset=4096, vd_size=None)
                seed += 1
                # healthy, consistent
                out.append(dict(base, seed=seed, missing=[], bad={}, consistent=True))
                # each single missing member (consistent: rebuilt bytes must equal the data)
                for m in range(n):
                    out.append(dict(base, seed=seed, missing=[m], bad={}, consistent=True))
                # heterogeneous bad sectors, consistent
                bad = {0: [(4096 + 3 * 512, 4096 + 9 * 512), (4096 + ck + 100, 4096 + ck + 700)],
                       1: [(4096 + 5 * 512, 4096 + 12 * 512), (4096 + 3 * ck, 4096 + 3 * ck + 4096)],
                       n - 1: [(4096 + 2 * ck + 8000, 4096 + 2 * ck + 9000)]}
                out.append(dict(base, seed=seed, missing=[], bad=bad, consistent=True))
                out.append(dict(base, seed=seed, missing=[n - 1], bad={0: bad[0]}, consistent=True))
                if level == 6:
                    # two missing (every pair), consistent; plus a bad sector on a third member
                    for a in range(n):
                        for b in range(a + 1, n):
                            out.append(dict(base, seed=seed, missing=[a, b], bad={}, consistent=True))
                    out.append(dict(base, seed=seed, missing=[0, 1], bad={2: [(4096 + 512, 4096 + 2048)]},
                                    consistent=True))
                    # P/Q disagreement: random (inconsistent) members, one bad range -> parity_inconsistent
                    out.append(dict(base, seed=seed + 1000, missing=[], bad={1: [(4096 + 1000, 4096 + 3000)]},
                                    consistent=False))
                    out.append(dict(base, seed=seed + 1000, missing=[2], bad={}, consistent=False))
                # past the limit by membership (the unsolvable-unit fast path)
                out.append(dict(base, seed=seed, missing=list(range(md + 1)), bad={}, consistent=True))
                out.append(dict(base, seed=seed, missing=list(range(md + 1)), bad={n - 1: [(4096, 4096 + 700)]},
                                consistent=True))
                # inconsistent members, one missing (pure arithmetic check of the rebuild)
                out.append(dict(base, seed=seed + 2000, missing=[1], bad={}, consistent=False))
    # short reads: the array claims more than the members hold
    out.append(dict(kind="raid456", level=5, layout=2, chunk=ck, n=3, sizes=[msz] * 3, data_offset=4096,
                    vd_size=2 * (6 * ck) + 2 * ck, seed=7, missing=[], bad={2: [(4096 + 512, 4096 + 1024)]},
                    consistent=True, note="short"))
    out.append(dict(kind="raid456", level=6, layout=2, chunk=ck, n=4, sizes=[msz] * 4, data_offset=4096,
                    vd_size=2 * (6 * ck) + 2 * ck, seed=8, missing=[3], bad={}, consistent=True, note="short"))
    # RAID10: near2 n=4, near2 n=3, near3 n=3, far2 n=4, offset2 n=4
    for lay, n in ((0x102, 4), (0x102, 3), (0x103, 3), (0x201, 4), (0x10201, 4), (0x20102, 4)):
        near, far = lay & 0xFF, (lay >> 8) & 0xFF
        dsz = 6 * ck
        vsz = dsz * n // (near * far)
        base = dict(kind="raid10", level=10, layout=lay, chunk=ck, n=n, sizes=[dsz + 4096] * n, data_offset=4096,
                    vd_size=vsz, consistent=False)
        seed += 1
        out.append(dict(base, seed=seed, missing=[], bad={}))
        for m in range(n):
            out.append(dict(base, seed=seed, missing=[m], bad={}))
        out.append(dict(base, seed=seed, missing=[0, 1], bad={}))
        out.append(dict(base, seed=seed, missing=[1], bad={0: [(4096 + 100, 4096 + 900)], 2: [(4096, 4096 + ck)]}))
    # RAID0: equal sizes, missing members, bad sectors, unequal sizes (multi-zone)
    for n in (2, 3):
        base = dict(kind="raid0", level=0, layout=0, chunk=ck, n=n, sizes=[6 * ck + 4096] * n, data_offset=4096,
                    vd_size=6 * ck * n, consistent=False)
        seed += 1
        out.append(dict(base, seed=seed, missing=[], bad={}))
        out.append(dict(base, seed=seed, missing=[n - 1], bad={}))
        out.append(dict(base, seed=seed, missing=[0], bad={1: [(4096 + 512, 4096 + 1536)]}))
        out.append(dict(base, seed=seed, missing=[], bad={0: [(4096 + ck + 5, 4096 + ck + 6)]}))
        out.append(dict(base, seed=seed, missing=[], bad={}, vd_size=6 * ck * n + 3 * ck, note="beyond"))
    out.append(dict(kind="raid0", level=0, layout=0, chunk=ck, n=3, sizes=[4 * ck + 4096, 6 * ck + 4096, 6 * ck + 4096],
                    data_offset=4096, vd_size=16 * ck, seed=99, missing=[], bad={}, consistent=False, note="zones"))
    for i, c in enumerate(out):
        c["id"] = i
    return out


def build(c, mod):
    from dissect.volume.raid.raid import PhysicalDisk, VirtualDisk

    n = c["n"]
    members = [member_bytes(c["seed"], m, c["sizes"][m]) for m in range(n)]
    data_size = [s - c["data_offset"] for s in c["sizes"]]
    if c["level"] in (4, 5, 6):
        md = 2 if c["level"] == 6 else 1
        vsz = c["vd_size"] if c["vd_size"] is not None else min(data_size) // c["chunk"] * c["chunk"] * (n - md)
    else:
        vsz = c["vd_size"]
    if c["consistent"]:
        fill_parity(c, members, mod)

    def disk(m):
        return PhysicalDisk(FlakyFile(io.BytesIO(bytes(members[m])), [tuple(x) for x in c["bad"].get(m, [])]),
                            c["data_offset"], data_size[m])

    dmap = {m: (0, disk(m)) for m in range(n) if m not in c["missing"]}
    vd = VirtualDisk("t", "u", vsz, c["level"], c["layout"], c["chunk"], n, dmap)
    return vd


def fill_parity(c, members, mod):
    """P/Q over the data slots of every row, at the positions Dissect's own layout names."""
    from dissect.volume.raid.raid import PhysicalDisk, VirtualDisk

    n, ck, do = c["n"], c["chunk"], c["data_offset"]
    md = 2 if c["level"] == 6 else 1
    dmap = {m: (0, PhysicalDisk(io.BytesIO(bytes(members[m])), do, c["sizes"][m] - do)) for m in range(n)}
    vd = VirtualDisk("t", "u", 0, c["level"], c["layout"], ck, n, dmap)
    s = mod.RAID456Stream(vd)
    rows = (min(c["sizes"]) - do) // ck
    for row in range(rows):
        slot_to_disk, pd, qd = s._get_row_layout(row)
        p = bytes(ck)
        q = bytes(ck)
        for slot, d in slot_to_disk.items():
            blk = bytes(members[d][do + row * ck : do + (row + 1) * ck])
            p = mod._xor_bytes(p, blk)
            q = mod._xor_bytes(q, mod._gf_mul_bytes(mod._gf_pow_g(slot), blk))
        members[pd][do + row * ck : do + (row + 1) * ck] = p
        if c["level"] == 6 and qd is not None:
            members[qd][do + row * ck : do + (row + 1) * ck] = q


def queries(c, size):
    ck = c["chunk"]
    q = [(0, size), (1000, min(size - 1000, 50000)), (3 * ck + 700, min(size - 3 * ck - 700, 2 * ck + 333)),
         (size - 513, 513)]
    return [(o, l) for o, l in q if l > 0 and o + l <= size]


def canon(items, kind):
    return "".join(f"{kind} {a} {b} {t}\n" for a, b, t in items)


def run(which):
    from dissect.volume.raid import stream as mod

    res = []
    for c in cases():
        kinds = {"wh": ("raid456",), "main": ("raid0", "raid10")}[which]
        do_read = c["kind"] in kinds
        do_pred = which == "main"
        if not (do_read or do_pred):
            continue
        rec = {"id": c["id"]}
        try:
            vd = build(c, mod)
            cls = {"raid456": mod.RAID456Stream, "raid10": mod.RAID10Stream, "raid0": mod.RAID0Stream}[c["kind"]]
            s = cls(vd)
        except Exception as e:  # noqa: BLE001
            rec["construct_error"] = f"{type(e).__name__}: {e}"
            res.append(rec)
            continue
        size = vd.size
        rec["size"] = size
        if do_read:
            rq = []
            for o, l in queries(c, size):
                r = s.read_partial(o, l)
                assert len(r.data) == l
                f = [(x.offset, x.length, x.reason) for x in r.failures]
                rc = [(x.offset, x.length, x.detail) for x in r.recovered]
                rq.append({"off": o, "len": l, "data": fnv64(r.data), "nf": len(f), "f": fnv64(canon(f, "F").encode()),
                           "nr": len(rc), "r": fnv64(canon(rc, "R").encode()),
                           "f0": f[0][2] if f else "", "r0": rc[0][2] if rc else "",
                           "fb": sum(x[1] for x in f), "rb": sum(x[1] for x in rc)})
            rec["reads"] = rq
        if do_pred and hasattr(s, "failure_ranges"):
            p = [(x.offset, x.length, x.reason) for x in s.failure_ranges(0, size)]
            rec["pred"] = {"n": len(p), "h": fnv64(canon(p, "P").encode()), "p0": p[0][2] if p else ""}
        res.append(rec)
    json.dump(res, sys.stdout)


def cstr(s):
    return json.dumps(s)  # a JSON string literal is a valid C++ string literal for this text


def emit_inc(wh_path, main_path):
    wh = {r["id"]: r for r in json.load(open(wh_path))}
    mn = {r["id"]: r for r in json.load(open(main_path))}
    print("/* GENERATED by gen_vectors.py (oracle: Dissect, the wh build for raid456, the main build for raid0/raid10 "
          "and failure_ranges). Do not edit. */")
    for c in cases():
        r = wh.get(c["id"]) if c["kind"] == "raid456" else mn.get(c["id"])
        p = mn.get(c["id"], {})
        bad = ";".join(f"{m}:{s}-{e}" for m, rs in sorted(c["bad"].items()) for s, e in rs)
        sizes = ",".join(str(x) for x in c["sizes"])
        missing = ",".join(str(x) for x in c["missing"])
        vsz = c["vd_size"] if c["vd_size"] is not None else 0
        err = (r or {}).get("construct_error", "")
        print(f"V_CASE({c['id']}, {cstr(c['kind'])}, {c['level']}, {c['layout']}, {c['chunk']}, {c['n']}, "
              f"{cstr(sizes)}, {c['data_offset']}, {c['seed']}ULL, {cstr(missing)}, {cstr(bad)}, {vsz}ULL, "
              f"{int(c['consistent'])}, {cstr(err)})")
        for q in (r or {}).get("reads", []):
            print(f"V_READ({c['id']}, {q['off']}ULL, {q['len']}ULL, {q['data']}ULL, {q['nf']}, {q['f']}ULL, {q['fb']}ULL, "
                  f"{q['nr']}, {q['r']}ULL, {q['rb']}ULL, {cstr(q['f0'])}, {cstr(q['r0'])})")
        if "pred" in p:
            print(f"V_PRED({c['id']}, {p['pred']['n']}, {p['pred']['h']}ULL, {cstr(p['pred']['p0'])})")


if __name__ == "__main__":
    if sys.argv[1] == "inc":
        emit_inc(sys.argv[2], sys.argv[3])
    else:
        run(sys.argv[1])
