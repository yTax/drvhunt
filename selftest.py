#!/usr/bin/env python3
"""Offline checks for the parsers and the scoring. Run: python selftest.py

Network is never used. Checks that need the downloaded corpus are skipped when
corpus/ is absent, so a fresh clone still passes.
"""
import json
import os
import subprocess
import sys
import tempfile
import time

import analysis
import catalog
import drvhunt
import ioctls
import ledger
import sweep

ROOT = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(ROOT, "corpus")
NAMAZSO = os.path.join(CORPUS, "namazso")


def check(name, fn):
    try:
        result = fn()
    except AssertionError as exc:
        print(f"fail  {name}: {exc}")
        return False
    if result is False:
        print(f"fail  {name}")
        return False
    if result == "skip":
        print(f"skip  {name}")
        return True
    print(f"ok    {name}", f"({result})" if result not in (True, None) else "")
    return True


def drivers():
    if not os.path.isdir(NAMAZSO):
        return []
    return [os.path.join(NAMAZSO, n) for n in sorted(os.listdir(NAMAZSO))
            if n.lower().endswith(".sys")]


def test_blocklist():
    path = os.path.join(CORPUS, "DriverPolicy_Enforced.xml")
    if not os.path.exists(path):
        return "skip"
    hashes, names = drvhunt.load_blocklist(path)
    assert len(hashes) > 1000, f"only {len(hashes)} hashes"
    assert len(names) > 100, f"only {len(names)} names"
    return f"{len(hashes)} hashes, {len(names)} names"


def test_loldrivers():
    path = os.path.join(CORPUS, "loldrivers.csv")
    if not os.path.exists(path):
        return "skip"
    hashes = drvhunt.load_loldrivers(path)
    assert len(hashes) > 1000, f"only {len(hashes)} hashes"
    return f"{len(hashes)} hashes"


def test_pe():
    files = drivers()
    if not files:
        return "skip"
    info = drvhunt.read_pe(files[0])
    assert info["image_base"] > 0, "no image base"
    assert info["imports"], "no imports"
    assert info["built"] > 0, "no timestamp"
    return os.path.basename(files[0])


def test_classify():
    info = drvhunt.read_pe(drivers()[0]) if drivers() else None
    if not info:
        return "skip"
    flags = drvhunt.classify(info["imports"])
    assert flags, "no flags on a physical memory driver"
    return ",".join(flags)


def test_devices():
    if not drivers():
        return "skip"
    data = open(drivers()[0], "rb").read()
    names = drvhunt.device_names(data)
    for name in names:
        assert name.startswith("\\Device\\"), name
    return f"{len(names)} names"


def test_ioctls():
    if not drivers():
        return "skip"
    hits = 0
    for path in drivers()[:10]:
        detail, err = ioctls.scan(path)
        assert detail or err, "neither a result nor an error"
        if detail:
            assert detail["codes"], "result without codes"
            assert "handlers" in detail, "no handler map"
            assert all(isinstance(v, int) for v in detail["handlers"].values())
            hits += 1
    return f"{hits}/10 with codes"


def test_scoring():
    now = int(time.time())
    fresh = {"title": "Vendor System Driver Update (1.0)", "classification":
             "Drivers (Other Hardware)", "date": "1/1/2026", "version": "1.0"}
    stale = dict(fresh, date="1/1/2015")
    inf_only = dict(fresh, title="Vendor Monitor Driver Update (1.0)")
    assert catalog.score(fresh) > catalog.score(stale), "recency not weighted"
    assert catalog.score(inf_only) < catalog.score(fresh), "monitor not penalized"
    assert sweep.age_points(now) == 30
    assert sweep.age_points(0) == 0
    return "ok"


def test_pick():
    rows = [{"title": f"{name} Driver Update", "score": 10 - i}
            for i, name in enumerate(["A", "A", "A", "B", "C"])]
    picked = sweep.pick(rows, 5)
    assert [r["title"][0] for r in picked].count("A") == 2, "vendor cap broken"
    assert len(picked) == 4, "dedupe broken"
    return "ok"


def test_driver_rows():
    if not drivers():
        return "skip"
    rows = sweep.driver_rows(NAMAZSO, "corpus", set(), set(), set())
    assert rows, "no rows from the namazso corpus"
    assert all(isinstance(r["score"], int) for r in rows)
    return f"{len(rows)} rows"


def test_analysis():
    files = drivers()
    if not files:
        return "skip"
    loaded = analysis.load(files[0])
    assert loaded, "no .text"
    info, insns = loaded
    kind, _detail = analysis.gate(info)
    assert kind in ("SYSTEM", "token", "none"), kind
    sites = analysis.map_sites(info, insns)
    for site in sites:
        if "SystemBuffer" in site["expr"]:
            assert site["source"] == "user", "SystemBuffer site not marked user"
    return f"{len(sites)} map sites"


def test_ledger():
    a, b = "ab" * 32, "cd" * 32
    with tempfile.TemporaryDirectory() as dir:
        led = ledger.Ledger(os.path.join(dir, "t.db"))
        assert led.record(a, name="a.sys", source="local", flags=["mmmapio"]), "first insert not novel"
        assert not led.record(a, name="a.sys", source="local"), "second insert counted as novel"
        new = led.fold_feed("loldrivers", {a, b})
        assert new == 1, f"{new} new, expected 1"
        assert led.get(a)["known"] == 1, "folded sample not marked known"
        assert led.get(a)["source"] == "local", "first source not kept"
        # a known hash is not novel when it later turns up in a scan, and the scan fills blanks
        assert not led.record(b, name="c.sys", flags=["section-map"]), "known hash counted as novel"
        assert led.get(b)["flags"] == "section-map", "scan did not fill flags"
        assert led.get(b)["known"] == 1, "known not sticky"
        s = led.stats()
        assert s["total"] == 2 and s["known"] == 2, s
        led.close()
    return "ok"


def test_cli():
    if not drivers():
        return "skip"
    out = subprocess.run([sys.executable, os.path.join(ROOT, "drvhunt.py"),
                          NAMAZSO, "--json"], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr[:200]
    rows = json.loads(out.stdout)
    assert rows and "sha256" in rows[0]
    return f"{len(rows)} rows"


def main():
    checks = [
        ("blocklist parse", test_blocklist),
        ("loldrivers parse", test_loldrivers),
        ("pe parse", test_pe),
        ("import classify", test_classify),
        ("device strings", test_devices),
        ("ioctl clusters", test_ioctls),
        ("catalog scoring", test_scoring),
        ("package selection", test_pick),
        ("driver scan", test_driver_rows),
        ("gate and map analysis", test_analysis),
        ("ledger", test_ledger),
        ("cli json", test_cli),
    ]
    passed = sum(check(name, fn) for name, fn in checks)
    failed = len(checks) - passed
    print(f"\n{passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
