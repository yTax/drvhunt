#!/usr/bin/env python3
"""Persistent record of every driver hash the funnel has seen.

A sqlite table keyed by SHA-256: where a hash first turned up, when, what
primitives it imports, whether it is on an abuse feed, and the last verdict.
Dedup moves to the front of the funnel: a re-run records what it scans and
reports only the hashes it has not seen before, so repeated sweeps of a
DriverStore or the catalog surface new drivers instead of the same list.

Novelty is definitional here - a driver is novel when its hash is not in the
ledger. The Microsoft blocklist and the LOLDrivers feed fold in as known rows,
so a hash anyone already tracks is never mistaken for new.

Nothing is loaded or executed; files are read to hash and parse them.
"""
import argparse
import datetime
import hashlib
import os
import sqlite3

import drvhunt

ROOT = os.path.dirname(os.path.abspath(__file__))

SCHEMA = """
CREATE TABLE IF NOT EXISTS drivers (
    sha256     TEXT PRIMARY KEY,
    name       TEXT,
    source     TEXT,
    first_seen TEXT,
    last_seen  TEXT,
    built      INTEGER,
    flags      TEXT,
    known      INTEGER DEFAULT 0,
    verdict    TEXT
);
CREATE INDEX IF NOT EXISTS drivers_source ON drivers(source);
"""


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Ledger:
    def __init__(self, path):
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.execute("PRAGMA user_version = 1")

    def close(self):
        self.conn.commit()
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def seen(self, sha):
        row = self.conn.execute("SELECT 1 FROM drivers WHERE sha256=?", (sha.upper(),)).fetchone()
        return row is not None

    def get(self, sha):
        row = self.conn.execute("SELECT * FROM drivers WHERE sha256=?", (sha.upper(),)).fetchone()
        return dict(row) if row else None

    def record(self, sha, name=None, source=None, built=0, flags=None, known=None, verdict=None):
        """Insert a hash or refresh an existing row. Returns True when the hash
        was not in the ledger before, i.e. the driver is novel.

        first_seen and the first source stick; last_seen moves; blanks never
        overwrite a richer row; known is sticky once set."""
        sha = sha.upper()
        if isinstance(flags, (list, tuple)):
            flags = ",".join(flags)
        now = _now()
        row = self.conn.execute("SELECT * FROM drivers WHERE sha256=?", (sha,)).fetchone()
        if row is None:
            self.conn.execute(
                "INSERT INTO drivers(sha256,name,source,first_seen,last_seen,built,flags,known,verdict)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (sha, name or "", source or "", now, now, built or 0, flags or "",
                 1 if known else 0, verdict))
            return True
        self.conn.execute(
            "UPDATE drivers SET name=?,source=?,last_seen=?,built=?,flags=?,known=?,verdict=? WHERE sha256=?",
            (name or row["name"], row["source"] or (source or ""), now,
             built or row["built"], flags if flags else row["flags"],
             1 if (known or row["known"]) else 0,
             verdict if verdict is not None else row["verdict"], sha))
        return False

    def fold_feed(self, source, hashes, known=True):
        """Fold an abuse feed in as known rows. Returns how many were new."""
        new = sum(self.record(h, source=source, known=known) for h in hashes)
        self.conn.commit()
        return new

    def stats(self):
        c = self.conn
        total = c.execute("SELECT COUNT(*) FROM drivers").fetchone()[0]
        known = c.execute("SELECT COUNT(*) FROM drivers WHERE known=1").fetchone()[0]
        flagged = c.execute("SELECT COUNT(*) FROM drivers WHERE flags!=''").fetchone()[0]
        by_source = {(r[0] or "?"): r[1] for r in c.execute(
            "SELECT source,COUNT(*) FROM drivers GROUP BY source ORDER BY COUNT(*) DESC")}
        return {"total": total, "known": known, "samples": total - known,
                "flagged": flagged, "by_source": by_source}


def default_db():
    cfg = os.path.join(ROOT, "drvhunt.toml")
    if os.path.exists(cfg):
        import tomllib
        with open(cfg, "rb") as handle:
            db = (tomllib.load(handle).get("ledger") or {}).get("db")
        if db:
            return db if os.path.isabs(db) else os.path.join(ROOT, db)
    return os.path.join(ROOT, "corpus", "ledger.db")


def walk(target):
    if os.path.isdir(target):
        for root, _dirs, names in os.walk(target):
            for name in names:
                if name.lower().endswith((".sys", ".bin")):
                    yield os.path.join(root, name)
    else:
        yield target


def digest(path):
    info = drvhunt.read_pe(path)
    sha = hashlib.sha256(info["raw"]).hexdigest().upper()
    return sha, ",".join(drvhunt.classify(info["imports"])), info.get("built", 0)


def cmd_stats(args):
    s = Ledger(args.db).stats()
    print(f"{s['total']} hashes: {s['samples']} samples, {s['known']} known-bad, "
          f"{s['flagged']} with primitives")
    for source, count in s["by_source"].items():
        print(f"  {count:6} {source}")


def cmd_import(args):
    if not (args.loldrivers or args.blocklist):
        raise SystemExit("nothing to import: pass --loldrivers and/or --blocklist")
    with Ledger(args.db) as led:
        if args.loldrivers:
            n = led.fold_feed("loldrivers", drvhunt.load_loldrivers(args.loldrivers))
            print(f"loldrivers: {n} new")
        if args.blocklist:
            hashes, _names = drvhunt.load_blocklist(args.blocklist)
            n = led.fold_feed("blocklist", hashes)
            print(f"blocklist: {n} new")


def cmd_add(args):
    new = seen = 0
    with Ledger(args.db) as led:
        for path in walk(args.target):
            try:
                sha, flags, built = digest(path)
            except OSError:
                continue
            if led.record(sha, name=os.path.basename(path), source=args.source,
                          built=built, flags=flags):
                new += 1
            else:
                seen += 1
    print(f"{new} new, {seen} already in the ledger")


def cmd_novel(args):
    led = Ledger(args.db)
    for path in walk(args.target):
        try:
            sha, flags, _built = digest(path)
        except OSError:
            continue
        if not led.seen(sha):
            print(f"{sha[:12]} {flags or '-':24} {os.path.basename(path)}")
    led.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=None, help="sqlite path; defaults to [ledger].db in drvhunt.toml")
    sub = ap.add_subparsers(dest="command", required=True)

    stats = sub.add_parser("stats", help="counts by source")
    stats.set_defaults(func=cmd_stats)

    imp = sub.add_parser("import", help="fold abuse feeds in as known rows")
    imp.add_argument("--loldrivers")
    imp.add_argument("--blocklist")
    imp.set_defaults(func=cmd_import)

    add = sub.add_parser("add", help="record every .sys under a path")
    add.add_argument("target")
    add.add_argument("--source", default="local")
    add.set_defaults(func=cmd_add)

    novel = sub.add_parser("novel", help="list .sys under a path not yet in the ledger")
    novel.add_argument("target")
    novel.set_defaults(func=cmd_novel)

    args = ap.parse_args()
    if args.db is None:
        args.db = default_db()
    args.func(args)


if __name__ == "__main__":
    main()
