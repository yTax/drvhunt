#!/usr/bin/env python3
"""Terminal UI for the catalog sweep.

Reads the cached result file on start, can run a live sweep, and shows the
selected driver's imports, IOCTL cluster and devices. Keys are listed in the
bottom bar; no mouse is required.
"""
import datetime
import json
import os

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import DataTable, Static

import sweep

ROOT = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(ROOT, "corpus", "sweep.json")

BG = "#0a0d12"
PANEL = "#0f141b"
BORDER = "#1e2836"
TEXT = "#d6deeb"
DIM = "#6b7a90"
ACCENT = "#f0b429"
GOOD = "#6fcf97"
BAD = "#ef6b73"
WARN = "#e2c08d"


def bar(score, width=12, color=ACCENT):
    filled = max(0, min(width, round(score / 12)))
    track = Text()
    track.append("\u2501" * filled, style=color)
    track.append("\u2501" * (width - filled), style="#2a3441")
    return track


class DrvHunt(App):
    TITLE = "drvhunt"

    CSS = """
    Screen {
        background: #0a0d12;
        color: #d6deeb;
    }

    #topbar {
        height: 1;
        background: #0a0d12;
    }

    #brand {
        width: auto;
        color: #f0b429;
        text-style: bold;
    }

    #product {
        width: 1fr;
        text-align: right;
        color: #6b7a90;
    }

    #rule {
        height: 1;
        background: #1e2836;
    }

    #body {
        height: 1fr;
    }

    #results {
        width: 1fr;
        border: round #1e2836;
        border-title-color: #6b7a90;
        border-subtitle-color: #6b7a90;
        border-subtitle-align: right;
        background: #0f141b;
    }

    #side {
        width: 52;
        border: round #1e2836;
        border-title-color: #6b7a90;
        background: #0f141b;
        padding: 0 1;
    }

    DataTable {
        background: #0f141b;
        color: #d6deeb;
    }

    DataTable > .datatable--header {
        background: #0f141b;
        color: #6b7a90;
        text-style: bold;
    }

    DataTable > .datatable--cursor {
        background: #1b2433;
        color: #ffffff;
    }

    DataTable > .datatable--hover {
        background: #141b26;
    }

    #details {
        height: 1fr;
        background: #0f141b;
    }

    #log {
        height: 6;
        border-top: solid #1e2836;
        background: #0a0d12;
        color: #6b7a90;
        scrollbar-size: 0 0;
    }

    #status {
        height: 1;
        background: #0f141b;
        color: #6b7a90;
        padding: 0 1;
    }
    """

    BINDINGS = [
        ("r", "run", "run sweep"),
        ("l", "load", "load cache"),
        ("s", "save", "save"),
        ("q", "quit", "quit"),
        ("j", "cursor_down", "down"),
        ("k", "cursor_up", "up"),
    ]

    def __init__(self, cache=None, download=None, redact=False):
        super().__init__()
        config = sweep.load_config()
        self.cache = cache or sweep.config_value(
            config, "ui", "cache", CACHE)
        self.download = download or sweep.config_value(
            config, "sweep", "download", 12)
        self.redact = redact
        self.drivers = []

    def compose(self) -> ComposeResult:
        with Horizontal(id="topbar"):
            yield Static("drvhunt", id="brand")
            yield Static("signed driver sweep", id="product")
        yield Static("", id="rule")
        with Horizontal(id="body"):
            with Vertical(id="results"):
                table = DataTable(id="table", cursor_type="row", zebra_stripes=False)
                table.add_columns("score", "state", "built", "driver", "flags",
                                  "codes")
                yield table
            with Vertical(id="side"):
                yield Static("", id="details")
        yield Static("", id="log")
        yield Static("", id="status")
    def on_mount(self):
        self.theme = "textual-dark"
        self.query_one("#results").border_title = "results"
        self.query_one("#side").border_title = "driver"
        self._status()
        self._load()

    def _status(self, text=None):
        state = text or "ready"
        keys = Text()
        for key, label in (("r", "run"), ("l", "load"), ("s", "save"),
                           ("q", "quit")):
            keys.append(f" {key} ", style=f"bold {BG} on {DIM}")
            keys.append(f" {label}   ", style=DIM)
        counts = Text.assemble(
            (str(len(self.drivers)), f"bold {ACCENT}"), (" drivers   ", DIM),
            (state, DIM))
        self.query_one("#status", Static).update(
            Text.assemble(counts, ("   ", DIM), keys))

    def _log(self, message):
        self.log_lines = (getattr(self, "log_lines", []) + [message])[-5:]
        self.query_one("#log", Static).update("\n".join(self.log_lines))

    def _load(self):
        if not os.path.exists(self.cache):
            self._log(f"no cache at {self.cache}")
            self._status("empty")
            return
        try:
            data = json.load(open(self.cache, encoding="utf-8"))
        except (OSError, ValueError) as exc:
            self._log(f"cache unreadable: {exc}")
            return
        self._set_rows(data, f"loaded {len(data)} drivers from cache")
        self._log("r runs a live sweep, s saves the current table")

    def _set_rows(self, drivers, note):
        self.drivers = drivers
        table = self.query_one("#table", DataTable)
        table.clear()
        for index, row in enumerate(drivers):
            table.add_row(
                self._score(row),
                self._state(row),
                self._built(row),
                self._bar(22) if self.redact else row["name"][:30],
                ",".join(row["flags"]),
                str(row["codes"]),
                key=str(index),
            )
        if drivers:
            table.move_cursor(row=0)
            self._details(drivers[0])
        self.query_one("#results").border_subtitle = f"{len(drivers)} drivers"
        self._log(note)
        self._status()

    def _bar(self, width):
        return Text("\u2588" * width, style="#38424f")

    def _score(self, row):
        score = row["score"]
        color = ACCENT if score >= 90 else ("#5aa7d6" if score >= 60 else DIM)
        return Text.assemble(
            (f"{score:>3} ", f"bold {TEXT}"),
            bar(score, 10, color),
        )

    def _state(self, row):
        if row["ms"]:
            return Text("\u25cf blocked", style=BAD)
        if row["lol"]:
            return Text("\u25cf listed", style=WARN)
        return Text("\u25cf clean", style=GOOD)

    def _built(self, row):
        if not row["built"]:
            return "-"
        return datetime.datetime.fromtimestamp(
            row["built"], datetime.timezone.utc).strftime("%Y-%m-%d")

    def _details(self, row):
        gate = "blocked by Microsoft" if row["ms"] else (
            "in LOLDrivers" if row["lol"] else "not on any blocklist")
        gate_style = BAD if row["ms"] else (WARN if row["lol"] else GOOD)
        verdict = "worth probing" if not row["ms"] and row["codes"] >= 4 else (
            "static lead")

        name = self._bar(22) if self.redact else Text(
            row["name"], style=f"bold {TEXT}")
        head = Text.assemble(
            name,
            ("\n"),
            (f"score {row['score']}", f"bold {ACCENT}"),
            ("    built ", DIM),
            (self._built(row), TEXT),
            ("    ", DIM),
            (verdict, gate_style),
            ("\n"),
            bar(row["score"], 38, ACCENT),
            ("\n"),
            ("-" * 44, BORDER),
            ("\n\n"),
        )
        fields = [
            ("signature", "WHQL (catalog)", 0),
            ("gate", row.get("gate", "unknown"), 0),
            ("blocklist", gate, 0),
            ("imports", ", ".join(row["apis"]), 0),
            ("ioctls", f"{row['codes']} codes", 0),
            ("symbolic", "yes" if row["link"] else "no", 0),
            ("device", (", ".join(row["devices"]) or "-")[:36], 24),
            ("package", row["package"][:32], 32),
            ("sha256", row["sha256"][:32], 32),
            ("update", row.get("update_id", "-"), 36),
        ]
        body = Text()
        for label, value, mask_width in fields:
            style = gate_style if label == "blocklist" else TEXT
            body.append(f"{label:<11}", style=DIM)
            if self.redact and mask_width:
                body.append_text(self._bar(mask_width))
                body.append("\n")
            else:
                body.append(f"{value}\n", style=style)
        head.append_text(body)
        self.query_one("#details", Static).update(head)

    def on_data_table_row_highlighted(self, event):
        index = int(event.row_key.value)
        if 0 <= index < len(self.drivers):
            self._details(self.drivers[index])

    @work(thread=True, exclusive=True)
    def action_run(self):
        self.call_from_thread(self._status, "running")
        self.call_from_thread(self._log, "querying catalog")
        try:
            drivers = sweep.run(
                pages=1, download=self.download,
                log=lambda message: self.call_from_thread(self._log, message))
        except Exception as exc:  # network or disk failure ends the run
            self.call_from_thread(self._log, f"sweep failed: {exc}")
            self.call_from_thread(self._status, "failed")
            return
        self.call_from_thread(self._set_rows, drivers, "sweep finished")

    def action_load(self):
        self._load()

    def action_save(self):
        if not self.drivers:
            self._log("nothing to save")
            return
        os.makedirs(os.path.dirname(self.cache), exist_ok=True)
        open(self.cache, "w", encoding="utf-8", newline="\n").write(
            json.dumps(self.drivers, indent=1))
        self._log(f"saved {len(self.drivers)} to {self.cache}")


if __name__ == "__main__":
    DrvHunt().run()
