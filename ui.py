"""WRAITH // interactive content-discovery console."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import random
import re
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Center, Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Input, Label, RichLog, Select, Static

from wraith import (
    DEFAULT_PARTS,
    DEFAULT_STATUS,
    DEFAULT_WORDLIST,
    MAX_CONSECUTIVE_ERRORS,
    PARTS_DIR,
    USER_AGENT,
    Abort,
    Hit,
    Lanes,
    Scanner,
    build_lanes,
    parse_status,
    printable,
)

ICE = "#9fd8ff"
MID = "#5a86a8"
DIM = "#2c4356"
VIOLET = "#9b5de5"
RED = "#ff4d6d"
AMBER = "#ffd166"

# Plain ASCII, spaced out for a bit of size. Fancy Unicode "bold" letter forms
# are not in every terminal font and can render with the wrong width, which
# throws off the frame around them - plain letters are guaranteed monospace.
TITLE = " ".join("WRAITH")
GLITCH_CHARS = "▓▒░#@$%&*/\\|<>01"
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

TAGLINES = [
    "what you forgot still answers.",
    "every open path is a door.",
    "quiet halls hide loud mistakes.",
    "it was here before you looked.",
    "nothing is truly 404.",
    "walk the paths they forgot to lock.",
]

BOOT_LINES = [
    ("[*] booting WRAITH v0.1 ... made by CyberRaavan", DIM),
    ("[*] parallel content discovery over categorized wordlists", DIM),
    ("[!] every target must be inside an authorized scope", AMBER),
    ("[+] it was here before you looked.", RED),
    ("[>] enter a target domain and hit EXECUTE", ICE),
]

PART_CHOICES = [
    ("Default (6 parts)", "default"),
    ("Quick (critical only)", "quick"),
    ("Everything (all parts)", "all"),
]
RATE_CHOICES = [
    ("20 req/s (default)", 20),
    ("50 req/s (fast)", 50),
    ("100 req/s (max)", 100),
]
STATUS_STYLE = {2: f"bold {ICE}", 3: f"bold {VIOLET}", 4: f"bold {AMBER}", 5: f"bold {RED}"}
RATE = RATE_CHOICES[0][1]
MAX_DEPTH = 1


_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def _valid_host(host: str) -> bool:
    """A literal IP address, or a domain made only of valid DNS labels."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    labels = host.split(".")
    return bool(host) and len(host) <= 253 and all(_LABEL.match(label) for label in labels)


def normalize_target(raw: str) -> str:
    """Turn a bare domain/IP (with an optional port) or a full URL into a base URL."""
    value = raw.strip()
    if not value:
        raise ValueError("no target given")
    if "://" not in value:
        value = "https://" + value
    try:
        parts = urlsplit(value)
        host, port = parts.hostname, parts.port
    except ValueError:
        host = port = None
    if (
        host is None
        or parts.scheme not in ("http", "https")
        or not _valid_host(host)
        or parts.query
        or parts.fragment
    ):
        raise ValueError(f"'{raw.strip()}' is not a valid domain, IP or URL")
    path = (parts.path or "/").rstrip("/") + "/"
    rendered_host = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{rendered_host}{f':{port}' if port else ''}{path}"


def sources_for(choice: str) -> list[tuple[str, Path]]:
    """Map a part-selector choice to (name, file) pairs from the downloaded wordlists."""
    available = {f.stem: f for f in sorted(PARTS_DIR.glob("*.txt")) if f.stem != "starter"}
    if choice == "all":
        names = [n for n in DEFAULT_PARTS if n in available]
        names += [n for n in available if n not in DEFAULT_PARTS]
    elif choice == "quick":
        names = ["critical"] if "critical" in available else list(available)[:1]
    else:
        names = [n for n in DEFAULT_PARTS if n in available]
    if not names:
        return [("starter", DEFAULT_WORDLIST)]
    return [(n, available[n]) for n in names]


class Banner(Static):
    """A glitching title line, framed with a box sized to fit it."""

    def on_mount(self) -> None:
        self._restore()

    def _frame(self, title: str) -> Text:
        width = len(title) + 4
        text = Text()
        text.append("┌" + "─" * width + "┐\n", style=DIM)
        text.append("│  ", style=DIM)
        text.append(title, style=f"bold {ICE}")
        text.append("  │\n", style=DIM)
        text.append("└" + "─" * width + "┘", style=DIM)
        return text

    def _restore(self) -> None:
        self.update(self._frame(TITLE))
        self.set_timer(random.uniform(2.5, 6.0), self._glitch)

    def _glitch(self) -> None:
        glitched = "".join(random.choice(GLITCH_CHARS) if random.random() < 0.12 else ch for ch in TITLE)
        self.update(self._frame(glitched))
        self.set_timer(0.12, self._restore)


class Tagline(Static):
    """Typewriter that cycles through taglines."""

    def on_mount(self) -> None:
        self._lines = random.sample(TAGLINES, len(TAGLINES))
        self._index = 0
        self._pos = 0
        self.set_interval(0.06, self._tick)

    def _tick(self) -> None:
        line = self._lines[self._index]
        self._pos += 1
        if self._pos <= len(line):
            self.update(Text(f"> {line[: self._pos]}█", style=VIOLET))
        elif self._pos > len(line) + 60:
            self._index = (self._index + 1) % len(self._lines)
            self._pos = 0
        else:
            cursor = "█" if (self._pos // 8) % 2 == 0 else " "
            self.update(Text(f"> {line}{cursor}", style=VIOLET))


class AuthGate(ModalScreen[bool]):
    """Scope confirmation before any request is sent."""

    BINDINGS = [Binding("escape", "deny", "Abort")]

    def __init__(self, target: str, lanes: Lanes, rate: float) -> None:
        super().__init__()
        self.target_url = target
        self.lanes = lanes
        self.rate = rate

    def compose(self) -> ComposeResult:
        total = sum(len(v) for v in self.lanes.values())
        minutes = total / self.rate / 60
        breakdown = ", ".join(f"{name} ({len(paths)})" for name, paths in self.lanes.items())
        with Vertical(id="gate"):
            yield Label("[ RULES OF ENGAGEMENT ]", id="gate-title")
            yield Static(
                Text.assemble(
                    ("target  ", DIM),
                    (self.target_url, f"bold {RED}"),
                    "\n\n",
                    (f"parts   {breakdown}\n", ICE),
                    (
                        f"This sends at least {total} ordinary GET requests, about {minutes:.1f} min at "
                        f"{self.rate:g} req/s. Redirects are shown, never followed.\n\n",
                        ICE,
                    ),
                    ("Confirm this domain is inside an authorized engagement scope.", f"bold {AMBER}"),
                ),
                id="gate-body",
            )
            with Horizontal(id="gate-buttons"):
                yield Button("AUTHORIZED", id="gate-yes")
                yield Button("ABORT", id="gate-no")

    @on(Button.Pressed, "#gate-yes")
    def confirm(self) -> None:
        self.dismiss(True)

    @on(Button.Pressed, "#gate-no")
    def action_deny(self) -> None:
        self.dismiss(False)


class Wraith(App):
    TITLE = "WRAITH — content & dir enum"
    CSS_PATH = "wraith.tcss"
    BINDINGS = [
        Binding("ctrl+s", "save_report", "Save report", priority=True),
        Binding("ctrl+l", "clear_log", "Clear log", priority=True),
        Binding("ctrl+q", "quit", "Quit", priority=True),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.authorized: set[str] = set()
        self.current_target: str | None = None
        self.hits: list[Hit] = []
        self.scanner: Scanner | None = None
        self.scan_active = False
        self.progress_text = ""
        self._spin = 0

    def compose(self) -> ComposeResult:
        with Center():
            yield Banner(id="banner")
        yield Static(Text("content & dir enum", style=DIM), id="subbrand")
        yield Static(Text.assemble(("made by ", DIM), ("CyberRaavan", f"bold {RED}")), id="credit")
        yield Tagline(id="tagline")
        with Horizontal(id="command"):
            yield Static("root@wraith:~#", id="prompt")
            yield Input(placeholder="target domain  (e.g. example.com)", id="target")
            yield Button("EXECUTE", id="execute")
        with Horizontal(id="options"):
            yield Static("parts", classes="option-label")
            yield Select(PART_CHOICES, value="default", allow_blank=False, id="parts")
            yield Static("rate", classes="option-label")
            yield Select(RATE_CHOICES, value=RATE, allow_blank=False, id="rate")
        yield Static(id="status")
        with Horizontal(id="main"):
            yield DataTable(id="results", cursor_type="row")
            yield RichLog(id="opslog", wrap=True)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#results", DataTable).add_columns("STATUS", "SIZE", "PART", "URL", "LOCATION")
        self.query_one("#results").border_title = "RESULTS"
        self.query_one("#opslog").border_title = "OPS LOG"
        self.query_one("#target", Input).focus()
        self.set_interval(0.1, self.render_status)
        self.boot()

    # ------------------------------------------------------------ helpers

    @work(group="boot")
    async def boot(self) -> None:
        for message, style in BOOT_LINES:
            self.log_line(message, style)
            await asyncio.sleep(0.25)

    def log_line(self, message: str, style: str = ICE) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self.query_one("#opslog", RichLog).write(Text.assemble((f"[{stamp}] ", DIM), (message, style)))

    def render_status(self) -> None:
        self._spin = (self._spin + 1) % len(SPINNER)
        line = Text()
        line.append(" TARGET ", style=f"bold #000000 on {RED}")
        line.append(f" {self.current_target or '--'} ", style=f"bold {ICE}")
        line.append("│ ", style=DIM)
        if self.scan_active:
            line.append(f"{SPINNER[self._spin]} SCANNING  ", style=f"bold {AMBER}")
        else:
            line.append("· IDLE  ", style=DIM)
        if self.progress_text:
            line.append(self.progress_text, style=MID)
        status = self.query("#status")
        if status:
            status.first(Static).update(line)

    # --------------------------------------------------------------- scan

    @on(Input.Submitted, "#target")
    @on(Button.Pressed, "#execute")
    def request_scan(self, event) -> None:
        raw = self.query_one("#target", Input).value
        choice = self.query_one("#parts", Select).value
        rate = self.query_one("#rate", Select).value
        try:
            url = normalize_target(raw)
        except ValueError as exc:
            self.log_line(f"[!] {exc}", f"bold {RED}")
            return
        try:
            lanes = build_lanes(sources_for(choice), [])
        except OSError as exc:
            self.log_line(f"[!] cannot load wordlists: {exc}", f"bold {RED}")
            return
        if not lanes:
            self.log_line("[!] no wordlist entries available", f"bold {RED}")
            return
        if url in self.authorized:
            self.start_scan(url, lanes, rate)
            return

        def on_gate(confirmed: bool | None) -> None:
            if confirmed:
                self.authorized.add(url)
                self.log_line(f"[+] scope confirmed for {url}", ICE)
                self.start_scan(url, lanes, rate)
            else:
                self.log_line("[-] aborted: target not confirmed in scope", AMBER)

        self.push_screen(AuthGate(url, lanes, rate), on_gate)

    def start_scan(self, url: str, lanes: Lanes, rate: float) -> None:
        self.current_target = url
        self.hits = []
        self.progress_text = ""
        self.query_one("#results", DataTable).clear()
        self.run_scan(url, lanes, rate)

    @work(exclusive=True, group="scan")
    async def run_scan(self, url: str, lanes: Lanes, rate: float) -> None:
        self.scan_active = True
        started = time.monotonic()
        self.log_line(f"[*] target acquired: {url}", f"bold {RED}")
        # Enough workers to actually sustain the chosen rate, not just one per part.
        workers = max(20, len(lanes), int(rate))

        def report(hit: Hit) -> None:
            self.hits.append(hit)
            self.add_hit(hit)

        def on_progress(done: int, total: int, speed: float, active: dict[str, tuple[int, int]]) -> None:
            eta = f"{(total - done) / speed / 60:.1f} min left" if speed else "starting"
            parts = " ".join(f"{n}:{d}/{t}" for n, (d, t) in active.items())
            self.progress_text = f"{done}/{total} {speed:.0f} req/s, {eta} | {parts}"

        async with httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT},
            timeout=10.0,
            follow_redirects=False,
            limits=httpx.Limits(max_connections=workers, max_keepalive_connections=workers),
        ) as client:
            scanner = Scanner(client, rate, parse_status(DEFAULT_STATUS))
            scanner.max_errors = max(MAX_CONSECUTIVE_ERRORS, 2 * workers)
            self.scanner = scanner
            pending, seen = [(url, 0)], {url}
            try:
                while pending:
                    base, depth = pending.pop(0)
                    self.log_line(f"[*] scanning {printable(base)} with {workers} workers on {len(lanes)} part(s)")
                    directories = await scanner.scan_directory(base, lanes, workers, report, on_progress)
                    for directory in directories:
                        if depth < MAX_DEPTH and directory not in seen:
                            seen.add(directory)
                            pending.append((directory, depth + 1))
            except Abort as exc:
                self.log_line(f"[x] {exc}", f"bold {RED}")
                self.scan_active = False
                self.progress_text = ""
                return
        self.scan_active = False
        self.progress_text = ""
        elapsed = time.monotonic() - started
        self.log_line(
            f"[*] sweep complete in {elapsed:.1f}s, {len(self.hits)} found, {scanner.errors} errors. "
            "ctrl+s saves the report",
            f"bold {ICE}",
        )
        if scanner.rate_limited:
            self.log_line(f"[!] {scanner.rate_limited} paths stayed rate limited (429)", AMBER)

    def add_hit(self, hit: Hit) -> None:
        style = STATUS_STYLE.get(hit.status // 100, ICE)
        self.query_one("#results", DataTable).add_row(
            Text(str(hit.status), style=style), str(hit.size), hit.part, hit.url, hit.location or "-"
        )
        arrow = f" -> {hit.location}" if hit.location else ""
        self.log_line(printable(f"[+] {hit.status} {hit.part} {hit.url}{arrow}"), style)

    # ------------------------------------------------------------ actions

    def action_save_report(self) -> None:
        if not self.current_target or not self.hits:
            self.log_line("[!] nothing to save yet, run a scan first", AMBER)
            return
        host = urlsplit(self.current_target).hostname or "target"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        out_dir = Path("reports")
        out_dir.mkdir(exist_ok=True)
        path = out_dir / f"{host}_{stamp}.json"
        payload = {
            "tool": "WRAITH",
            "author": "CyberRaavan",
            "target": self.current_target,
            "finished": datetime.now(timezone.utc).isoformat(),
            "results": [asdict(h) for h in self.hits],
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        self.log_line(f"[+] report saved: {path}", f"bold {ICE}")

    def action_clear_log(self) -> None:
        self.query_one("#opslog", RichLog).clear()


def run_ui() -> int:
    Wraith().run()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_ui())
