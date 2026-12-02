#!/usr/bin/env python3
"""WRAITH: web content discovery for authorized security testing."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import os
import re
import secrets
import sys
from collections import deque
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit

import httpx

USER_AGENT = "WRAITH/0.1 (authorized security testing)"
BODY_LIMIT = 1024 * 1024
PARTS_DIR = Path(__file__).with_name("wordlists")
DEFAULT_WORDLIST = PARTS_DIR / "starter.txt"
DEFAULT_PARTS = ("critical", "secrets", "backups", "admin", "api", "common")
PROGRESS_SECONDS = 5
DEFAULT_STATUS = "200-299,301,302,307,308,401,403,405,500"
MAX_CONSECUTIVE_ERRORS = 25
RETRIES_429 = 3


class Abort(Exception):
    """The scan cannot usefully continue."""


@dataclass(frozen=True)
class Response:
    status: int
    size: int
    words: int
    digest: str
    location: str


@dataclass(frozen=True)
class Hit:
    url: str
    status: int
    size: int
    location: str
    part: str


Lanes = dict[str, list[tuple[str, str]]]


def parse_status(spec: str) -> set[int]:
    """'200-204,301' -> {200, 201, 202, 203, 204, 301}"""
    codes: set[int] = set()
    for part in spec.split(","):
        low, _, high = part.strip().partition("-")
        codes.update(range(int(low), int(high or low) + 1))
    return codes


def load_words(path: Path) -> list[str]:
    words: dict[str, None] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        word = line.strip().lstrip("/")
        if not word or word.startswith("#"):
            continue
        # Dot segments would walk out of the directory being scanned.
        if any(segment in (".", "..") for segment in word.split("/")):
            continue
        words[word] = None
    return list(words)


def candidates(words: list[str], extensions: list[str]) -> list[tuple[str, str]]:
    """Return (path, suffix) pairs. The suffix selects the matching 404 baseline."""
    out: dict[str, str] = {}
    for word in words:
        out.setdefault(word, "")
        if word.endswith("/"):
            out[word] = "/"
            continue
        for ext in extensions:
            out.setdefault(f"{word}.{ext}", f".{ext}")
    return list(out.items())


def build_lanes(sources: list[tuple[str, Path]], extensions: list[str]) -> Lanes:
    """One lane of work per wordlist part. A path is only requested by the first part that has it."""
    seen: set[str] = set()
    lanes: Lanes = {}
    for name, file in sources:
        fresh = [c for c in candidates(load_words(file), extensions) if c[0] not in seen]
        seen.update(path for path, _ in fresh)
        if fresh:
            lanes[name] = fresh
    return lanes


def select_sources(args: argparse.Namespace) -> list[tuple[str, Path]]:
    """Turn -w and -p into (part name, file) pairs."""
    sources = []
    if args.parts or not args.wordlist:
        available = {f.stem: f for f in sorted(PARTS_DIR.glob("*.txt"))}
        if args.parts == "all":
            # Default parts first, so the most valuable ones win deduplication.
            names = [n for n in DEFAULT_PARTS if n in available]
            names += [n for n in available if n not in (*DEFAULT_PARTS, "starter")]
        elif args.parts:
            names = [n.strip() for n in args.parts.split(",") if n.strip()]
        else:
            names = [n for n in DEFAULT_PARTS if n in available]
        missing = [n for n in names if n not in available]
        if missing or (args.parts and not names):
            have = ", ".join(available) or "none, run: python fetch_wordlists.py"
            raise ValueError(f"unknown part(s): {', '.join(missing) or args.parts}. Available: {have}")
        sources = [(n, available[n]) for n in names]
    sources += [(f.stem, f) for f in args.wordlist or []]
    if not sources:
        print("[!] no wordlist parts yet, using the starter list. Run: python fetch_wordlists.py", file=sys.stderr)
        sources = [("starter", DEFAULT_WORDLIST)]
    # Two -w files may share a name.
    named: dict[str, Path] = {}
    for name, file in sources:
        unique, n = name, 2
        while unique in named:
            unique, n = f"{name}-{n}", n + 1
        named[unique] = file
    return list(named.items())


def encode(path: str) -> str:
    return quote(path, safe="/-._~!$&'()*+,;=:@%")


def printable(text: str) -> str:
    """Server-controlled text must not be able to send terminal escape codes."""
    return "".join(c if c.isprintable() else "?" for c in text)


def redirect_template(location: str, url: str, token: str) -> str:
    """Mark where a redirect echoes the requested path, e.g. /login?next={path}."""
    path = urlsplit(url).path
    for value, mark in ((quote(path, safe=""), "{quoted}"), (path, "{path}"), (token, "{token}")):
        location = location.replace(value, mark)
    return location


def fill_template(template: str, url: str, token: str) -> str:
    """The redirect a missing page would produce if it had been requested at this URL."""
    path = urlsplit(url).path
    for mark, value in (("{quoted}", quote(path, safe="")), ("{path}", path), ("{token}", token)):
        template = template.replace(mark, value)
    return template


def matches_baseline(result: Response, baseline: Response, url: str, token: str) -> bool:
    """True when a response looks like the server's answer for a missing path."""
    if result.status != baseline.status:
        return False
    if result.location or baseline.location:
        return result.location == fill_template(baseline.location, url, token)
    if result.digest == baseline.digest:
        return True
    # Dynamic error pages (timestamps, request ids) keep about the same shape.
    return (
        baseline.words > 10
        and result.words == baseline.words
        and abs(result.size - baseline.size) <= max(16, baseline.size // 50)
    )


class Scanner:
    def __init__(self, client: httpx.AsyncClient, rate: float, status: set[int]) -> None:
        self.client = client
        self.interval = 1 / rate
        self.status = status
        self.next_slot = 0.0
        self.errors = 0
        self.consecutive_errors = 0
        self.rate_limited = 0
        self.max_errors = MAX_CONSECUTIVE_ERRORS

    async def _throttle(self) -> None:
        now = asyncio.get_running_loop().time()
        slot = max(now, self.next_slot)
        self.next_slot = slot + self.interval
        await asyncio.sleep(slot - now)

    async def fetch(self, url: str, token: str) -> Response | None:
        for attempt in range(RETRIES_429 + 1):
            await self._throttle()
            try:
                async with self.client.stream("GET", url) as response:
                    if response.status_code == 429 and attempt < RETRIES_429:
                        retry_after = response.headers.get("retry-after", "")
                        delay = min(int(retry_after), 60) if retry_after.isdecimal() else 2 ** (attempt + 1)
                        loop_time = asyncio.get_running_loop().time()
                        # Pause every worker, not only the one that was refused.
                        self.next_slot = max(self.next_slot, loop_time + delay)
                        continue
                    body = bytearray()
                    async for chunk in response.aiter_bytes():
                        body += chunk
                        if len(body) >= BODY_LIMIT:
                            break
                    location = response.headers.get("location", "")
                    status = response.status_code
            except httpx.HTTPError:
                self.errors += 1
                self.consecutive_errors += 1
                if self.consecutive_errors >= self.max_errors:
                    raise Abort(f"{self.max_errors} requests failed in a row, is the target up?") from None
                return None
            self.consecutive_errors = 0
            if status == 429:
                self.rate_limited += 1
                return None
            # Error pages often echo the requested name; remove it before comparing.
            text = bytes(body[:BODY_LIMIT]).decode("utf-8", errors="replace")
            clean = re.sub(re.escape(token), "{}", text, flags=re.I) if token else text
            return Response(
                status=status,
                size=len(body[:BODY_LIMIT]),
                words=len(clean.split()),
                digest=hashlib.sha256(clean.encode()).hexdigest(),
                location=location,
            )
        return None

    async def baselines(self, base: str, suffix: str) -> list[Response]:
        found = []
        for length in (8, 16):
            token = secrets.token_hex(length)
            url = base + token + suffix
            result = await self.fetch(url, token)
            if result:
                found.append(replace(result, location=redirect_template(result.location, url, token)))
        if not found:
            raise Abort(f"could not get a baseline response from {base}")
        return found

    async def scan_directory(self, base: str, lanes: Lanes, workers: int, report, on_progress=None) -> list[str]:
        """Scan one directory and return the subdirectories that were found.

        Each worker is assigned a home part so all parts progress side by side.
        When its part is finished, it helps with the part that has the most left.
        on_progress(done, total, speed, active), if given, replaces the default
        stderr progress line (the UI console uses this to drive its own display).
        """
        suffixes = sorted({suffix for paths in lanes.values() for _, suffix in paths})
        baseline = {s: await self.baselines(base, s) for s in suffixes}
        queues = {name: deque(paths) for name, paths in lanes.items()}
        names = list(queues)
        total = sum(map(len, queues.values()))
        directories: list[str] = []

        async def worker(home: str) -> None:
            while True:
                part = home if queues[home] else max(names, key=lambda n: len(queues[n]))
                if not queues[part]:
                    return
                path, suffix = queues[part].popleft()
                url = base + encode(path)
                token = encode(path.rstrip("/").removesuffix(suffix))
                result = await self.fetch(url, token)
                if result is None or result.status not in self.status:
                    continue
                if any(matches_baseline(result, b, url, token) for b in baseline[suffix]):
                    continue
                location = result.location
                report(Hit(url, result.status, result.size, location, part))
                if url.endswith("/"):
                    directories.append(url)
                elif location and urljoin(url, location) == url + "/":
                    directories.append(url + "/")

        async def progress() -> None:
            loop = asyncio.get_running_loop()
            started = loop.time()
            while True:
                await asyncio.sleep(PROGRESS_SECONDS)
                left = sum(map(len, queues.values()))
                speed = (total - left) / (loop.time() - started)
                if on_progress:
                    active = {n: (len(lanes[n]) - len(queues[n]), len(lanes[n])) for n in names if queues[n]}
                    on_progress(total - left, total, speed, active)
                    continue
                eta = f"{left / speed / 60:.1f} min left" if speed else "waiting"
                active = " ".join(f"{n}:{len(lanes[n]) - len(queues[n])}/{len(lanes[n])}" for n in names if queues[n])
                print(f"[~] {total - left}/{total} {speed:.0f} paths/s, {eta} | {active}", file=sys.stderr, flush=True)

        reporter = asyncio.create_task(progress())
        tasks = [asyncio.create_task(worker(names[i % len(names)])) for i in range(workers)]
        try:
            await asyncio.gather(*tasks)
        finally:
            for task in [*tasks, reporter]:
                task.cancel()
        return directories


HUB_URL = os.environ.get("COVEN_HUB_URL")
HUB_TOKEN = os.environ.get("COVEN_HUB_TOKEN")
# Set only by COVEN when this run is one step of a chain, so the hub push can
# be tagged with the chain's own target identity instead of this process's -
# WRAITH's own target is always the same URL anyway, but BANSHEE/REAPER need
# this (see their copies of this constant) and WRAITH matches them for
# consistency.
HUB_TARGET = os.environ.get("COVEN_HUB_TARGET")


async def _push_hub(client: httpx.AsyncClient, path: str, payload: dict) -> None:
    """Optionally mirror a result to COVEN's local hub, in real time, in
    addition to the normal -o file this tool already writes. A complete
    no-op unless COVEN itself set COVEN_HUB_URL/COVEN_HUB_TOKEN for this
    process; WRAITH works exactly as before when run on its own. The hub
    being slow, offline, or gone mid-scan must never fail or stall the scan
    itself, so failures here are swallowed.
    """
    if not HUB_URL:
        return
    with contextlib.suppress(httpx.HTTPError, asyncio.TimeoutError):
        await client.post(
            f"{HUB_URL}{path}", json=payload, headers={"Authorization": f"Bearer {HUB_TOKEN}"}, timeout=2.0
        )


def make_client(timeout: float, insecure: bool, proxy: str | None, workers: int) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        headers={"User-Agent": USER_AGENT},
        timeout=timeout,
        follow_redirects=False,
        verify=not insecure,
        proxy=proxy,
        limits=httpx.Limits(max_connections=workers, max_keepalive_connections=workers),
    )


async def run(args: argparse.Namespace, lanes: Lanes, hits: list[Hit]) -> Scanner:
    # At least one worker for every part.
    workers = max(args.concurrency, len(lanes))
    # Redirects are reported, never followed, so the scan cannot leave the target.
    async with make_client(args.timeout, args.insecure, args.proxy, workers) as client:
        hub_pushes: list[asyncio.Task] = []

        def report(hit: Hit) -> None:
            hits.append(hit)
            arrow = f" -> {hit.location}" if hit.location else ""
            print(printable(f"{hit.status}  {hit.size:>8}  {hit.part:<12} {hit.url}{arrow}"), flush=True)
            if HUB_URL:
                payload = {"target": HUB_TARGET or args.url, "tool": "wraith", "url": hit.url, "status": hit.status}
                # Fire-and-forget would risk the process exiting before the
                # request is sent; track it so we can wait for it below instead.
                hub_pushes.append(asyncio.create_task(_push_hub(client, "/api/urls", payload)))

        scanner = Scanner(client, args.rate, parse_status(args.status))
        scanner.max_errors = max(MAX_CONSECUTIVE_ERRORS, 2 * workers)
        pending, seen = [(args.url, 0)], {args.url}
        while pending:
            base, depth = pending.pop(0)
            print(f"[*] scanning {printable(base)} with {workers} workers on {len(lanes)} part(s)", file=sys.stderr)
            for directory in await scanner.scan_directory(base, lanes, workers, report):
                if depth < args.depth and directory not in seen:
                    seen.add(directory)
                    pending.append((directory, depth + 1))
        if hub_pushes:
            await asyncio.gather(*hub_pushes)
    return scanner


def positive(kind):
    def convert(value: str):
        number = kind(value)
        if not number > 0:
            raise argparse.ArgumentTypeError("must be greater than 0")
        return number

    return convert


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="wraith", description=__doc__)
    parser.add_argument(
        "url", nargs="?", help="base URL, for example https://example.com/. Omit to open the console."
    )
    parser.add_argument("-w", "--wordlist", type=Path, action="append", help="your own list, repeat for several")
    parser.add_argument("-p", "--parts", help=f"downloaded parts, or 'all' (default: {','.join(DEFAULT_PARTS)})")
    parser.add_argument("-x", "--extensions", default="", help="comma separated, for example php,txt,bak")
    parser.add_argument("-c", "--concurrency", type=positive(int), default=20, help="parallel workers (default 20)")
    parser.add_argument("-r", "--rate", type=positive(float), default=20, help="max requests per second (default 20)")
    parser.add_argument("-d", "--depth", type=int, default=0, help="recursion depth into found directories (default 0)")
    parser.add_argument("-s", "--status", default=DEFAULT_STATUS, help=f"status codes to show ({DEFAULT_STATUS})")
    parser.add_argument("-t", "--timeout", type=positive(float), default=10, help="seconds per request (default 10)")
    parser.add_argument("-o", "--output", type=Path, help="save results as JSON")
    parser.add_argument("-k", "--insecure", action="store_true", help="skip TLS certificate verification")
    parser.add_argument("--authorized", action="store_true", help="confirm you may test this target, skips the prompt")
    parser.add_argument(
        "--proxy",
        help="proxy URL, e.g. http://127.0.0.1:8080 or socks5://127.0.0.1:9050 (for Tor, run it and point "
        "here; see github.com/cyberraavan/SHROUD to keep its circuit rotating)",
    )
    args = parser.parse_args(argv)
    if args.url is None:
        return args

    parts = urlsplit(args.url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.query or parts.fragment:
        parser.error("url must be http(s)://host[/path] with no query or fragment")
    args.url = args.url.rstrip("/") + "/"
    try:
        parse_status(args.status)
    except ValueError:
        parser.error("invalid --status value")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.url is None:
        from ui import run_ui  # imports textual only when the console is actually used

        return run_ui()
    extensions = [e.strip().lstrip(".") for e in args.extensions.split(",") if e.strip()]
    try:
        lanes = build_lanes(select_sources(args), extensions)
    except (OSError, ValueError) as exc:
        print(f"[!] cannot load wordlists: {exc}", file=sys.stderr)
        return 2
    if not lanes:
        print("[!] the wordlist is empty", file=sys.stderr)
        return 2

    if not args.authorized:
        total = sum(map(len, lanes.values()))
        print(f"Target: {args.url}")
        print("Parts:  " + ", ".join(f"{name} ({len(paths)})" for name, paths in lanes.items()))
        minutes = total / args.rate / 60
        print(f"This sends {total} or more requests, at least {minutes:.1f} min at {args.rate:g} req/s.")
        try:
            answer = input("Type 'yes' if you are authorized to test it: ")
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer.strip().lower() != "yes":
            print("[-] aborted", file=sys.stderr)
            return 1

    hits: list[Hit] = []
    code = 0
    complete = False
    try:
        scanner = asyncio.run(run(args, lanes, hits))
        complete = not scanner.errors and not scanner.rate_limited
        print(f"[*] done: {len(hits)} found, {scanner.errors} request errors", file=sys.stderr)
        if scanner.rate_limited:
            print(
                f"[!] {scanner.rate_limited} paths stayed rate limited (429) and were NOT checked. Lower --rate.",
                file=sys.stderr,
            )
    except Abort as exc:
        print(f"[x] {exc}", file=sys.stderr)
        code = 2
    except KeyboardInterrupt:
        print("\n[-] interrupted", file=sys.stderr)
        code = 130
    finally:
        if args.output:
            report = {"target": args.url, "complete": complete}
            report["results"] = [asdict(h) for h in hits]
            args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
            print(f"[*] saved {args.output}", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
