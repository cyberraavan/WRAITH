# WRAITH — content & directory enumeration

Web content discovery for **authorized** security testing.
It requests each path in a wordlist and shows the ones that exist. Run it as a
full-screen console where you just type a domain, or as a scriptable
command-line tool.

**Only scan systems you own or have written permission to test.**

## Install

Needs Python 3.10 or newer.

```sh
git clone https://github.com/cyberraavan/WRAITH.git
cd WRAITH
pip install -r requirements.txt
```

On Kali, use a virtual environment:

```sh
git clone https://github.com/cyberraavan/WRAITH.git && cd WRAITH
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
./venv/bin/python wraith.py https://example.com/
```

## Wordlists

The lists come with the repository, so you can scan right after cloning.
`wordlists/<part>.txt` holds each part, `wraith-wordlist.txt` combines them with a
heading per part, and `wordlists/manifest.json` records each source URL, SHA-256
and entry count. To update them from their sources:

```sh
python fetch_wordlists.py
```

| Part | What it looks for | Runs by default |
|---|---|---|
| `critical` | commonly leaked files and quick wins | yes |
| `secrets` | environment files, keys, config, version control | yes |
| `backups` | backups, database dumps, logs | yes |
| `admin` | login and admin pages | yes |
| `api` | API, Swagger and GraphQL paths | yes |
| `common` | common web paths | yes |
| `php` | PHP, phpMyAdmin, PHPUnit, Laravel, Symfony | no |
| `wordpress` | WordPress | no |
| `java` | Java, Spring, Tomcat, WebLogic | no |
| `dotnet` | ASP.NET and IIS | no |
| `servers` | Apache, nginx, AWS, Docker, Kubernetes | no |
| `directories` | large directory list (raft medium) | no |
| `files` | large file list (raft medium) | no |

Sources:
[SecLists](https://github.com/danielmiessler/SecLists),
[dirsearch](https://github.com/maurosoria/dirsearch),
[fuzz.txt](https://github.com/Bo0oM/fuzz.txt),
[FuzzDB](https://github.com/fuzzdb-project/fuzzdb),
[OneListForAll](https://github.com/six2dez/OneListForAll),
[bruteforce-lists](https://github.com/random-robbie/bruteforce-lists),
[leaky-paths](https://github.com/ayoubfathi/leaky-paths).
See [CREDITS.md](CREDITS.md).

The fetcher drops full URLs, query strings, placeholders, and path traversal
payloads. It does **not** remove paths with names like `shutdown`, `delete` or
`logout`. WRAITH only sends GET requests, but a badly built application can act
on a GET, so take care on production systems.

## Parallel workers

Each selected part is its own queue. Every worker has a home part, so all parts
progress at the same time. A worker whose part is finished helps with the part
that has the most left. A path in several selected parts is requested once.
There is always at least one worker per part.

**`-r` sets the real speed limit.** It is shared by all workers. More workers
only help when the server responds too slowly for the current ones to reach that
rate. Raise `-r` only as far as your rules of engagement and the target allow.

## Console

Run WRAITH with no URL to open a full-screen console, built with
[Textual](https://textual.textualize.io/):

```sh
python wraith.py
```

1. Type a domain or IP in the target bar (a scheme is optional; `https://` is
   assumed) — for example `example.com` or `127.0.0.1:8080`.
2. Below it, pick **parts** and **rate**:
   - **parts**: **Default** (6 parts), **Quick** (`critical` only, fastest), or
     **Everything** (every downloaded part — the same as the CLI's `-p all`).
   - **rate**: **20 req/s** (safe default), **50 req/s** (fast), or
     **100 req/s** (max). The console also adds workers to match, so a higher
     rate is actually reached instead of just being requested.
3. Press `Enter` or **EXECUTE**. A Rules of Engagement prompt shows the
   target, the selected parts and an estimated request count and time for the
   rate you picked; nothing is sent until you confirm it, and a domain you've
   already confirmed in this session is not asked again.

**To scan everything as fast as reasonable for the target:** set parts to
**Everything** and rate to **100 req/s**, then confirm the gate. That is the
console's equivalent of `python wraith.py <url> -p all -c 100 -r 100` on the
command line. Only raise the rate as far as your rules of engagement and the
target allow — a shared or fragile server may not take 100 req/s well.

Results and live progress (requests done, speed, ETA, per-part counts) appear
as the scan runs, with the same OPS LOG style as the CLI.

| Key | Action |
|---|---|
| `Enter` | run the scan on the target in the input |
| `Ctrl+S` | save a JSON report to `reports/` |
| `Ctrl+L` | clear the ops log |
| `Ctrl+Q` | quit |
| `Esc` | abort on the Rules of Engagement prompt |

The console covers parts, rate and one level of recursion with the default
status-code filter. For anything more specific — a custom wordlist,
extensions, a different recursion depth, scriptable JSON output — use the
command-line form below.

## Command line

```sh
python wraith.py https://target/                     # the default parts
python wraith.py https://target/ -p critical,secrets # chosen parts
python wraith.py https://target/ -p all -c 50 -r 100 # everything, faster
python wraith.py https://target/ -w big.txt          # your own wordlist
python wraith.py https://target/ -x php,txt,bak      # also try extensions
python wraith.py https://target/ -d 2                # recurse 2 levels
python wraith.py https://target/ -o results.json     # save results
```

| Option | Default | Meaning |
|---|---|---|
| `-p` | default parts | part names, or `all` |
| `-w` | none | your own list, repeatable (replaces the default parts) |
| `-x` | none | extensions to add to each word |
| `-c` | 20 | parallel workers |
| `-r` | 20 | maximum requests per second |
| `-d` | 0 | recursion depth |
| `-s` | `200-299,301,302,307,308,401,403,405,500` | status codes to show |
| `-t` | 10 | timeout in seconds |
| `-o` | none | JSON output file |
| `-k` | off | skip TLS certificate verification |
| `--authorized` | off | skip the confirmation prompt |
| `--proxy` | none | route all requests through this proxy |

If no parts are present, the small `wordlists/starter.txt` list is used.

### Using a proxy (including Tor)

`--proxy` takes any URL `httpx` understands: `http://127.0.0.1:8080` (Burp,
for example) or `socks5://127.0.0.1:9050` (a running Tor instance). WRAITH
only ever sends its requests through that one proxy; it does not rotate or
manage the proxy itself.

To keep a Tor circuit rotating (a fresh exit IP every so often) while WRAITH
runs, run [SHROUD](https://github.com/cyberraavan/SHROUD) alongside Tor and
point `--proxy` at Tor directly (`socks5://127.0.0.1:9050`) - SHROUD and
WRAITH don't talk to each other, SHROUD just keeps signalling Tor to rotate.
Note that Tor's exit IPs are a well-known, widely published list; many WAFs
block them outright, so this is not a reliable way to get past a WAF that
already blocks Tor itself.

## Behaviour

- **Fake 404 filtering.** Before each directory, it requests random names. Results
  that look like those responses are hidden. A real page that looks the same as
  the error page is hidden too, and pages that change a lot between requests can
  still get through.
- **Redirects** are shown but never followed. Recursion happens when a path
  redirects to itself with a trailing `/`, or when a wordlist entry ending in `/`
  is found.
- **Rate limits.** On HTTP 429 it pauses and retries, and tells you how many
  paths could not be checked.
- It stops after repeated failures in a row (25, or twice the worker count if higher).

## Files

| File | What it is |
|---|---|
| `wraith.py` | the scanner and the command-line entry point |
| `ui.py` | the Textual console (`python wraith.py` with no URL) |
| `wraith.tcss` | the console's colour theme |
| `fetch_wordlists.py` | downloads and rebuilds `wordlists/` |
| `wordlists/` | the parts, plus `manifest.json` and the small `starter.txt` |
| `wraith-wordlist.txt` | all parts combined, one heading per part |
| `CREDITS.md` | wordlist sources and their authors |
