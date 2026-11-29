#!/usr/bin/env python3
"""Download public wordlists from GitHub and build WRAITH parts."""

from __future__ import annotations

import hashlib
import json
import sys
from urllib.parse import unquote

import httpx

from wraith import DEFAULT_PARTS, PARTS_DIR

MAX_FILE = 5 * 1024 * 1024
MAX_ENTRY = 150
# Outside PARTS_DIR, so it is not picked up as a part itself.
COMBINED = PARTS_DIR.with_name("wraith-wordlist.txt")

REPOS = {
    "seclists": ("danielmiessler/SecLists", "master"),
    "dirsearch": ("maurosoria/dirsearch", "master"),
    "bo0om": ("Bo0oM/fuzz.txt", "master"),
    "fuzzdb": ("fuzzdb-project/fuzzdb", "master"),
    "onelist": ("six2dez/OneListForAll", "main"),
    "robbie": ("random-robbie/bruteforce-lists", "master"),
    "leaky": ("ayoubfathi/leaky-paths", "main"),
}

WEB = "Discovery/Web-Content/"
FDB = "discovery/predictable-filepaths/"
CAT = "db/categories/"

# Each part is complete on its own. The scanner skips repeats between the parts
# you select, and the combined file keeps a path under the first part that has it.
PARTS: dict[str, list[tuple[str, str]]] = {
    "critical": [
        ("bo0om", "fuzz.txt"),
        ("leaky", "leaky-paths.txt"),
        ("seclists", WEB + "quickhits.txt"),
    ],
    "secrets": [
        ("robbie", "env.txt"),
        ("robbie", "git_config.txt"),
        ("dirsearch", CAT + "vcs.txt"),
        ("dirsearch", CAT + "keys.txt"),
        ("dirsearch", CAT + "conf.txt"),
    ],
    "backups": [
        ("dirsearch", CAT + "backups.txt"),
        ("dirsearch", CAT + "db.txt"),
        ("dirsearch", CAT + "logs.txt"),
        ("seclists", WEB + "Common-DB-Backups.txt"),
        ("onelist", "dict/db_backups_short.txt"),
        ("onelist", "dict/log_short.txt"),
    ],
    "admin": [
        ("seclists", WEB + "Logins.fuzz.txt"),
        ("fuzzdb", FDB + "login-file-locations/Logins.txt"),
        ("onelist", "dict/logins_short.txt"),
    ],
    "api": [
        ("seclists", WEB + "api/api-endpoints.txt"),
        ("seclists", WEB + "common-api-endpoints-mazen160.txt"),
        ("seclists", WEB + "Service-Specific/Swagger.txt"),
        ("seclists", WEB + "graphql.txt"),
        ("robbie", "swagger.txt"),
        ("seclists", WEB + "api/api-seen-in-wild.txt"),
    ],
    "common": [
        ("seclists", WEB + "common.txt"),
        ("dirsearch", CAT + "common.txt"),
    ],
    "php": [
        ("seclists", WEB + "Programming-Language-Specific/Common-PHP-Filenames.txt"),
        ("robbie", "phpunit.txt"),
        ("robbie", "phpmyadmin.txt"),
        ("onelist", "dict/php_myadmin_short.txt"),
        ("dirsearch", CAT + "php/laravel.txt"),
        ("dirsearch", CAT + "php/symfony.txt"),
    ],
    "wordpress": [
        ("dirsearch", CAT + "php/wordpress.txt"),
        ("seclists", WEB + "CMS/wordpress.fuzz.txt"),
        ("fuzzdb", FDB + "cms/wp_plugins_top225.txt"),
        ("robbie", "wordpress-random.txt"),
    ],
    "java": [
        ("seclists", WEB + "Programming-Language-Specific/Java-Spring-Boot.txt"),
        ("seclists", WEB + "Web-Servers/Apache-Tomcat.txt"),
        ("seclists", WEB + "Service-Specific/Oracle-WebLogic.txt"),
        ("dirsearch", CAT + "java/jsp.txt"),
        ("dirsearch", CAT + "java/spring.txt"),
    ],
    "dotnet": [
        ("seclists", WEB + "Web-Servers/IIS.txt"),
        ("fuzzdb", FDB + "webservers-appservers/IIS.txt"),
        ("dirsearch", CAT + "dotnet/aspx.txt"),
        ("dirsearch", CAT + "dotnet/core.txt"),
        ("robbie", "webconfig.txt"),
    ],
    "servers": [
        ("seclists", WEB + "Web-Servers/Apache.txt"),
        ("seclists", WEB + "Web-Servers/nginx.txt"),
        ("onelist", "dict/apache_short.txt"),
        ("dirsearch", CAT + "infra/aws.txt"),
        ("dirsearch", CAT + "infra/docker.txt"),
        ("dirsearch", CAT + "infra/k8s.txt"),
    ],
    "directories": [("seclists", WEB + "raft-medium-directories.txt")],
    "files": [("seclists", WEB + "raft-medium-files.txt")],
}


def clean(line: str) -> str | None:
    """Return a safe relative path, or None for entries WRAITH should not request."""
    word = line.strip().lstrip("/")
    if not word or word.startswith("#") or len(word) > MAX_ENTRY:
        return None
    # Full URLs, query strings, templates and markup are not paths.
    if "://" in word or any(c in word for c in "?#{}<>|\\^`\"") or "%EXT%" in word:
        return None
    if any(c.isspace() or not c.isprintable() for c in word):
        return None
    # Discovery only: skip traversal and encoded-bypass payloads.
    decoded = unquote(unquote(word))
    if "\\" in decoded or "\x00" in decoded:
        return None
    if any(segment.split(";")[0] in (".", "..") for segment in decoded.split("/")):
        return None
    return word


def download(client: httpx.Client, url: str) -> bytes:
    data = bytearray()
    with client.stream("GET", url) as response:
        response.raise_for_status()
        for chunk in response.iter_bytes():
            data += chunk
            if len(data) > MAX_FILE:
                raise ValueError(f"file is larger than {MAX_FILE} bytes")
    return bytes(data)


def main() -> int:
    PARTS_DIR.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    manifest: dict = {"parts": {}, "failed": []}
    sections: list[str] = []
    with httpx.Client(timeout=60, headers={"User-Agent": "WRAITH-wordlist-fetcher"}) as client:
        for part, sources in PARTS.items():
            words: dict[str, None] = {}
            used = []
            for key, path in sources:
                repo, branch = REPOS[key]
                url = f"https://raw.githubusercontent.com/{repo}/{branch}/{path}"
                try:
                    data = download(client, url)
                except (httpx.HTTPError, ValueError) as exc:
                    print(f"[x] {repo}/{path}: {exc}", file=sys.stderr)
                    manifest["failed"].append(url)
                    continue
                added = 0
                for line in data.decode("utf-8", errors="replace").splitlines():
                    word = clean(line)
                    if word and word not in words:
                        words[word] = None
                        added += 1
                used.append({"url": url, "sha256": hashlib.sha256(data).hexdigest(), "added": added})
                print(f"[+] {part:<12} +{added:<6} {repo}/{path}")
            if not words:
                # Keep the previous copy of a part rather than overwrite it with nothing.
                print(f"[!] part '{part}' got no entries, not written", file=sys.stderr)
                continue
            (PARTS_DIR / f"{part}.txt").write_text("\n".join(words) + "\n", encoding="utf-8")
            fresh = [w for w in words if w not in seen]
            seen.update(fresh)
            sections.append(f"# ===== {part} ({len(fresh)}) =====\n" + "".join(f"{w}\n" for w in fresh))
            manifest["parts"][part] = {"entries": len(words), "default": part in DEFAULT_PARTS, "sources": used}
    (PARTS_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    COMBINED.write_text("\n".join(sections), encoding="utf-8")
    print()
    for part, info in manifest["parts"].items():
        print(f"{part:<12} {info['entries']:>7}  {'default' if info['default'] else ''}")
    print(f"{'unique total':<12} {len(seen):>7}")
    if manifest["failed"]:
        print(f"[!] {len(manifest['failed'])} source(s) failed, see manifest.json", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
