#!/usr/bin/env python3
"""
CYTHANX UNIFIED SHA-256 AUTOMATION
Version: 2.0
Python: 3.10+

Features:
- SHA-256-only hashing (no BLAKE3 dependency)
- Public URL allowlist crawler
- SQLite digest registry
- Deterministic Merkle root
- Global SHA-256 commitment
- JSON manifest export
- Optional automated collection loop
- Simple command-line interface

Install:
    No third-party packages required.

Usage:
    python cythanx.py --init
    python cythanx.py --crawl
    python cythanx.py --status
    python cythanx.py --loop
"""

import argparse
import hashlib
import json
import re
import sqlite3
import time
import urllib.request
import urllib.robotparser

from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlparse


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

VERSION = "2.0"
NETWORK = "CYTHANX-SHA256"

BASE_DIR = Path("data/cythanx")
DATABASE = BASE_DIR / "global_hashes.sqlite3"
MANIFEST = BASE_DIR / "global_manifest.json"

SOURCE_FILE = Path("sha256_sources.txt")

MAX_BYTES = 2 * 1024 * 1024
REQUEST_TIMEOUT = 15
CRAWL_INTERVAL = 21600

USER_AGENT = "CYTHANX-SHA256-Crawler/2.0"

SHA256_PATTERN = re.compile(r"(?i)\b[a-f0-9]{64}\b")


# --------------------------------------------------
# HASH FUNCTIONS
# --------------------------------------------------

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return sha256(data).hex()


def double_sha256(data: bytes) -> bytes:
    return sha256(sha256(data))


def merkle_root(hashes):
    """
    Build deterministic binary Merkle tree.
    Leaves are SHA-256 digests.
    Odd levels duplicate the final node.
    """

    if not hashes:
        return sha256(
            b"CYTHANX|EMPTY-MERKLE|V2"
        )

    level = [
        bytes.fromhex(item)
        for item in sorted(set(hashes))
    ]

    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])

        next_level = []

        for i in range(0, len(level), 2):
            next_level.append(
                double_sha256(
                    level[i] + level[i + 1]
                )
            )

        level = next_level

    return level[0]


def global_commitment(hashes):
    root = merkle_root(hashes)

    payload = (
        b"CYTHANX|GLOBAL-SHA256|V2|"
        + len(set(hashes)).to_bytes(8, "big")
        + root
    )

    return sha256_hex(payload)


# --------------------------------------------------
# DATABASE
# --------------------------------------------------

class HashRegistry:

    def __init__(self):
        BASE_DIR.mkdir(parents=True, exist_ok=True)

        self.connection = sqlite3.connect(DATABASE)

        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS hashes (
                digest TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                first_seen TEXT NOT NULL
            )
        """)

        self.connection.commit()

    def add(self, digest, source):

        digest = digest.lower()

        if not re.fullmatch(r"[a-f0-9]{64}", digest):
            return False

        timestamp = datetime.now(
            timezone.utc
        ).isoformat()

        cursor = self.connection.execute(
            """
            INSERT OR IGNORE INTO hashes
            (digest, source, first_seen)
            VALUES (?, ?, ?)
            """,
            (digest, source, timestamp)
        )

        self.connection.commit()

        return cursor.rowcount > 0

    def all_hashes(self):

        rows = self.connection.execute(
            "SELECT digest FROM hashes ORDER BY digest"
        ).fetchall()

        return [row[0] for row in rows]

    def count(self):

        return self.connection.execute(
            "SELECT COUNT(*) FROM hashes"
        ).fetchone()[0]

    def close(self):
        self.connection.close()


# --------------------------------------------------
# SOURCE CONFIGURATION
# --------------------------------------------------

def initialize():

    BASE_DIR.mkdir(parents=True, exist_ok=True)

    if not SOURCE_FILE.exists():

        SOURCE_FILE.write_text(
            "# One authorized public HTTPS URL per line\n"
            "# Example: https://example.org/checksums.txt\n",
            encoding="utf-8"
        )

    print("CYTHANX initialized.")
    print("Edit sha256_sources.txt to configure sources.")


def load_sources():

    if not SOURCE_FILE.exists():
        return []

    sources = []

    for line in SOURCE_FILE.read_text(
        encoding="utf-8"
    ).splitlines():

        line = line.strip()

        if not line or line.startswith("#"):
            continue

        parsed = urlparse(line)

        if parsed.scheme not in ("https", "http"):
            print("Skipped unsupported URL:", line)
            continue

        if not parsed.hostname:
            continue

        sources.append(line)

    return sources


# --------------------------------------------------
# ROBOTS POLICY
# --------------------------------------------------

def allowed_by_robots(url):

    parsed = urlparse(url)

    robots_url = (
        f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    )

    parser = urllib.robotparser.RobotFileParser()
    parser.set_url(robots_url)

    try:
        request = urllib.request.Request(
            robots_url,
            headers={"User-Agent": USER_AGENT}
        )

        with urllib.request.urlopen(
            request,
            timeout=REQUEST_TIMEOUT
        ) as response:

            content = response.read(256 * 1024).decode(
                "utf-8",
                errors="replace"
            )

        parser.parse(content.splitlines())

        return parser.can_fetch(USER_AGENT, url)

    except Exception:
        print("Robots policy unavailable; skipping:", url)
        return False


# --------------------------------------------------
# CRAWLER
# --------------------------------------------------

def fetch_source(url):

    if not allowed_by_robots(url):
        return None

    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT}
    )

    try:

        with urllib.request.urlopen(
            request,
            timeout=REQUEST_TIMEOUT
        ) as response:

            data = response.read(MAX_BYTES + 1)

            if len(data) > MAX_BYTES:
                print("Source exceeds size limit:", url)
                return None

            return data

    except Exception as error:

        print("Fetch failed:", url, error)
        return None


def crawl():

    registry = HashRegistry()

    sources = load_sources()

    if not sources:
        print("No approved URLs configured.")
        registry.close()
        return

    added = 0

    for url in sources:

        print("Collecting:", url)

        content = fetch_source(url)

        if content is None:
            continue

        # Store the response's own SHA-256 digest.
        page_digest = sha256_hex(content)

        if registry.add(page_digest, url):
            added += 1

        # Collect 64-character SHA-256 strings.
        text = content.decode(
            "utf-8",
            errors="ignore"
        )

        for digest in SHA256_PATTERN.findall(text):

            if registry.add(digest, url):
                added += 1

        time.sleep(1)

    save_manifest(registry)

    print("New entries:", added)

    registry.close()


# --------------------------------------------------
# MANIFEST
# --------------------------------------------------

def save_manifest(registry):

    hashes = registry.all_hashes()

    root = merkle_root(hashes).hex()

    commitment = global_commitment(hashes)

    manifest = {
        "network": NETWORK,
        "version": VERSION,
        "algorithm": "SHA-256",
        "entry_count": len(hashes),
        "merkle_root": root,
        "global_commitment": commitment,
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat()
    }

    temporary = MANIFEST.with_suffix(".tmp")

    temporary.write_text(
        json.dumps(manifest, indent=2),
        encoding="utf-8"
    )

    temporary.replace(MANIFEST)

    print("Manifest saved:", MANIFEST)


# --------------------------------------------------
# STATUS
# --------------------------------------------------

def status():

    registry = HashRegistry()

    hashes = registry.all_hashes()

    print("\nCYTHANX GLOBAL SHA-256 STATUS")
    print("--------------------------------")

    print("Network:", NETWORK)
    print("Version:", VERSION)
    print("Algorithm: SHA-256")
    print("Stored entries:", len(hashes))

    print(
        "Merkle root:",
        merkle_root(hashes).hex()
    )

    print(
        "Global commitment:",
        global_commitment(hashes)
    )

    print("Database:", DATABASE)

    registry.close()


# --------------------------------------------------
# AUTOMATION LOOP
# --------------------------------------------------

def automation_loop():

    print("CYTHANX automation started.")

    while True:

        try:
            crawl()

        except KeyboardInterrupt:
            print("Automation stopped.")
            break

        except Exception as error:
            print("Automation error:", error)

        print(
            "Next collection in",
            CRAWL_INTERVAL,
            "seconds."
        )

        try:
            time.sleep(CRAWL_INTERVAL)
        except KeyboardInterrupt:
            break


# --------------------------------------------------
# ENTRY POINT
# --------------------------------------------------

def main():

    parser = argparse.ArgumentParser(
        description="CYTHANX SHA-256 Automation"
    )

    parser.add_argument(
        "--init",
        action="store_true"
    )

    parser.add_argument(
        "--crawl",
        action="store_true"
    )

    parser.add_argument(
        "--status",
        action="store_true"
    )

    parser.add_argument(
        "--loop",
        action="store_true"
    )

    args = parser.parse_args()

    if args.init:
        initialize()

    elif args.crawl:
        crawl()

    elif args.status:
        status()

    elif args.loop:
        automation_loop()

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
