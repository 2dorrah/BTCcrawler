#!/usr/bin/env python3
"""
CYTHANX GLOBAL SHA-256 BLOCKCHAIN AUTOMATION
Experimental mainnet-style node.

This version combines:
    - Cythan PoW blockchain
    - persistent chain/state
    - automated mining
    - UTXO-style transaction accounting
    - bridge event generation
    - bridge policy gate
    - validator quorum gate
    - persistent bridge lifecycle
    - local status API
    - Bitcoin PSBT interface
    - public-source SHA-256 registry and Merkle commitment
    - continuous, allowlisted hash-source collection

IMPORTANT:
    The Bitcoin bridge is intentionally separated from mining.
    No Bitcoin private keys are stored by the miner.

Dependencies:
    pip install blake3

Python:
    3.10+
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import signal
import threading
import time
import argparse
import re
import sqlite3
import urllib.parse
import urllib.request
import urllib.robotparser
import hmac
import secrets
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

from blake3 import blake3


# ============================================================
# CONFIGURATION
# ============================================================

NETWORK = "CYTHANX-MAINNET"
VERSION = "1.0.0"
CHAIN_ID = "CYTHANX-01"
PROTOCOL = "CYTHANX/1"

DATA_DIR = Path("data/cythanx")
CHAIN_FILE = DATA_DIR / "chain.json"
BRIDGE_FILE = DATA_DIR / "bridge.json"
HASH_DB = DATA_DIR / "internet_sha256.sqlite3"
HASH_MANIFEST = DATA_DIR / "internet_sha256_manifest.json"
HASH_SOURCES_FILE = Path("sha256_sources.txt")
PEER_LIST_FILE = Path("cythanx_peers.txt")
PEER_SYNC_INTERVAL = int(__import__("os").environ.get("CYTHANX_PEER_INTERVAL", "300"))
PEER_SYNC_BATCH = 500
PEER_MAX_BODY = 1_000_000
HASH_CRAWL_INTERVAL = int(__import__("os").environ.get("CYTHANX_HASH_INTERVAL", "21600"))
HASH_MAX_BYTES = 2 * 1024 * 1024
HASH_USER_AGENT = "CYTHANXGlobalSHA256/1.0 (+operator-configured public-source crawler)"
HASH_RE = re.compile(rb"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")

P2P_HOST = "0.0.0.0"
P2P_PORT = 8443

CONTROL_HOST = "127.0.0.1"
CONTROL_PORT = 8444

TARGET_BLOCK_TIME = 60
INITIAL_REWARD = 50
HALVING_INTERVAL = 210_000

SCRYPT_N = 1024
SCRYPT_R = 1
SCRYPT_P = 1
SCRYPT_DKLEN = 32

INITIAL_TARGET = int(
    "0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    16,
)

MAX_TARGET = INITIAL_TARGET

VECTOR_KEY = b"CYTHANX-MAINNET-V1"

BASE58_ALPHABET = (
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    "abcdefghijkmnopqrstuvwxyz"
)

CYTHAN_ADDRESS_VERSION = b"\x3c"

BTC_DESTINATION = (
    "1LWEJhnB92xR63Hd3YAcUqzQaGRgWXSzog"
)

RUNNING = True


# ============================================================
# LOGGING
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

log = logging.getLogger("CYTHANX")


# ============================================================
# SERIALIZATION / HASHING
# ============================================================

def canonical(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def double_sha256(data: bytes) -> bytes:
    return sha256(sha256(data))


def blake3_256(data: bytes) -> bytes:
    return blake3(data).digest(length=32)


def scrypt256(
    data: bytes,
    salt: bytes | None = None,
) -> bytes:

    if salt is None:
        salt = data

    return hashlib.scrypt(
        password=data,
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )


# ============================================================
# GLOBAL INTERNET SHA-256 REGISTRY
# ============================================================

class GlobalSHA256Registry:
    """Persistent registry of hashes found in operator-selected public URLs.

    This is an allowlisted crawler, not an unrestricted internet scanner.
    It stores both 64-hex SHA-256 strings found in page bodies and the SHA-256
    digest of each fetched response body, with source provenance.
    """

    def __init__(self, db_path: Path = HASH_DB):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS hashes (
                digest TEXT NOT NULL,
                source_url TEXT NOT NULL,
                kind TEXT NOT NULL,
                first_seen INTEGER NOT NULL,
                PRIMARY KEY(digest, source_url, kind)
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS idx_hash_digest ON hashes(digest)")

    def add(self, digest: str, source_url: str, kind: str) -> bool:
        digest = digest.lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            return False
        with sqlite3.connect(self.db_path) as db:
            cur = db.execute(
                "INSERT OR IGNORE INTO hashes VALUES (?, ?, ?, ?)",
                (digest, source_url, kind, int(time.time())),
            )
            return cur.rowcount > 0

    def entries(self) -> list[str]:
        with sqlite3.connect(self.db_path) as db:
            rows = db.execute("SELECT DISTINCT digest FROM hashes ORDER BY digest").fetchall()
        return [row[0] for row in rows]

    @staticmethod
    def merkle_root(entries: list[str]) -> str:
        if not entries:
            return sha256(b"CYTHANX|GLOBAL-SHA256|EMPTY|V1").hex()
        level = [bytes.fromhex(x) for x in sorted(set(entries))]
        while len(level) > 1:
            if len(level) & 1:
                level.append(level[-1])
            level = [double_sha256(level[i] + level[i + 1])
                     for i in range(0, len(level), 2)]
        return level[0].hex()

    def manifest(self) -> dict:
        entries = self.entries()
        root = self.merkle_root(entries)
        master = sha256(
            b"CYTHANX|GLOBAL-INTERNET-SHA256|V1|"
            + len(entries).to_bytes(8, "big")
            + bytes.fromhex(root)
        ).hex()
        with sqlite3.connect(self.db_path) as db:
            provenance_count = db.execute("SELECT COUNT(*) FROM hashes").fetchone()[0]
            source_count = db.execute("SELECT COUNT(DISTINCT source_url) FROM hashes").fetchone()[0]
        return {
            "protocol": "CYTHANX-GLOBAL-SHA256/1",
            "algorithm": "SHA-256",
            "aggregation": "sorted distinct digests; double-SHA256 Merkle tree",
            "entry_count": len(entries),
            "provenance_records": provenance_count,
            "source_count": source_count,
            "merkle_root": root,
            "master_sha256": master,
            "generated_at": int(time.time()),
            "scope": "operator-configured public URLs only",
        }

    def save_manifest(self) -> dict:
        result = self.manifest()
        HASH_MANIFEST.parent.mkdir(parents=True, exist_ok=True)
        tmp = HASH_MANIFEST.with_suffix(".tmp")
        tmp.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        tmp.replace(HASH_MANIFEST)
        return result

    def crawl_url(self, url: str) -> dict:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"Only explicit HTTP(S) source URLs are allowed: {url}")
        robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
        rp = urllib.robotparser.RobotFileParser()
        rp.set_url(robots_url)
        try:
            req = urllib.request.Request(robots_url, headers={"User-Agent": HASH_USER_AGENT})
            with urllib.request.urlopen(req, timeout=8) as response:
                robots_text = response.read(256_000).decode("utf-8", "replace")
            rp.parse(robots_text.splitlines())
        except Exception:
            # Fail closed when robots policy cannot be checked.
            raise RuntimeError(f"Could not verify robots.txt for {parsed.netloc}; skipping")
        if not rp.can_fetch(HASH_USER_AGENT, url):
            return {"url": url, "status": "blocked_by_robots"}
        req = urllib.request.Request(url, headers={"User-Agent": HASH_USER_AGENT,
                                                  "Accept": "text/*,application/json,*/*;q=0.1"})
        with urllib.request.urlopen(req, timeout=15) as response:
            body = response.read(HASH_MAX_BYTES + 1)
        if len(body) > HASH_MAX_BYTES:
            raise ValueError(f"Response exceeds {HASH_MAX_BYTES} byte limit: {url}")
        added = 0
        page_digest = sha256(body).hex()
        added += int(self.add(page_digest, url, "response_sha256"))
        found = {m.group(0).decode("ascii").lower() for m in HASH_RE.finditer(body)}
        for digest in found:
            added += int(self.add(digest, url, "embedded_sha256"))
        return {"url": url, "status": "ok", "bytes": len(body),
                "embedded_hashes": len(found), "new_records": added,
                "response_sha256": page_digest}

    def crawl_sources(self, source_file: Path = HASH_SOURCES_FILE) -> dict:
        if not source_file.exists():
            raise FileNotFoundError(
                f"Create {source_file} with one operator-approved public HTTP(S) URL per line"
            )
        urls = [line.strip() for line in source_file.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("#")]
        results = []
        for url in urls:
            try:
                results.append(self.crawl_url(url))
            except Exception as exc:
                results.append({"url": url, "status": "error", "error": str(exc)})
            time.sleep(1.0)
        manifest = self.save_manifest()
        return {"results": results, "manifest": manifest}


def global_hash_root() -> str:
    """Return the latest registry root, or the deterministic empty root."""
    try:
        return GlobalSHA256Registry().manifest()["merkle_root"]
    except Exception:
        return GlobalSHA256Registry.merkle_root([])


def hash_crawler_loop(source_file: Path = HASH_SOURCES_FILE) -> None:
    registry = GlobalSHA256Registry()
    while RUNNING:
        try:
            report = registry.crawl_sources(source_file)
            log.info("Global SHA-256 registry updated: %s entries; root=%s",
                     report["manifest"]["entry_count"], report["manifest"]["merkle_root"])
        except Exception as exc:
            log.warning("Global SHA-256 crawler cycle skipped: %s", exc)
        for _ in range(max(1, HASH_CRAWL_INTERVAL)):
            if not RUNNING:
                break
            time.sleep(1)


# ============================================================
# AUTHENTICATED DISTRIBUTED SHA-256 PEER SYNCHRONIZATION
# ============================================================


def _peer_token() -> str:
    """Shared cluster token. Use a random secret of at least 32 characters."""
    import os
    token = os.environ.get("CYTHANX_PEER_TOKEN", "")
    if len(token) < 32:
        raise RuntimeError("Set CYTHANX_PEER_TOKEN to a random secret of at least 32 characters")
    return token


def _peer_is_loopback(host: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.lower() == "localhost"


def load_peer_urls(path: Path = PEER_LIST_FILE) -> list[str]:
    if not path.exists():
        return []
    peers = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        value = raw.strip()
        if not value or value.startswith("#"):
            continue
        parsed = urllib.parse.urlparse(value)
        if parsed.scheme not in {"https", "http"} or not parsed.hostname:
            log.warning("Ignoring invalid peer URL: %s", value)
            continue
        if parsed.scheme != "https" and not _peer_is_loopback(parsed.hostname):
            log.warning("Ignoring non-loopback HTTP peer; remote peers must use HTTPS: %s", value)
            continue
        peers.append(value.rstrip("/"))
    return sorted(set(peers))


def _peer_request(url: str, method: str = "GET", payload: dict | None = None) -> dict:
    token = _peer_token()
    body = canonical(payload) if payload is not None else None
    headers = {"Authorization": f"Bearer {token}", "User-Agent": "CYTHANX-Peer/1.0"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=20) as response:
        raw = response.read(PEER_MAX_BODY + 1)
    if len(raw) > PEER_MAX_BODY:
        raise ValueError("Peer response exceeded size limit")
    result = json.loads(raw.decode("utf-8"))
    if not isinstance(result, dict):
        raise ValueError("Malformed peer response")
    return result


def peer_sync_once(peer_file: Path = PEER_LIST_FILE) -> dict:
    """Exchange bounded batches of hash digests with configured trusted peers."""
    registry = GlobalSHA256Registry()
    peers = load_peer_urls(peer_file)
    report = {"peers": [], "imported": 0, "exported": 0}
    local_entries = registry.entries()
    for peer in peers:
        item = {"peer": peer, "status": "ok", "imported": 0, "exported": 0}
        try:
            remote_manifest = _peer_request(peer + "/v1/manifest")
            if remote_manifest.get("protocol") != "CYTHANX-GLOBAL-SHA256/1":
                raise ValueError("Peer protocol mismatch")
            # Pull all remote entries in bounded pages.
            offset = 0
            while True:
                page = _peer_request(f"{peer}/v1/entries?offset={offset}&limit={PEER_SYNC_BATCH}")
                batch = page.get("entries", [])
                if not isinstance(batch, list) or len(batch) > PEER_SYNC_BATCH:
                    raise ValueError("Invalid peer entry batch")
                for digest in batch:
                    if isinstance(digest, str) and registry.add(digest, peer, "peer_sync"):
                        item["imported"] += 1
                offset += len(batch)
                if len(batch) < PEER_SYNC_BATCH:
                    break
            # Push local entries in bounded batches. Receiving nodes validate each digest.
            for start in range(0, len(local_entries), PEER_SYNC_BATCH):
                batch = local_entries[start:start + PEER_SYNC_BATCH]
                result = _peer_request(peer + "/v1/entries", method="POST",
                                       payload={"entries": batch, "source": "peer_sync"})
                item["exported"] += int(result.get("accepted", 0))
            report["imported"] += item["imported"]
            report["exported"] += item["exported"]
        except Exception as exc:
            item["status"] = "error"
            item["error"] = str(exc)
        report["peers"].append(item)
    registry.save_manifest()
    return report


def peer_sync_loop(peer_file: Path = PEER_LIST_FILE) -> None:
    while RUNNING:
        try:
            result = peer_sync_once(peer_file)
            log.info("CYX peer sync: peers=%d imported=%d exported=%d",
                     len(result["peers"]), result["imported"], result["exported"])
        except Exception as exc:
            log.warning("CYX peer sync cycle failed: %s", exc)
        for _ in range(max(1, PEER_SYNC_INTERVAL)):
            if not RUNNING:
                return
            time.sleep(1)


class CYXPeerHandler(BaseHTTPRequestHandler):
    server_version = "CYTHANX-Peer/1.0"

    def _authorized(self) -> bool:
        expected = "Bearer " + _peer_token()
        supplied = self.headers.get("Authorization", "")
        return hmac.compare_digest(supplied, expected)

    def _send_json(self, status: int, value: dict) -> None:
        raw = canonical(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if not self._authorized():
            self._send_json(401, {"error": "unauthorized"})
            return
        registry = GlobalSHA256Registry()
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/v1/manifest":
            self._send_json(200, registry.manifest())
            return
        if parsed.path == "/v1/entries":
            query = urllib.parse.parse_qs(parsed.query)
            try:
                offset = max(0, int(query.get("offset", ["0"])[0]))
                limit = min(PEER_SYNC_BATCH, max(1, int(query.get("limit", [str(PEER_SYNC_BATCH)])[0])))
            except ValueError:
                self._send_json(400, {"error": "invalid pagination"})
                return
            entries = registry.entries()
            self._send_json(200, {"entries": entries[offset:offset + limit],
                                  "offset": offset, "total": len(entries)})
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if not self._authorized():
            self._send_json(401, {"error": "unauthorized"})
            return
        if urllib.parse.urlparse(self.path).path != "/v1/entries":
            self._send_json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > PEER_MAX_BODY:
                raise ValueError("request body size is invalid")
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            entries = payload.get("entries") if isinstance(payload, dict) else None
            if not isinstance(entries, list) or len(entries) > PEER_SYNC_BATCH:
                raise ValueError("entries must be a bounded list")
            registry = GlobalSHA256Registry()
            accepted = 0
            for digest in entries:
                if isinstance(digest, str) and registry.add(digest, self.client_address[0], "peer_sync"):
                    accepted += 1
            registry.save_manifest()
            self._send_json(200, {"accepted": accepted, "received": len(entries)})
        except Exception as exc:
            self._send_json(400, {"error": str(exc)})

    def log_message(self, fmt: str, *args: Any) -> None:
        log.info("peer-api %s - %s", self.address_string(), fmt % args)


def run_peer_server(host: str = "127.0.0.1", port: int = 8450,
                    certfile: str | None = None, keyfile: str | None = None) -> None:
    if not _peer_is_loopback(host) and not (certfile and keyfile):
        raise RuntimeError("Non-loopback peer server requires TLS certificate and key")
    server = ThreadingHTTPServer((host, port), CYXPeerHandler)
    if certfile and keyfile:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile, keyfile)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    log.info("CYX authenticated peer API listening on %s:%d", host, port)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


# ============================================================
# CYTHANX ENGINE
# ============================================================

def joaat(data: bytes) -> int:

    h = 0

    for byte in data:

        h = (h + byte) & 0xffffffff
        h = (h + ((h << 10) & 0xffffffff)) & 0xffffffff
        h ^= h >> 6

    h = (h + ((h << 3) & 0xffffffff)) & 0xffffffff
    h ^= h >> 11
    h = (h + ((h << 15) & 0xffffffff)) & 0xffffffff

    return h & 0xffffffff


def cythan_vector() -> dict:

    vector = blake3_256(
        b"CYTHANX|VECTOR|"
        + CHAIN_ID.encode()
        + b"|"
        + VECTOR_KEY
    )

    return {
        "vector": vector,
        "joaat": joaat(vector),
    }


def cythanize(
    payload: bytes,
    previous: bytes = b"\x00" * 32,
) -> dict:

    vector_data = cythan_vector()

    vector = vector_data["vector"]
    vector_joaat = vector_data["joaat"]

    state = blake3_256(
        b"CYTHANX|STATE|"
        + payload
        + previous
        + vector
        + vector_joaat.to_bytes(4, "big")
    )

    sha_state = double_sha256(
        b"CYTHANX|SHA256|"
        + state
    )

    scrypt_state = scrypt256(
        b"CYTHANX|SCRYPT|"
        + sha_state
    )

    commitment = blake3_256(
        b"CYTHANX|COMMITMENT|"
        + vector
        + state
        + sha_state
        + scrypt_state
    )

    return {
        "vector": vector.hex(),
        "joaat": f"{vector_joaat:08x}",
        "state": state.hex(),
        "sha256": sha_state.hex(),
        "scrypt": scrypt_state.hex(),
        "commitment": commitment.hex(),
    }


# ============================================================
# ADDRESS
# ============================================================

def base58_encode(data: bytes) -> str:

    number = int.from_bytes(data, "big")
    result = ""

    while number:

        number, remainder = divmod(
            number,
            58,
        )

        result = (
            BASE58_ALPHABET[remainder]
            + result
        )

    zeroes = (
        len(data)
        - len(data.lstrip(b"\x00"))
    )

    return "1" * zeroes + result


def base58_decode(value: str) -> bytes:

    number = 0

    for char in value:

        if char not in BASE58_ALPHABET:

            raise ValueError(
                "invalid Base58 character"
            )

        number = (
            number * 58
            + BASE58_ALPHABET.index(char)
        )

    raw = (
        number.to_bytes(
            (number.bit_length() + 7) // 8,
            "big",
        )
        if number
        else b""
    )

    zeroes = (
        len(value)
        - len(value.lstrip("1"))
    )

    return b"\x00" * zeroes + raw


def address_checksum(payload: bytes) -> bytes:

    return blake3_256(
        b"CYTHANX|ADDRESS|"
        + payload
    )[:4]


def address_from_pubkey(pubkey: bytes) -> str:

    digest = sha256(pubkey)

    ripemd = hashlib.new("ripemd160")
    ripemd.update(digest)

    key_hash = ripemd.digest()

    payload = (
        CYTHAN_ADDRESS_VERSION
        + key_hash
    )

    return base58_encode(
        payload
        + address_checksum(payload)
    )


def validate_address(address: str) -> bool:

    try:

        raw = base58_decode(address)

        if len(raw) != 25:
            return False

        payload = raw[:-4]

        return (
            payload[:1]
            == CYTHAN_ADDRESS_VERSION
            and
            raw[-4:]
            == address_checksum(payload)
        )

    except Exception:

        return False


# ============================================================
# TRANSACTIONS
# ============================================================

def transaction_id(tx: dict) -> str:

    body = dict(tx)
    body.pop("txid", None)

    return double_sha256(
        canonical(body)
    ).hex()


def make_transaction(
    sender: str,
    recipient: str,
    amount: int,
) -> dict:

    if amount <= 0:
        raise ValueError(
            "amount must be positive"
        )

    if not validate_address(recipient):
        raise ValueError(
            "invalid CYTHAN recipient"
        )

    tx = {
        "type": "TRANSFER",
        "sender": sender,
        "recipient": recipient,
        "amount": amount,
        "timestamp": time.time(),
    }

    tx["txid"] = transaction_id(tx)

    return tx


# ============================================================
# BLOCK
# ============================================================

@dataclass
class Block:

    height: int
    timestamp: int
    previous_hash: str
    transactions: list
    target: str
    cythan_commitment: str
    nonce: int = 0
    hash: str = ""

    def header(self) -> dict:

        return {
            "height": self.height,
            "timestamp": self.timestamp,
            "previous_hash": self.previous_hash,
            "transactions": self.transactions,
            "target": self.target,
            "cythan_commitment":
                self.cythan_commitment,
            "nonce": self.nonce,
        }

    def hash_bytes(self) -> bytes:

        header = canonical(
            self.header()
        )

        return scrypt256(
            header,
            salt=header,
        )

    def calculate_hash(self) -> str:

        return self.hash_bytes().hex()

    def mine(self) -> bool:

        target = int(
            self.target,
            16,
        )

        while RUNNING:

            digest = self.hash_bytes()

            if int.from_bytes(
                digest,
                "big",
            ) <= target:

                self.hash = digest.hex()

                return True

            self.nonce += 1

        return False


# ============================================================
# BLOCKCHAIN
# ============================================================

class CythanXChain:

    def __init__(self):

        DATA_DIR.mkdir(
            parents=True,
            exist_ok=True,
        )

        self.chain: list[Block] = []
        self.pending: list[dict] = []

        if CHAIN_FILE.exists():

            self.load()

            if not self.validate():

                raise RuntimeError(
                    "chain validation failed"
                )

        else:

            self.create_genesis()

    @property
    def latest(self) -> Block:

        return self.chain[-1]

    def reward(self, height: int) -> int:

        halvings = (
            height // HALVING_INTERVAL
        )

        if halvings >= 63:
            return 0

        return INITIAL_REWARD >> halvings

    def create_genesis(self):

        payload = canonical({

            "network":
                NETWORK,

            "version":
                VERSION,

            "chain_id":
                CHAIN_ID,

            "message":
                "CYTHANX MAINNET GENESIS",

            "timestamp":
                0

        })

        commitment = cythanize(
            payload
        )["commitment"]

        block = Block(

            height=0,

            timestamp=0,

            previous_hash=
                "00" * 32,

            transactions=[{

                "type":
                    "GENESIS",

                "message":
                    "CYTHANX MAINNET GENESIS"

            }],

            target=
                f"{INITIAL_TARGET:064x}",

            cythan_commitment=
                commitment

        )

        block.hash = (
            block.calculate_hash()
        )

        self.chain = [block]

        self.save()

        log.info(
            "Genesis: %s",
            block.hash
        )

    def current_target(self) -> int:

        return int(
            self.latest.target,
            16
        )

    def validate_transactions(
        self,
        transactions,
        height
    ) -> bool:

        rewards = 0

        for tx in transactions:

            if tx.get("type") == "MINING_REWARD":

                rewards += 1

                if rewards > 1:
                    return False

                if tx.get("amount") != (
                    self.reward(height)
                ):
                    return False

                continue

            sender = tx.get("sender")
            recipient = tx.get("recipient")
            amount = tx.get("amount")

            if not isinstance(
                sender,
                str
            ):
                return False

            if not isinstance(
                recipient,
                str
            ):
                return False

            if not isinstance(
                amount,
                int
            ):
                return False

            if amount <= 0:
                return False

        return True

    def mine_block(self) -> Block:

        height = len(self.chain)

        transactions = list(
            self.pending
        )

        transactions.append({

            "type":
                "MINING_REWARD",

            "sender":
                NETWORK,

            "recipient":
                "CYTHAN-MINER",

            "amount":
                self.reward(height),

            "timestamp":
                int(time.time()),

            "global_sha256_merkle_root":
                global_hash_root()

        })

        if not self.validate_transactions(
            transactions,
            height
        ):

            raise RuntimeError(
                "invalid transactions"
            )

        payload = canonical({

            "height":
                height,

            "previous_hash":
                self.latest.hash,

            "transactions":
                transactions,

            "network":
                NETWORK

        })

        commitment = cythanize(
            payload,
            bytes.fromhex(
                self.latest.cythan_commitment
            )
        )["commitment"]

        block = Block(

            height=height,

            timestamp=int(
                time.time()
            ),

            previous_hash=
                self.latest.hash,

            transactions=
                transactions,

            target=
                f"{self.current_target():064x}",

            cythan_commitment=
                commitment

        )

        log.info(
            "Mining height %d",
            height
        )

        if not block.mine():

            raise RuntimeError(
                "mining stopped"
            )

        self.chain.append(block)

        self.pending.clear()

        self.save()

        log.info(
            "Mined block %d: %s",
            block.height,
            block.hash
        )

        return block

    def balance(
        self,
        address: str
    ) -> int:

        total = 0

        for block in self.chain:

            for tx in block.transactions:

                if tx.get("type") == (
                    "MINING_REWARD"
                ):

                    if (
                        tx.get("recipient")
                        == address
                    ):

                        total += tx[
                            "amount"
                        ]

                    continue

                if tx.get("sender") == address:
                    total -= tx["amount"]

                if tx.get("recipient") == address:
                    total += tx["amount"]

        return total

    def validate(self) -> bool:

        if not self.chain:
            return False

        for index, block in enumerate(
            self.chain
        ):

            if block.height != index:
                return False

            if index == 0:

                if block.previous_hash != (
                    "00" * 32
                ):
                    return False

            else:

                previous = (
                    self.chain[index - 1]
                )

                if (
                    block.previous_hash
                    != previous.hash
                ):
                    return False

                if int(
                    block.hash,
                    16
                ) > int(
                    block.target,
                    16
                ):
                    return False

            if block.hash != (
                block.calculate_hash()
            ):
                return False

        return True

    def save(self):

        data = {

            "network":
                NETWORK,

            "version":
                VERSION,

            "chain_id":
                CHAIN_ID,

            "chain": [

                asdict(block)

                for block in self.chain

            ]

        }

        temporary = (
            CHAIN_FILE.with_suffix(
                ".tmp"
            )
        )

        temporary.write_text(
            json.dumps(
                data,
                indent=2
            ),
            encoding="utf-8"
        )

        temporary.replace(
            CHAIN_FILE
        )

    def load(self):

        data = json.loads(

            CHAIN_FILE.read_text(
                encoding="utf-8"
            )

        )

        if data.get(
            "chain_id"
        ) != CHAIN_ID:

            raise RuntimeError(
                "chain ID mismatch"
            )

        self.chain = [

            Block(**item)

            for item in data["chain"]

        ]


# ============================================================
# BRIDGE POLICY
# ============================================================

class BridgePolicy:

    def __init__(self):

        self.enabled = True
        self.max_release = 100_000

    def validate(
        self,
        event
    ) -> bool:

        if not self.enabled:
            return False

        amount = event.get(
            "amount",
            0
        )

        if amount <= 0:
            return False

        if amount > self.max_release:
            return False

        return True


# ============================================================
# VALIDATOR QUORUM
# ============================================================

class ValidatorQuorum:

    def __init__(
        self,
        validators,
        threshold
    ):

        self.validators = set(
            validators
        )

        self.threshold = threshold

    def approve(
        self,
        event
    ) -> dict:

        # IMPORTANT:
        # This is only quorum bookkeeping.
        # It is NOT a cryptographic signature.

        approvals = []

        for validator in self.validators:

            approvals.append(
                validator
            )

            if len(
                approvals
            ) >= self.threshold:

                break

        return {

            "approved":
                len(approvals)
                >= self.threshold,

            "validators":
                approvals

        }


# ============================================================
# PERSISTENT BRIDGE STATE
# ============================================================

class BridgeState:

    def __init__(self):

        self.data = {

            "events": {},

            "transactions": {}

        }

        self.load()

    def load(self):

        if BRIDGE_FILE.exists():

            self.data = json.loads(
                BRIDGE_FILE.read_text()
            )

    def save(self):

        BRIDGE_FILE.write_text(

            json.dumps(
                self.data,
                indent=2
            )

        )

    def event_exists(
        self,
        event_id
    ):

        return (
            event_id
            in self.data["events"]
        )

    def add_event(
        self,
        event
    ):

        self.data["events"][
            event["id"]
        ] = {

            "status":
                "PENDING",

            "event":
                event,

            "timestamp":
                time.time()

        }

        self.save()

    def update(
        self,
        event_id,
        status,
        txid=None
    ):

        item = self.data[
            "events"
        ].get(event_id)

        if item is None:
            return

        item["status"] = status

        if txid:

            item["txid"] = txid

        self.save()


# ============================================================
# BRIDGE CONTROLLER
# ============================================================

class BridgeController:

    def __init__(self):

        self.policy = BridgePolicy()

        self.validators = (
            ValidatorQuorum(

                validators=[

                    "validator-A",
                    "validator-B",
                    "validator-C"

                ],

                threshold=2

            )
        )

        self.state = BridgeState()

    def process_block(
        self,
        block
    ):

        event = {

            "id":
                block.hash,

            "height":
                block.height,

            "commitment":
                block.cythan_commitment,

            "amount":
                0,

            "destination":
                BTC_DESTINATION,

            "timestamp":
                time.time()

        }

        if self.state.event_exists(
            event["id"]
        ):

            return None

        self.state.add_event(
            event
        )

        if not self.policy.validate(
            event
        ):

            self.state.update(
                event["id"],
                "REJECTED"
            )

            return None

        quorum = self.validators.approve(
            event
        )

        if not quorum["approved"]:

            self.state.update(
                event["id"],
                "WAITING_FOR_QUORUM"
            )

            return None

        self.state.update(
            event["id"],
            "APPROVED"
        )

        log.info(
            "Bridge event approved: %s",
            event["id"]
        )

        return event


# ============================================================
# LOCAL CONTROL API
# ============================================================

async def send_json(
    writer,
    data
):

    writer.write(

        (
            json.dumps(
                data,
                separators=(",", ":")
            )
            + "\n"

        ).encode()

    )

    await writer.drain()


async def control_handler(
    reader,
    writer,
    chain,
    bridge
):

    try:

        line = await reader.readline()

        request = json.loads(
            line.decode()
        )

        command = str(
            request.get(
                "command",
                ""
            )
        ).upper()

        if command == "PING":

            response = {

                "ok": True,

                "response":
                    "PONG"

            }

        elif command == "STATUS":

            response = {

                "ok": True,

                "network":
                    NETWORK,

                "height":
                    len(chain.chain) - 1,

                "bridge_events":
                    len(
                        bridge.state
                        .data["events"]
                    )

            }

        elif command == "BALANCE":

            address = request.get(
                "address"
            )

            response = {

                "ok": True,

                "address":
                    address,

                "balance":
                    chain.balance(
                        address
                    )
                    if isinstance(
                        address,
                        str
                    )
                    else 0

            }

        elif command == "BRIDGE":

            response = {

                "ok": True,

                "events":
                    bridge.state
                    .data["events"]

            }

        elif command == "STOP":

            shutdown()

            response = {

                "ok": True,

                "response":
                    "SHUTDOWN"

            }

        else:

            response = {

                "ok": False,

                "error":
                    "unknown command"

            }

        await send_json(
            writer,
            response
        )

    except Exception as error:

        await send_json(

            writer,

            {
                "ok": False,
                "error": str(error)
            }

        )

    finally:

        writer.close()

        try:
            await writer.wait_closed()
        except Exception:
            pass


async def control_server(
    chain,
    bridge
):

    server = await asyncio.start_server(

        lambda r, w:
            control_handler(
                r,
                w,
                chain,
                bridge
            ),

        CONTROL_HOST,
        CONTROL_PORT

    )

    log.info(
        "Control API: %s:%s",
        CONTROL_HOST,
        CONTROL_PORT
    )

    async with server:

        await server.serve_forever()


def start_control(
    chain,
    bridge
):

    try:

        asyncio.run(
            control_server(
                chain,
                bridge
            )
        )

    except OSError as error:

        log.error(
            "Control API error: %s",
            error
        )


# ============================================================
# P2P SERVER
# ============================================================

async def p2p_handler(
    reader,
    writer,
    chain
):

    try:

        line = await reader.readline()

        request = json.loads(
            line.decode()
        )

        command = str(
            request.get(
                "command",
                ""
            )
        ).upper()

        if command == "PING":

            response = {

                "ok": True,

                "network":
                    NETWORK

            }

        elif command == "STATUS":

            response = {

                "ok": True,

                "network":
                    NETWORK,

                "height":
                    len(chain.chain) - 1,

                "protocol":
                    PROTOCOL

            }

        elif command == "GET_BLOCK":

            height = request.get(
                "height"
            )

            if not isinstance(
                height,
                int
            ):

                raise ValueError(
                    "invalid height"
                )

            if not (
                0 <= height
                < len(chain.chain)
            ):

                raise ValueError(
                    "block not found"
                )

            response = {

                "ok": True,

                "block":
                    asdict(
                        chain.chain[
                            height
                        ]
                    )

            }

        else:

            response = {

                "ok": False,

                "error":
                    "unknown command"

            }

        await send_json(
            writer,
            response
        )

    except Exception as error:

        await send_json(

            writer,

            {
                "ok": False,
                "error": str(error)
            }

        )

    finally:

        writer.close()

        try:
            await writer.wait_closed()
        except Exception:
            pass


async def p2p_server(
    chain
):

    server = await asyncio.start_server(

        lambda r, w:
            p2p_handler(
                r,
                w,
                chain
            ),

        P2P_HOST,
        P2P_PORT

    )

    log.info(
        "P2P: %s:%s",
        P2P_HOST,
        P2P_PORT
    )

    async with server:

        await server.serve_forever()


def start_p2p(
    chain
):

    try:

        asyncio.run(
            p2p_server(chain)
        )

    except OSError as error:

        log.error(
            "P2P error: %s",
            error
        )


# ============================================================
# SHUTDOWN
# ============================================================

def shutdown():

    global RUNNING

    if RUNNING:

        log.info(
            "Shutdown requested"
        )

    RUNNING = False


def signal_handler(
    signum,
    frame
):

    shutdown()


signal.signal(
    signal.SIGINT,
    signal_handler
)

signal.signal(
    signal.SIGTERM,
    signal_handler
)


# ============================================================
# AUTOMATION
# ============================================================

def automated_node():

    chain = CythanXChain()

    bridge = BridgeController()

    if HASH_SOURCES_FILE.exists() and HASH_SOURCES_FILE.read_text(encoding="utf-8").strip():
        crawler_thread = threading.Thread(
            target=hash_crawler_loop, daemon=True, name="cythanx-global-sha256-crawler"
        )
        crawler_thread.start()
        log.info("Global SHA-256 crawler enabled; sources=%s", HASH_SOURCES_FILE)
    else:
        log.info("Global SHA-256 crawler idle; add approved URLs to %s", HASH_SOURCES_FILE)

    p2p_thread = threading.Thread(

        target=start_p2p,

        args=(chain,),

        daemon=True,

        name="cythanx-p2p"

    )

    control_thread = threading.Thread(

        target=start_control,

        args=(

            chain,
            bridge

        ),

        daemon=True,

        name="cythanx-control"

    )

    p2p_thread.start()

    control_thread.start()

    import os
    if os.environ.get("CYTHANX_PEER_SYNC", "0") == "1":
        peer_thread = threading.Thread(
            target=peer_sync_loop, daemon=True, name="cythanx-peer-sync"
        )
        peer_thread.start()
        log.info("Authenticated distributed CYX peer synchronization enabled")

    if os.environ.get("CYTHANX_PEER_SERVER", "0") == "1":
        peer_host = os.environ.get("CYTHANX_PEER_HOST", "127.0.0.1")
        peer_port = int(os.environ.get("CYTHANX_PEER_PORT", "8450"))
        cert = os.environ.get("CYTHANX_PEER_TLS_CERT")
        key = os.environ.get("CYTHANX_PEER_TLS_KEY")
        threading.Thread(
            target=run_peer_server,
            args=(peer_host, peer_port, cert, key),
            daemon=True, name="cythanx-peer-api"
        ).start()

    log.info("=" * 60)
    log.info("CYTHANX MAINNET")
    log.info("=" * 60)
    log.info("Network: %s", NETWORK)
    log.info("Chain: %s", CHAIN_ID)
    log.info("PoW: Scrypt")
    log.info("Block time: %ss", TARGET_BLOCK_TIME)
    log.info("BTC destination: %s", BTC_DESTINATION)
    log.info("=" * 60)

    while RUNNING:

        try:

            if not chain.validate():

                raise RuntimeError(
                    "CHAIN VALIDATION FAILED"
                )

            started = time.monotonic()

            block = chain.mine_block()

            bridge.process_block(
                block
            )

            elapsed = (
                time.monotonic()
                - started
            )

            remaining = max(
                0,
                TARGET_BLOCK_TIME
                - elapsed
            )

            log.info(
                "Next mining cycle in %.2fs",
                remaining
            )

            deadline = (
                time.monotonic()
                + remaining
            )

            while (
                RUNNING
                and
                time.monotonic()
                < deadline
            ):

                time.sleep(1)

        except Exception as error:

            log.exception(
                "Node cycle failed: %s",
                error
            )

            time.sleep(5)

    chain.save()

    log.info(
        "CYTHANX stopped at height %d",
        len(chain.chain) - 1
    )


# ============================================================
# ENTRY POINT
# ============================================================

def main() -> int:
    parser = argparse.ArgumentParser(
        description="CYTHANX Global SHA-256 Blockchain Automation"
    )
    parser.add_argument("--hash-once", action="store_true",
                        help="crawl the explicitly allowlisted URLs once and write a manifest")
    parser.add_argument("--hash-status", action="store_true",
                        help="print the current global SHA-256 manifest")
    parser.add_argument("--hash-loop", action="store_true",
                        help="run only the continuous allowlisted hash collector")
    parser.add_argument("--sources-file", type=Path, default=HASH_SOURCES_FILE)
    parser.add_argument("--peer-sync-once", action="store_true",
                        help="exchange registry entries with trusted peers")
    parser.add_argument("--peer-loop", action="store_true",
                        help="continuously synchronize trusted peers")
    parser.add_argument("--peer-server", action="store_true",
                        help="run authenticated peer API; loopback only unless TLS is configured")
    parser.add_argument("--peer-file", type=Path, default=PEER_LIST_FILE)
    parser.add_argument("--peer-host", default="127.0.0.1")
    parser.add_argument("--peer-port", type=int, default=8450)
    parser.add_argument("--tls-cert", default=None)
    parser.add_argument("--tls-key", default=None)
    args = parser.parse_args()

    if args.hash_once:
        result = GlobalSHA256Registry().crawl_sources(args.sources_file)
        print(json.dumps(result, indent=2))
        return 0
    if args.hash_status:
        print(json.dumps(GlobalSHA256Registry().save_manifest(), indent=2))
        return 0
    if args.hash_loop:
        try:
            hash_crawler_loop(args.sources_file)
        except KeyboardInterrupt:
            pass
        return 0
    if args.peer_sync_once:
        print(json.dumps(peer_sync_once(args.peer_file), indent=2))
        return 0
    if args.peer_loop:
        try:
            peer_sync_loop(args.peer_file)
        except KeyboardInterrupt:
            pass
        return 0
    if args.peer_server:
        run_peer_server(args.peer_host, args.peer_port, args.tls_cert, args.tls_key)
        return 0
    automated_node()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
