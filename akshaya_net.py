"""Share one Akshaya chain with other computers. Peers download signed blocks and check them."""

from __future__ import annotations

import socket
import struct
import threading
import time
from pathlib import Path

from dilithium_py.ml_dsa import ML_DSA_65

from bitcoin0.block import parse_block
from bitcoin0.tx import parse_transaction

from akshaya import (
    _SIGN_CONTEXT,
    _signature_path,
    _verify_file,
    load_chain,
    mine_one,
    params,
    verify,
)
from bitcoin0.chain import Chain

_MINE = threading.Lock()

PORT = 18777
_STATUS = 1
_GET = 2
_BLOCK = 3
_TX = 4
_OK = 5
_ERR = 6


def _read_exact(conn: socket.socket, size: int) -> bytes:
    buf = b""
    while len(buf) < size:
        chunk = conn.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("the other computer closed the connection")
        buf += chunk
    return buf


def _send_msg(conn: socket.socket, kind: int, payload: bytes) -> None:
    conn.sendall(struct.pack("<BI", kind, len(payload)) + payload)


def _recv_msg(conn: socket.socket) -> tuple[int, bytes]:
    kind, size = struct.unpack("<BI", _read_exact(conn, 5))
    if size > 8_000_000:
        raise ConnectionError("a network message is too large")
    return kind, _read_exact(conn, size)


def _blocks(directory: Path) -> list[Path]:
    return sorted(directory.glob("*.blk"))


def _status_payload(directory: Path) -> tuple[bytes, bytes]:
    public_key = (directory / "dilithium.pub").read_bytes()
    paths = _blocks(directory)
    if not paths:
        raise RuntimeError("this node has no blocks to share")
    genesis = parse_block(paths[0].read_bytes()).hash()
    tip = parse_block(paths[-1].read_bytes()).hash()
    payload = struct.pack("<H", len(public_key)) + public_key
    payload += genesis + tip + struct.pack("<I", len(paths) - 1)
    return public_key, payload


def serve(directory: Path, host: str = "0.0.0.0", port: int = PORT) -> None:
    """Listen until the process is stopped. Send the public chain to each computer that connects."""
    directory = Path(directory)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, port))
    listener.listen(8)
    print(f"Akshaya node listening on {host}:{port}", flush=True)
    print("Other computers run: python akshaya.py follow <this-computer-ip>", flush=True)
    print("Only the published ML-DSA-65 key can add blocks. This network is not Bitcoin.", flush=True)
    try:
        while True:
            conn, addr = listener.accept()
            threading.Thread(target=_serve_peer, args=(conn, addr, directory), daemon=True).start()
    finally:
        listener.close()


def _serve_peer(conn: socket.socket, addr: tuple, directory: Path) -> None:
    try:
        with conn:
            conn.settimeout(60)
            kind, payload = _recv_msg(conn)
            if kind == _TX:
                _accept_payment(directory, payload, conn)
                return
            if kind != _GET or len(payload) != 4:
                return
            have = struct.unpack("<I", payload)[0]
            _public, status = _status_payload(directory)
            _send_msg(conn, _STATUS, status)
            paths = _blocks(directory)
            start = 0 if have == 0xFFFFFFFF else have + 1
            sending = paths[start:]
            for path in sending:
                block = path.read_bytes()
                signature = _signature_path(path).read_bytes()
                body = struct.pack("<I", len(signature)) + signature + block
                _send_msg(conn, _BLOCK, body)
            print(f"sent {len(sending)} blocks to {addr[0]}", flush=True)
    except (OSError, ConnectionError, RuntimeError) as exc:
        print(f"peer {addr[0]} stopped: {exc}", flush=True)


def _public_chain(directory: Path) -> Chain:
    public_key = (directory / "dilithium.pub").read_bytes()
    chain = Chain(params())
    for path in _blocks(directory):
        _verify_file(path, public_key)
        chain.add(parse_block(path.read_bytes()))
    return chain


def _accept_payment(directory: Path, raw: bytes, conn: socket.socket) -> None:
    """Check a payment, then mine it if this computer holds the signing key."""
    try:
        with _MINE:
            chain = _public_chain(directory)
            try:
                tx, end = parse_transaction(raw, 0)
            except (ValueError, struct.error, IndexError):
                raise ValueError("that payment is not a normal transaction")
            if end != len(raw) or tx.is_coinbase:
                raise ValueError("that payment is not a normal transaction")
            chain._fees([tx], chain.height + 1, chain.tip, int(time.time()))
            if (directory / "dilithium.sk").exists() and (directory / "wallet.bin").exists():
                live, _key, secret_key = load_chain(directory)
                mine_one(live, _key, directory, secret_key, txs=[tx])
                print(f"mined a block containing a payment, height {live.height}", flush=True)
            else:
                print("stored a payment for the primary node", flush=True)
        _send_msg(conn, _OK, b"accepted")
    except Exception as exc:
        message = str(exc).encode()[:400]
        try:
            _send_msg(conn, _ERR, message)
        except OSError:
            pass
        print(f"rejected a payment: {exc}", flush=True)


def submit_payment(host: str, port: int, raw: bytes) -> str:
    with socket.create_connection((host, port), timeout=30) as conn:
        conn.settimeout(120)
        _send_msg(conn, _TX, raw)
        kind, payload = _recv_msg(conn)
    if kind == _ERR:
        raise RuntimeError(payload.decode(errors="replace"))
    if kind != _OK:
        raise ConnectionError("the node did not accept the payment")
    return payload.decode(errors="replace")


def follow(host: str, port: int, directory: Path) -> None:
    """Download the chain from a node and check every signature before saving it."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    paths = _blocks(directory)
    with socket.create_connection((host, port), timeout=30) as conn:
        conn.settimeout(60)
        _send_msg(conn, _GET, struct.pack("<I", len(paths) - 1 if paths else 0xFFFFFFFF))
        kind, payload = _recv_msg(conn)
        if kind != _STATUS:
            raise ConnectionError("the node did not introduce its chain")
        pub_len = struct.unpack_from("<H", payload, 0)[0]
        public_key = payload[2 : 2 + pub_len]
        genesis, tip, height = struct.unpack_from("<32s32sI", payload, 2 + pub_len)
        if len(public_key) != pub_len or pub_len == 0:
            raise ConnectionError("the node sent no signing key")
        pub_path = directory / "dilithium.pub"
        if pub_path.exists() and pub_path.read_bytes() != public_key:
            raise RuntimeError("this folder follows a different signing key")
        pub_path.write_bytes(public_key)
        chain = Chain(params())
        for path in paths:
            _verify_file(path, public_key)
            chain.add(parse_block(path.read_bytes()))
        if chain.tip is not None and chain.blocks[chain._path(chain.tip)[0]].block.hash() != genesis:
            raise RuntimeError("this folder has a different genesis")
        start = chain.height + 1
        while chain.height < height:
            kind, payload = _recv_msg(conn)
            if kind != _BLOCK:
                raise ConnectionError("the node stopped sending blocks")
            sig_len = struct.unpack_from("<I", payload, 0)[0]
            signature = payload[4 : 4 + sig_len]
            raw = payload[4 + sig_len :]
            block = parse_block(raw)
            if not ML_DSA_65.verify(public_key, raw, signature, ctx=_SIGN_CONTEXT):
                raise RuntimeError(f"block {start:08d} failed ML-DSA-65 verification")
            chain.add(block)
            path = directory / f"{chain.blocks[block.hash()].height:08d}.blk"
            path.write_bytes(raw)
            _signature_path(path).write_bytes(signature)
            start += 1
        if chain.tip != tip:
            raise RuntimeError("the downloaded tip does not match the node")
        first = chain.blocks[chain._path(chain.tip)[0]].block.hash()
        if first != genesis:
            raise RuntimeError("the downloaded genesis does not match the node")
    verify(directory)


def local_addresses() -> list[str]:
    found = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            address = info[4][0]
            if address not in found and not address.startswith("127."):
                found.append(address)
    except OSError:
        pass
    return found or ["127.0.0.1"]
