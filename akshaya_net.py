"""Share one Akshaya chain with other computers. Peers download signed blocks and check them."""

from __future__ import annotations

import hashlib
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
from bitcoin0.chain import Chain, ConsensusError

_MINE = threading.Lock()

PORT = 18777
BEACON_PORT = 18778
_STATUS = 1
_GET = 2
_BLOCK = 3
_TX = 4
_OK = 5
_ERR = 6
_OFFER = 7
_BUNDLE = b"AKSB1"
_BEACON = b"AKSB"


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
    from akshaya_guard import GUARD

    if size > GUARD.max_message:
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
    print("Sentinels can reach this node on the local network, or by carrying a sentinel bundle.", flush=True)
    print("Blocks follow the heaviest proof of work. The target stays easy, so mining stays on this device.", flush=True)
    from akshaya_guard import GUARD

    print(GUARD.status(), end="", flush=True)
    threading.Thread(target=_beacon, args=(port,), daemon=True).start()
    try:
        while True:
            conn, addr = listener.accept()
            threading.Thread(target=_serve_peer, args=(conn, addr, directory), daemon=True).start()
    finally:
        listener.close()


def _serve_peer(conn: socket.socket, addr: tuple, directory: Path) -> None:
    from akshaya_guard import GUARD

    peer = addr[0]
    try:
        GUARD.allow(peer)
        with conn:
            conn.settimeout(60)
            kind, payload = _recv_msg(conn)
            if kind == _OFFER:
                import_bundle(directory, payload)
                _send_msg(conn, _OFFER, export_bundle(directory))
                return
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
        from akshaya_guard import GUARD

        text = str(exc)
        if "closed the connection" in text or "timed out" in text:
            print(f"peer {addr[0]} stopped: {exc}", flush=True)
        else:
            state = GUARD.note(peer, "bad-message")
            print(f"peer {addr[0]} {state}: {exc}", flush=True)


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
        chain = _public_chain(directory)
        try:
            tx, end = parse_transaction(raw, 0)
        except (ValueError, struct.error, IndexError):
            raise ValueError("that payment is not a normal transaction")
        if end != len(raw) or tx.is_coinbase:
            raise ValueError("that payment is not a normal transaction")
        chain._fees([tx], chain.height + 1, chain.tip, int(time.time()))
        store_payment(directory, raw)
        mined = _collect_payments(directory)
        if mined:
            print(f"mined a block containing {mined} payment(s)", flush=True)
        else:
            print("stored a payment for the next sentinel", flush=True)
        _send_msg(conn, _OK, b"accepted")
    except Exception as exc:
        message = str(exc).encode()[:400]
        try:
            _send_msg(conn, _ERR, message)
        except OSError:
            pass
        from akshaya_guard import GUARD

        GUARD.note("payment", "bad-payment")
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


def _outbox(directory: Path) -> Path:
    path = Path(directory) / "outbox"
    path.mkdir(parents=True, exist_ok=True)
    return path


def store_payment(directory: Path, raw: bytes) -> None:
    """Keep a signed payment until a computer that can mine has seen it."""
    digest = hashlib.sha256(raw).hexdigest()
    dest = _outbox(directory) / digest
    if not dest.exists():
        dest.write_bytes(raw)


def pending_payments(directory: Path) -> list[bytes]:
    box = Path(directory) / "outbox"
    if not box.is_dir():
        return []
    return [path.read_bytes() for path in sorted(box.iterdir()) if path.is_file()]


def forget_payment(directory: Path, raw: bytes) -> None:
    dest = Path(directory) / "outbox" / hashlib.sha256(raw).hexdigest()
    dest.unlink(missing_ok=True)


def _collect_payments(directory: Path) -> int:
    """Mine queued payments when this computer holds the signing key. Otherwise leave them stored."""
    raws = pending_payments(directory)
    if not raws:
        return 0
    if not (directory / "dilithium.sk").is_file() or not (directory / "wallet.bin").is_file():
        return 0
    if not (directory / "dilithium.pub").is_file() or not _blocks(directory):
        return 0
    with _MINE:
        chain, key, secret_key = load_chain(directory)
        chosen = []
        chosen_raw = []
        when = int(time.time())
        for raw in raws:
            try:
                tx, end = parse_transaction(raw, 0)
            except (ValueError, struct.error, IndexError):
                forget_payment(directory, raw)
                continue
            if end != len(raw) or tx.is_coinbase:
                forget_payment(directory, raw)
                continue
            try:
                chain._fees(chosen + [tx], chain.height + 1, chain.tip, when)
            except ConsensusError as exc:
                if "not mature" in str(exc):
                    continue
                forget_payment(directory, raw)
                continue
            chosen.append(tx)
            chosen_raw.append(raw)
        if not chosen:
            return 0
        mine_one(chain, key, directory, secret_key, txs=chosen)
        for raw in chosen_raw:
            forget_payment(directory, raw)
        return len(chosen)


def export_bundle(directory: Path) -> bytes:
    """Public blocks, signatures, and queued payments. No wallet and no signing secret."""
    directory = Path(directory)
    public_key = b""
    pub_path = directory / "dilithium.pub"
    if pub_path.exists():
        public_key = pub_path.read_bytes()
    paths = _blocks(directory)
    parts = [struct.pack("<H", len(public_key)), public_key, struct.pack("<I", len(paths))]
    for path in paths:
        raw = path.read_bytes()
        signature = _signature_path(path).read_bytes() if _signature_path(path).exists() else b""
        parts.append(struct.pack("<I", len(signature)) + signature)
        parts.append(struct.pack("<I", len(raw)) + raw)
    queued = pending_payments(directory)
    parts.append(struct.pack("<I", len(queued)))
    for raw in queued:
        parts.append(struct.pack("<I", len(raw)) + raw)
    blob = _BUNDLE + b"".join(parts)
    if len(blob) > 8_000_000:
        raise RuntimeError("the sentinel bundle is too large to carry")
    return blob


def _take(blob: bytes, cursor: int, size: int) -> tuple[bytes, int]:
    end = cursor + size
    if size < 0 or end > len(blob):
        raise ValueError("the sentinel bundle is incomplete")
    return blob[cursor:end], end


def import_bundle(directory: Path, blob: bytes) -> str:
    """Check a carried bundle and keep only blocks that match the published signing key."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    if not blob.startswith(_BUNDLE):
        raise ValueError("that file is not an Akshaya sentinel bundle")
    cursor = len(_BUNDLE)
    try:
        pub_len = struct.unpack_from("<H", blob, cursor)[0]
    except struct.error as exc:
        raise ValueError("the sentinel bundle is incomplete") from exc
    cursor += 2
    public_key, cursor = _take(blob, cursor, pub_len)
    count = struct.unpack_from("<I", blob, cursor)[0]
    cursor += 4
    carried = []
    for _ in range(count):
        sig_len = struct.unpack_from("<I", blob, cursor)[0]
        cursor += 4
        signature, cursor = _take(blob, cursor, sig_len)
        raw_len = struct.unpack_from("<I", blob, cursor)[0]
        cursor += 4
        raw, cursor = _take(blob, cursor, raw_len)
        carried.append((signature, raw))
    tx_count = struct.unpack_from("<I", blob, cursor)[0]
    cursor += 4
    queued = []
    for _ in range(tx_count):
        raw_len = struct.unpack_from("<I", blob, cursor)[0]
        cursor += 4
        raw, cursor = _take(blob, cursor, raw_len)
        queued.append(raw)
    if cursor != len(blob):
        raise ValueError("the sentinel bundle has trailing bytes")
    pub_path = directory / "dilithium.pub"
    if public_key:
        if pub_path.exists() and pub_path.read_bytes() != public_key:
            raise RuntimeError("this folder follows a different signing key")
        if carried and not pub_path.exists():
            pub_path.write_bytes(public_key)
    elif carried:
        raise RuntimeError("the bundle has blocks but no signing key")
    if carried:
        known = pub_path.read_bytes()
        chain = Chain(params())
        existing = _blocks(directory)
        for path in existing:
            _verify_file(path, known)
            chain.add(parse_block(path.read_bytes()))
        added = 0
        for index, (signature, raw) in enumerate(carried):
            block = parse_block(raw)
            if not ML_DSA_65.verify(known, raw, signature, ctx=_SIGN_CONTEXT):
                raise RuntimeError("a carried block failed ML-DSA-65 verification")
            if index <= chain.height:
                have = existing[index].read_bytes()
                if parse_block(have).hash() != block.hash():
                    raise RuntimeError("the bundle disagrees with a block already stored")
                continue
            chain.add(block)
            path = directory / f"{chain.blocks[block.hash()].height:08d}.blk"
            path.write_bytes(raw)
            _signature_path(path).write_bytes(signature)
            existing.append(path)
            added += 1
    else:
        added = 0
    for raw in queued:
        store_payment(directory, raw)
    mined = _collect_payments(directory)
    height = len(_blocks(directory)) - 1
    return (
        f"blocks added {added}\n"
        f"height {height}\n"
        f"payments waiting {len(pending_payments(directory))}\n"
        f"payments mined {mined}\n"
    )


def sync_with(host: str, port: int, directory: Path, timeout: float = 5) -> str:
    """Trade bundles with one sentinel. Either side may be ahead."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    with socket.create_connection((host, port), timeout=timeout) as conn:
        conn.settimeout(max(timeout, 30))
        _send_msg(conn, _OFFER, export_bundle(directory))
        kind, payload = _recv_msg(conn)
    if kind != _OFFER:
        raise ConnectionError("the sentinel did not return a bundle")
    return import_bundle(directory, payload)


def _beacon(port: int) -> None:
    """Answer local discovery. This does not leave the local network."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", BEACON_PORT))
        while True:
            try:
                data, addr = sock.recvfrom(64)
            except OSError:
                return
            if data.startswith(_BEACON):
                try:
                    sock.sendto(_BEACON + struct.pack("<H", port), addr)
                except OSError:
                    continue
    except OSError as exc:
        print(f"sentinel beacon did not start: {exc}", flush=True)
    finally:
        sock.close()


def discover(timeout: float = 0.8) -> list[str]:
    """Find sentinels on this local link. A failed search means there is no local link."""
    found: list[str] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.bind(("", BEACON_PORT))
        except OSError:
            sock.bind(("", 0))
        sock.settimeout(0.2)
        mine = set(local_addresses())
        mine.add("127.0.0.1")
        sock.sendto(_BEACON, ("255.255.255.255", BEACON_PORT))
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(64)
            except socket.timeout:
                continue
            if not data.startswith(_BEACON) or addr[0] in mine or addr[0] in found:
                continue
            found.append(addr[0])
    except OSError:
        return found
    finally:
        sock.close()
    return found


def _listen_window(directory: Path, port: int, timeout: float, ready: threading.Event | None = None) -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("0.0.0.0", port))
        listener.listen(4)
        if ready is not None:
            ready.set()
        deadline = time.time() + timeout
        while time.time() < deadline:
            listener.settimeout(max(0.2, deadline - time.time()))
            try:
                conn, addr = listener.accept()
            except socket.timeout:
                continue
            threading.Thread(target=_serve_peer, args=(conn, addr, directory), daemon=True).start()
    finally:
        listener.close()


def pass_along(directory: Path, hosts: list[str] | None = None, timeout: float = 4) -> str:
    """Mine stays local. This only moves the public bundle across whatever link exists right now."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    ordered: list[str] = []
    for host in list(discover()) + list(hosts or []):
        if host and host not in ordered and host != "127.0.0.1":
            ordered.append(host)
    ready = threading.Event()
    failed: list[str] = []

    def listen() -> None:
        try:
            _listen_window(directory, PORT, timeout + 1, ready)
        except OSError:
            failed.append("busy")
            ready.set()

    thread = threading.Thread(target=listen, daemon=True)
    thread.start()
    ready.wait(2)
    if failed:
        ordered.insert(0, "127.0.0.1")
    met: list[str] = []
    for host in ordered:
        try:
            sync_with(host, PORT, directory, timeout=timeout)
        except OSError:
            continue
        met.append(host)
    thread.join(timeout + 2)
    bundle = directory / "sentinel.bundle"
    bundle.write_bytes(export_bundle(directory))
    who = ", ".join(met) if met else "none"
    return (
        "Sentinel\n"
        f"nearby {who}\n"
        f"height {len(_blocks(directory)) - 1}\n"
        f"payments waiting {len(pending_payments(directory))}\n"
        "Fee 0. There is no gas.\n"
        "Mining does not use the internet. This phone's blocks are already on the phone.\n"
        "Carry this bundle by nearby share, Bluetooth, or a file copy.\n"
        "The published chain grows when the bundle reaches the computer that holds the signing key.\n"
        f"bundle-path:{bundle}\n"
    )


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
