"""Akshaya Coin: a local layer-1 chain. 8,888,888 coins, 4 per block, 12 seconds apart."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

from dilithium_py.ml_dsa import ML_DSA_65, ML_DSA_87

from bitcoin0.block import parse_block
from bitcoin0.chain import Chain, ChainParams, supply_subsidy
from bitcoin0.crypto import base58check, base58check_decode, hash160, sha256
from bitcoin0.script import p2pkh_script, push_data
from bitcoin0.tx import COIN, SIGHASH_ALL, Transaction, signature_hash
from bitcoin0.wallet import Key

_UI_FORBIDDEN = 0x1
_SIGN_CONTEXT = b"Akshaya-ML-DSA-65"
_SPEND_CONTEXT = b"Akshaya-ML-DSA-87-spend"
_spend_keys: dict[bytes, tuple[bytes, bytes]] = {}

TOTAL = 8_888_888 * COIN
REWARD = 4 * COIN
RESERVE = 800_000 * COIN
MINED_CAP = TOTAL - RESERVE
FIRST_WALLET = "1GEmppXwPCgnywdqKYGSbq9TyVXVaxVWEY"
SECOND_WALLET = "1NPmfRg1TxbNGEUANvXR6RW3YL63bUVY9y"
SPACING = 12
DATA = Path(__file__).resolve().parent / "akshaya-data"


def _address_script(address: str, label: str) -> bytes:
    payload = base58check_decode(address)
    if payload[:1] != b"\x00" or len(payload) != 21:
        raise ValueError(f"{label} is not a pay-to-pubkey-hash address")
    return p2pkh_script(payload[1:])


def first_wallet_script() -> bytes:
    return _address_script(FIRST_WALLET, "first wallet")


def second_wallet_script() -> bytes:
    return _address_script(SECOND_WALLET, "mine wallet")


def params() -> ChainParams:
    return ChainParams(
        0x207FFFFF,
        initial_subsidy=REWARD,
        max_supply=TOTAL,
        era_percent=10,
        target_spacing=SPACING,
        min_spacing=SPACING,
        reserve_amount=RESERVE,
        reserve_script=second_wallet_script(),
    )


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _protect(secret: bytes) -> bytes:
    """Bind the secret to this Windows user. A copied file does not decrypt elsewhere."""
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    held = ctypes.create_string_buffer(secret)
    incoming = _Blob(len(secret), ctypes.cast(held, ctypes.POINTER(ctypes.c_char)))
    outgoing = _Blob()
    if not crypt32.CryptProtectData(
        ctypes.byref(incoming), None, None, None, None, _UI_FORBIDDEN, ctypes.byref(outgoing)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(outgoing.pbData, outgoing.cbData)
    finally:
        kernel32.LocalFree(outgoing.pbData)


def _unprotect(blob: bytes) -> bytes:
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    held = ctypes.create_string_buffer(blob)
    incoming = _Blob(len(blob), ctypes.cast(held, ctypes.POINTER(ctypes.c_char)))
    outgoing = _Blob()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(incoming), None, None, None, None, _UI_FORBIDDEN, ctypes.byref(outgoing)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(outgoing.pbData, outgoing.cbData)
    finally:
        kernel32.LocalFree(outgoing.pbData)


def _lock_directory(directory: Path) -> None:
    if os.name == "nt":
        user = os.environ.get("USERNAME")
        if not user:
            return
        subprocess.run(
            ["icacls", str(directory), "/inheritance:r", "/grant:r", f"{user}:(OI)(CI)F"],
            check=False,
            capture_output=True,
        )
        return
    os.chmod(directory, 0o700)


def _read_sealed(path: Path) -> bytes:
    data = path.read_bytes()
    if os.name == "nt":
        return _unprotect(data)
    return data


def _write_sealed(path: Path, secret: bytes) -> None:
    if os.name == "nt":
        path.write_bytes(_protect(secret))
    else:
        path.write_bytes(secret)
        os.chmod(path, 0o600)


def _load_key(directory: Path) -> Key:
    sealed = directory / "wallet.bin"
    plain = directory / "wallet.key"
    if sealed.exists():
        secret = _read_sealed(sealed)
    elif plain.exists():
        secret = bytes.fromhex(plain.read_text().strip())
        _write_sealed(sealed, secret)
        plain.write_bytes(os.urandom(max(plain.stat().st_size, 1)))
        plain.unlink()
    else:
        key = Key.generate()
        _write_sealed(sealed, key.secret.to_bytes(32, "big"))
        return key
    if len(secret) != 32:
        raise ValueError("wallet secret has the wrong length")
    return Key(int.from_bytes(secret, "big"))


def _signature_path(block_path: Path) -> Path:
    return block_path.with_suffix(".sig")


def _load_dilithium(directory: Path) -> tuple[bytes, bytes, bool]:
    """Return the ML-DSA-65 public key, secret key, and whether the key is new."""
    public_path = directory / "dilithium.pub"
    secret_path = directory / "dilithium.sk"
    if public_path.exists() and secret_path.exists():
        public_key = public_path.read_bytes()
        secret_key = _read_sealed(secret_path)
        check = b"akshaya-key-check"
        signature = ML_DSA_65.sign(secret_key, check, ctx=_SIGN_CONTEXT, deterministic=True)
        if not ML_DSA_65.verify(public_key, check, signature, ctx=_SIGN_CONTEXT):
            raise RuntimeError("Dilithium public key does not match the sealed signing key")
        return public_key, secret_key, False
    if public_path.exists() or secret_path.exists():
        raise RuntimeError("Dilithium key files are incomplete")
    public_key, secret_key = ML_DSA_65.keygen()
    _write_sealed(secret_path, secret_key)
    public_path.write_bytes(public_key)
    return public_key, secret_key, True


def _sign_file(block_path: Path, secret_key: bytes) -> None:
    signature = ML_DSA_65.sign(
        secret_key, block_path.read_bytes(), ctx=_SIGN_CONTEXT, deterministic=True
    )
    _signature_path(block_path).write_bytes(signature)


def _verify_file(block_path: Path, public_key: bytes) -> None:
    signature_path = _signature_path(block_path)
    if not signature_path.exists():
        raise RuntimeError(f"{block_path.name} has no ML-DSA-65 signature")
    if not ML_DSA_65.verify(
        public_key, block_path.read_bytes(), signature_path.read_bytes(), ctx=_SIGN_CONTEXT
    ):
        raise RuntimeError(f"{block_path.name} failed ML-DSA-65 verification")


def load_chain(directory: Path) -> tuple[Chain, Key, bytes]:
    directory.mkdir(exist_ok=True)
    _lock_directory(directory)
    key = _load_key(directory)
    public_key, secret_key, created = _load_dilithium(directory)
    chain = Chain(params())
    for path in sorted(directory.glob("*.blk")):
        if created and not _signature_path(path).exists():
            _sign_file(path, secret_key)
        _verify_file(path, public_key)
        chain.add(parse_block(path.read_bytes()))
    return chain, key, secret_key


def save_block(directory: Path, chain: Chain, block_hash: bytes) -> None:
    stored = chain.blocks[block_hash]
    (directory / f"{stored.height:08d}.blk").write_bytes(stored.block.serialize())


def spend_keypair(key: Key) -> tuple[bytes, bytes]:
    """ML-DSA-87 spend key derived from the wallet seed. The seed stays in the sealed wallet."""
    seed = key.secret.to_bytes(32, "big")
    found = _spend_keys.get(seed)
    if found is not None:
        return found
    public_key, secret_key = ML_DSA_87.key_derive(seed)
    _spend_keys[seed] = (public_key, secret_key)
    return public_key, secret_key


def spend_script(key: Key) -> bytes:
    public_key, _secret = spend_keypair(key)
    return p2pkh_script(hash160(public_key))


def spend_address(key: Key) -> str:
    public_key, _secret = spend_keypair(key)
    return base58check(b"\x00" + hash160(public_key))


def sign_spend(key: Key, tx: Transaction, input_index: int, prev_script: bytes) -> None:
    public_key, secret_key = spend_keypair(key)
    digest = signature_hash(tx, input_index, prev_script, SIGHASH_ALL)
    signature = ML_DSA_87.sign(secret_key, digest, ctx=_SPEND_CONTEXT, deterministic=True)
    tx.inputs[input_index].script_sig = push_data(signature) + push_data(public_key)


def pay(chain: Chain, key: Key, pay_script: bytes, amount: int) -> Transaction:
    """Spend mature coins. New change is locked to ML-DSA-65. Older coins can still use ECDSA."""
    from bitcoin0.chain import ConsensusError
    from bitcoin0.tx import TxIn, TxOut

    if amount <= 0:
        raise ConsensusError("bad payment amount")
    ecdsa_script = key.p2pkh_script()
    pq_script = spend_script(key)
    next_height = chain.height + 1
    selected = []
    total = 0
    for (txid, index), entry in chain.utxo.items():
        if entry.script == pq_script:
            kind = "pq"
        elif entry.script == ecdsa_script:
            kind = "ecdsa"
        else:
            continue
        if entry.coinbase and next_height - entry.height < 100:
            continue
        selected.append((txid, index, entry, kind))
        total += entry.value
        if total >= amount:
            break
    if total < amount:
        raise ConsensusError("not enough mature coins")
    tx = Transaction(
        [TxIn(txid, index) for txid, index, _entry, _kind in selected],
        [TxOut(amount, pay_script)],
    )
    change = total - amount
    if change:
        tx.outputs.append(TxOut(change, pq_script))
    for i, (_txid, _index, entry, kind) in enumerate(selected):
        if kind == "pq":
            sign_spend(key, tx, i, entry.script)
        else:
            key.sign(tx, i, entry.script)
    return tx


def script_for_address(address: str) -> bytes:
    payload = base58check_decode(address.strip())
    if payload[:1] != b"\x00" or len(payload) != 21:
        raise ValueError("that is not an Akshaya address")
    return p2pkh_script(payload[1:])


def parse_coins(text: str) -> int:
    whole, _, frac = text.strip().partition(".")
    if not whole.isdigit() or (frac and not frac.isdigit()) or len(frac) > 8:
        raise ValueError("amount must look like 1.5")
    return int(whole) * COIN + int((frac + "00000000")[:8])


def mine_one(
    chain: Chain,
    key: Key,
    directory: Path,
    secret_key: bytes,
    txs: list | None = None,
) -> None:
    parent = chain.tip
    if parent is None:
        when = int(time.time())
    else:
        slot = chain.blocks[parent].block.timestamp + SPACING
        delay = slot - time.time()
        if delay > 0:
            time.sleep(delay)
        when = max(int(time.time()), slot)
    issued = chain.issued_through(chain.tip)
    pay_script = spend_script(key)
    if issued >= MINED_CAP and chain.block_subsidy(chain.height + 1, issued) > 0:
        pay_script = second_wallet_script()
    block = chain.mine_to(pay_script, txs=list(txs or []), timestamp=when, now=when)
    save_block(directory, chain, block.hash())
    _sign_file(directory / f"{chain.blocks[block.hash()].height:08d}.blk", secret_key)


def coins(amount: int) -> str:
    return f"{amount // COIN}.{amount % COIN:08d}"


def schedule() -> list[tuple[int, int, int, int, int]]:
    """Mine until 8,088,888 coins."""
    era_size = TOTAL // 10
    rows = []
    for era in range(10):
        start = era * era_size
        if start >= MINED_CAP:
            break
        end = min(TOTAL if era == 9 else start + era_size, MINED_CAP)
        full = REWARD >> era
        span = end - start
        remainder = span % full if full else span
        blocks = span // full if full else 1
        if remainder:
            blocks += 1
        rows.append((era, start, end, full, blocks))
    rows.append((10, MINED_CAP, TOTAL, RESERVE, 1))
    return rows


def print_schedule() -> None:
    print("Akshaya Coin supply")
    print(f"  total {coins(TOTAL)}  reward {coins(REWARD)}  spacing {SPACING}s  halving every 10%")
    print("  era  from            to              full reward   blocks")
    for era, start, end, full, blocks in schedule():
        if era == 10:
            continue
        print(f"  {era:<3}  {coins(start):<14}  {coins(end):<14}  {coins(full):<12}  {blocks}")


def _payee(script: bytes) -> str:
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac":
        return base58check(b"\x00" + script[3:23])
    return script.hex()


def verify(directory: Path) -> Chain:
    """Check the public files. The spending key and the signing key are not read."""
    public_path = directory / "dilithium.pub"
    if not public_path.exists():
        raise RuntimeError("dilithium.pub is missing, so a second computer cannot check the signatures")
    public_key = public_path.read_bytes()
    chain = Chain(params())
    paths = sorted(directory.glob("*.blk"))
    for path in paths:
        _verify_file(path, public_key)
        chain.add(parse_block(path.read_bytes()))
    issued = chain.issued_through(chain.tip)
    if issued > TOTAL:
        raise RuntimeError("issued supply is above 8,888,888")
    payee = ""
    genesis = ""
    if chain.tip is not None:
        first = chain.blocks[chain._path(chain.tip)[0]].block
        payee = _payee(first.transactions[0].outputs[0].script_pubkey)
        genesis = first.hash_hex()
    fingerprint = sha256(public_key).hex()
    lines = [
        "Akshaya Coin public record",
        f"total {coins(TOTAL)}",
        f"initial reward {coins(REWARD)}",
        f"mined cap {coins(MINED_CAP)}",
        "halving after every 10% of supply",
        f"block spacing {SPACING} seconds",
        "consensus heaviest proof of work, coinbase maturity 100, free target",
        "new coins spend with ML-DSA-87",
        f"signature ML-DSA-65",
        f"signer {fingerprint}",
        f"genesis {genesis or 'none'}",
        f"miner {payee or 'none'}",
        f"height {chain.height}",
        f"issued {coins(issued)}",
        f"next reward {coins(chain.block_subsidy(chain.height + 1, issued))}",
        "Check: copy the .blk files, the .sig files, and dilithium.pub, then run python akshaya.py verify.",
        "The spending key and dilithium.sk are not part of the check.",
    ]
    text = "\n".join(lines) + "\n"
    if directory.exists():
        (directory / "PUBLIC.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return chain


def report(chain: Chain, key: Key) -> None:
    issued = chain.issued_through(chain.tip)
    spendable, immature = chain.balance(key.p2pkh_script())
    print("Akshaya Coin")
    print(f"  address      {spend_address(key)}")
    print(f"  earlier      {key.address()}")
    print(f"  height       {chain.height}")
    print(f"  block reward {chain.block_subsidy(chain.height + 1, issued) / COIN:.8f}")
    print(f"  issued       {issued / COIN:.8f} / {TOTAL / COIN:.0f}")
    print(f"  spendable    {spendable / COIN:.8f}")
    print(f"  immature     {immature / COIN:.8f}")
    print("  Halving happens after every 888,888.8 coins. Blocks are 12 seconds apart.")
    print("  Mining stays on this device. The work target stays easy.")
    print("  A block is kept when it has the most work, like Bitcoin: parent link, median time,")
    print("  100-block coinbase maturity, and scripts. The easy target means that work is cheap.")
    if os.name == "nt":
        seal = "The signing key is sealed to this Windows user."
    else:
        seal = "The signing key stays in this app's private files."
    print(f"  Each block is signed with ML-DSA-65 (Dilithium3). {seal}")
    print("  This chain is local to this machine. It is not Bitcoin.")


def main() -> None:
    command = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if command == "verify":
        verify(DATA)
    elif command == "schedule":
        print_schedule()
    elif command == "mine":
        chain, key, secret_key = load_chain(DATA)
        mine_one(chain, key, DATA, secret_key)
        verify(DATA)
        report(chain, key)
    elif command == "node":
        from akshaya_net import PORT, local_addresses, serve

        for address in local_addresses():
            print(f"follow this computer at {address}:{PORT}")
        serve(DATA, port=PORT)
    elif command == "follow":
        from akshaya_net import PORT, follow

        if len(sys.argv) < 3:
            raise SystemExit("usage: python akshaya.py follow HOST [PORT]")
        host = sys.argv[2]
        port = int(sys.argv[3]) if len(sys.argv) > 3 else PORT
        follow(host, port, DATA)
    elif command == "sentinel":
        from akshaya_net import export_bundle, import_bundle, pass_along

        action = sys.argv[2] if len(sys.argv) > 2 else "pass"
        if action == "export" and len(sys.argv) > 3:
            Path(sys.argv[3]).write_bytes(export_bundle(DATA))
            print(f"wrote {sys.argv[3]}")
        elif action == "import" and len(sys.argv) > 3:
            print(import_bundle(DATA, Path(sys.argv[3]).read_bytes()), end="")
        elif action == "pass":
            print(pass_along(DATA), end="")
        else:
            raise SystemExit("usage: python akshaya.py sentinel [pass|export FILE|import FILE]")
    else:
        raise SystemExit("commands: verify, schedule, mine, node, follow, sentinel")


if __name__ == "__main__":
    main()
