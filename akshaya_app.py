"""Text the Android app can show. Recovery is the only call that returns a spending key."""

from __future__ import annotations

import io
from contextlib import redirect_stdout
from pathlib import Path

from akshaya import (
    FIRST_WALLET,
    Key,
    _load_key,
    _write_sealed,
    coins,
    load_chain,
    mine_one,
    parse_coins,
    schedule,
    script_for_address,
    verify,
)

PRIMARY_HOST = "192.168.168.16"
APP_URL = "https://github.com/Saturn22-2026/akshaya-coin/releases/download/v1.0.0/Akshaya.apk"


def check_published(directory: str) -> str:
    """Check a copy of the public blocks and signatures."""
    buf = io.StringIO()
    with redirect_stdout(buf):
        verify(Path(directory))
    return buf.getvalue()


def supply_schedule() -> str:
    lines = [
        "Supply 8,888,888 coins",
        "Blocks start at 4 coins and are 12 seconds apart.",
        "The reward halves after every 10% of the supply.",
        "Mining stops at 8,088,888 coins.",
        "The next block pays 800,000 coins to",
        FIRST_WALLET,
        "",
    ]
    for era, _start, _end, full, blocks in schedule():
        lines.append(f"Era {era}: {coins(full)} coins, {blocks} blocks")
    return "\n".join(lines) + "\n"


def mine_on_phone(directory: str) -> str:
    """Mine one block on this phone's own chain. That chain is not the published record."""
    path = Path(directory)
    chain, key, secret_key = load_chain(path)
    mine_one(chain, key, path, secret_key)
    issued = chain.issued_through(chain.tip)
    spendable, immature = chain.balance(key.p2pkh_script())
    return (
        "This phone's own chain. It is separate from the published record.\n"
        f"address {key.address()}\n"
        f"height {chain.height}\n"
        f"issued {coins(issued)}\n"
        f"spendable {coins(spendable)}\n"
        f"immature {coins(immature)}\n"
        "The signing key stays in this app's private files.\n"
        "This chain is not Bitcoin.\n"
    )


def _hosts(preferred: str = "") -> list[str]:
    ordered = [preferred, "127.0.0.1", PRIMARY_HOST]
    return [host for host in dict.fromkeys(ordered) if host]


def share_link(directory: str) -> str:
    """A link other people can use to pay this wallet and to follow the primary node."""
    key = _load_key(Path(directory))
    return (
        "Akshaya Coin\n"
        f"Pay this address: {key.address()}\n"
        f"Join this network: python akshaya.py follow {PRIMARY_HOST}\n"
        f"App: {APP_URL}\n"
    )


def _balances(directory: Path, key: Key) -> str:
    from akshaya_net import _public_chain

    chain = _public_chain(directory)
    spendable, immature = chain.balance(key.p2pkh_script())
    return (
        f"address {key.address()}\n"
        f"height {chain.height}\n"
        f"spendable {coins(spendable)}\n"
        f"immature {coins(immature)}\n"
        "This phone follows the primary node. It does not mine its own chain.\n"
    )


def join_network(directory: str, host: str = "") -> str:
    """Download the primary chain. This phone becomes a secondary node."""
    from akshaya_net import PORT, follow

    path = Path(directory)
    path.mkdir(parents=True, exist_ok=True)
    last = "no node tried"
    for candidate in _hosts(host):
        try:
            follow(candidate, PORT, path)
        except OSError as exc:
            last = str(exc)
            continue
        (path / "node-host").write_text(candidate, encoding="utf-8")
        key = _load_key(path)
        return _balances(path, key) + "\n" + share_link(directory)
    raise ConnectionError(f"the primary node did not answer ({last})")


def send_payment(directory: str, address: str, amount: str, host: str = "") -> str:
    from akshaya_net import PORT, _public_chain, submit_payment

    path = Path(directory)
    key = _load_key(path)
    chain = _public_chain(path)
    tx = chain.create_payment(key, script_for_address(address), parse_coins(amount))
    saved = (path / "node-host").read_text(encoding="utf-8").strip() if (path / "node-host").exists() else ""
    last = "no node tried"
    for candidate in _hosts(host or saved):
        try:
            submit_payment(candidate, PORT, tx.serialize())
        except OSError as exc:
            last = str(exc)
            continue
        return (
            f"Sent {amount} coins to {address.strip()}.\n"
            "The primary node will mine that payment into the next block.\n"
            "Coins from mining can be sent after 100 more blocks.\n"
        )
    raise ConnectionError(f"the primary node did not accept the payment ({last})")


def recovery_code(directory: str) -> str:
    """Show the code that restores this wallet. Anyone with the code can spend from it."""
    key = _load_key(Path(directory))
    return (
        "Write this recovery code down offline. Anyone who has it can spend this wallet.\n"
        f"{key.secret:064x}\n"
        f"address {key.address()}\n"
    )


def restore_wallet(directory: str, code: str) -> str:
    raw = bytes.fromhex("".join(code.split()))
    if len(raw) != 32:
        raise ValueError("recovery code must be 64 hex characters")
    path = Path(directory)
    path.mkdir(parents=True, exist_ok=True)
    _write_sealed(path / "wallet.bin", raw)
    key = Key(int.from_bytes(raw, "big"))
    return f"Wallet restored.\naddress {key.address()}\n"
