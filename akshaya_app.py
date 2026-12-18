"""Text the Android app can show. Recovery is the only call that returns a spending key."""

from __future__ import annotations

import io
from contextlib import redirect_stdout
from pathlib import Path

from akshaya import (
    Key,
    _load_key,
    _write_sealed,
    coins,
    load_chain,
    mine_one,
    parse_coins,
    pay,
    schedule,
    script_for_address,
    spend_address,
    spend_script,
    verify,
)

PRIMARY_HOST = "192.168.168.16"
APP_VERSION = "1.1"
APP_URL = "https://github.com/Saturn22-2026/akshaya-coin/releases/download/v1.1.0/Akshaya.apk"
RELEASES_URL = "https://api.github.com/repos/Saturn22-2026/akshaya-coin/releases/latest"


def update_notice() -> str:
    """Tell this app when GitHub has a newer download."""
    import json
    import urllib.request

    try:
        request = urllib.request.Request(RELEASES_URL, headers={"User-Agent": "Akshaya-Coin"})
        with urllib.request.urlopen(request, timeout=8) as response:
            data = json.loads(response.read().decode())
    except OSError:
        return ""
    tag = str(data.get("tag_name") or "")
    url = APP_URL
    for asset in data.get("assets") or []:
        if asset.get("name") == "Akshaya.apk" and asset.get("browser_download_url"):
            url = str(asset["browser_download_url"])
            break
    if _newer(tag, APP_VERSION):
        return f"A newer app is available: {tag.lstrip('v')}\nDownload: {url}\nInstall it over this app. The wallet on this phone stays.\n"
    return ""


def _newer(remote: str, local: str) -> bool:
    def parts(text: str) -> tuple[int, ...]:
        found = []
        for piece in text.lstrip("v").split("."):
            if not piece.isdigit():
                break
            found.append(int(piece))
        return tuple(found) or (0,)

    return parts(remote) > parts(local)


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
        "There is no gas. A payment from this app has a fee of 0.",
        "Mining stays on this device and the work target stays easy.",
        "A block is kept when it has the most work: parent, time, 100-block maturity, and scripts.",
        "Mining stops at 8,088,888 coins.",
        "",
    ]
    for era, _start, _end, full, blocks in schedule():
        if era == 10:
            continue
        lines.append(f"Era {era}: {coins(full)} coins, {blocks} blocks")
    return "\n".join(lines) + "\n"


def mine_on_phone(directory: str) -> str:
    """Mine one block on this phone's own chain. That chain is not the published record."""
    path = Path(directory)
    chain, key, secret_key = load_chain(path)
    mine_one(chain, key, path, secret_key)
    issued = chain.issued_through(chain.tip)
    spendable, immature = chain.balance(spend_script(key))
    old_spendable, old_immature = chain.balance(key.p2pkh_script())
    return (
        "Mined on this phone. The work target is free, so no pool is required.\n"
        "The block is kept when it has the most work, with a 100-block wait before a coinbase can be spent.\n"
        "New coins are locked to ML-DSA-87.\n"
        "This phone's chain is separate from the published record.\n"
        f"quantum-resistant address {spend_address(key)}\n"
        f"earlier address {key.address()}\n"
        f"height {chain.height}\n"
        f"issued {coins(issued)}\n"
        f"spendable {coins(spendable)}\n"
        f"immature {coins(immature)}\n"
        f"earlier spendable {coins(old_spendable)}\n"
        f"earlier immature {coins(old_immature)}\n"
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
        f"Pay this address: {spend_address(key)}\n"
        f"Join this network: python akshaya.py follow {PRIMARY_HOST}\n"
        f"App: {APP_URL}\n"
        "If this app is older than 1.1, install that download over it. The wallet stays.\n"
    )


def _balances(directory: Path, key: Key) -> str:
    from akshaya_net import _public_chain

    chain = _public_chain(directory)
    spendable, immature = chain.balance(spend_script(key))
    old_spendable, old_immature = chain.balance(key.p2pkh_script())
    return (
        f"quantum-resistant address {spend_address(key)}\n"
        f"earlier address {key.address()}\n"
        f"height {chain.height}\n"
        f"spendable {coins(spendable)}\n"
        f"immature {coins(immature)}\n"
        f"earlier spendable {coins(old_spendable)}\n"
        f"earlier immature {coins(old_immature)}\n"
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


def send_payment(directory: str, address: str, amount: str, host: str = "", rail: str = "") -> str:
    from akshaya_net import PORT, _public_chain, submit_payment
    from akshaya_rail import split_destination, voucher_for

    path = Path(directory)
    key = _load_key(path)
    chosen, dest = split_destination(address, rail)
    if chosen != "akshaya":
        saved = voucher_for(path, chosen, dest, amount, key.address())
        return (
            f"Built a voucher on the {chosen} rail for {amount} to {dest}.\n"
            "Coins on this chain did not move. The other system has to accept the voucher.\n"
            f"voucher {saved.name}\n"
        )
    chain = _public_chain(path)
    tx = pay(chain, key, script_for_address(dest), parse_coins(amount))
    saved = (path / "node-host").read_text(encoding="utf-8").strip() if (path / "node-host").exists() else ""
    for candidate in _hosts(host or saved):
        try:
            submit_payment(candidate, PORT, tx.serialize())
        except OSError:
            continue
        return (
            f"Sent {amount} coins to {address.strip()}.\n"
            "Fee 0. There is no gas.\n"
            "The next miner that holds the signing key will put this payment in a block.\n"
            "Coins from mining can be sent after 100 more blocks.\n"
        )
    from akshaya_net import store_payment

    store_payment(path, tx.serialize())
    return (
        f"Saved a payment of {amount} coins to {address.strip()} on this phone.\n"
        "Fee 0. There is no gas.\n"
        "No link is up. Use Sentinel to carry it by a nearby phone or a file.\n"
    )


def open_portal(
    directory: str,
    address: str = "",
    amount: str = "",
    rail: str = "",
    want: str = "",
    visibility: str = "show",
) -> str:
    """Show broadcasts or records the payment. Hide seals it and leaves the details off the screen."""
    from akshaya_portal import open_portal as _open

    return _open(directory, address, amount, rail, want, visibility)


def sentinel_pass(directory: str) -> str:
    """Find a nearby sentinel, and always write a bundle that can travel with no internet."""
    from akshaya_net import pass_along

    path = Path(directory)
    saved = (path / "node-host").read_text(encoding="utf-8").strip() if (path / "node-host").exists() else ""
    return pass_along(path, _hosts(saved))


def accept_bundle(directory: str, bundle_path: str) -> str:
    """Take a bundle copied from another phone. This does not need the internet."""
    from akshaya_net import import_bundle

    text = import_bundle(Path(directory), Path(bundle_path).read_bytes())
    return "Bundle accepted.\n" + text + "Fee 0. There is no gas.\n"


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
