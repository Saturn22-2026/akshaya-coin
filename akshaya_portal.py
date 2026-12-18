"""Show publishes a payment. Hide seals it to this wallet and leaves it off the chain."""

from __future__ import annotations

import json
from pathlib import Path

from akshaya import _load_key, _read_sealed, _write_sealed, parse_coins, pay, script_for_address
from akshaya_bridge import SPECTRUM, add_offer, load_offers, quote
from akshaya_rail import split_destination, voucher_for


def _seen_path(directory: Path) -> Path:
    return directory / "seen-txids.txt"


def _already_sent(directory: Path, txid: str) -> bool:
    path = _seen_path(directory)
    if not path.exists():
        return False
    return txid in path.read_text(encoding="utf-8").split()


def _mark_sent(directory: Path, txid: str) -> None:
    path = _seen_path(directory)
    current = path.read_text(encoding="utf-8") if path.exists() else ""
    path.write_text(current + txid + "\n", encoding="utf-8")


def _seal(directory: Path, payload: dict) -> None:
    _write_sealed(directory / "hidden-payment.bin", json.dumps(payload).encode())


def _open_sealed(directory: Path) -> dict | None:
    path = directory / "hidden-payment.bin"
    if not path.exists():
        return None
    return json.loads(_read_sealed(path).decode())


def _issued(directory: Path) -> int:
    from akshaya_net import _public_chain

    if not any(directory.glob("*.blk")):
        return 0
    chain = _public_chain(directory)
    return chain.issued_through(chain.tip)


def open_portal(
    directory: str,
    address: str = "",
    amount: str = "",
    rail: str = "",
    want: str = "",
    visibility: str = "show",
) -> str:
    if visibility not in ("show", "hide"):
        raise ValueError("choose show or hide")
    path = Path(directory)
    path.mkdir(parents=True, exist_ok=True)
    key = _load_key(path)
    if len(key.secret.to_bytes(32, "big")) != 32:
        raise ValueError("wallet secret has the wrong length")
    if visibility == "show" and not address.strip() and not amount.strip():
        return _reveal(path)
    chosen, dest = split_destination(address, rail)
    if chosen not in SPECTRUM and chosen != "akshaya":
        from akshaya_rail import ensure_rail

        ensure_rail(path, chosen)
    want_asset = want.strip().lower()
    if want_asset:
        return _swap(path, key.address(), chosen, dest, amount, want_asset, visibility)
    return _pay(path, key, chosen, dest, amount, visibility)


def _pay(path: Path, key, rail: str, dest: str, amount: str, visibility: str) -> str:
    if rail != "akshaya":
        if visibility == "hide":
            _seal(path, {"kind": "voucher", "rail": rail, "dest": dest, "amount": amount})
            return _hidden("A voucher was sealed on this device. No other network was paid.")
        saved = voucher_for(path, rail, dest, amount, key.address())
        return (
            f"Shown voucher on the {rail} rail.\n"
            f"{amount} to {dest}.\n"
            "Coins on this chain did not move, and the other network was not paid.\n"
            f"voucher {saved.name}\n"
            + _security()
        )
    from akshaya_net import PORT, _public_chain, store_payment, submit_payment

    chain = _public_chain(path)
    tx = pay(chain, key, script_for_address(dest), parse_coins(amount))
    txid = tx.txid().hex()
    if _already_sent(path, txid):
        raise RuntimeError("this transaction was already sent")
    if visibility == "hide":
        _seal(path, {"kind": "pay", "raw": tx.serialize().hex(), "txid": txid})
        return _hidden("The signed payment is sealed on this device and was not broadcast.")
    _mark_sent(path, txid)
    from akshaya_app import _hosts

    saved_host = (path / "node-host").read_text(encoding="utf-8").strip() if (path / "node-host").exists() else ""
    for candidate in _hosts(saved_host):
        try:
            submit_payment(candidate, PORT, tx.serialize())
        except OSError:
            continue
        return (
            f"Shown. Sent {amount} coins to {dest}.\n"
            "Fee 0.\n"
            + _security()
        )
    store_payment(path, tx.serialize())
    return (
        f"Shown. Saved {amount} coins to {dest} for the next link.\n"
        "Fee 0.\n"
        + _security()
    )


def _swap(path: Path, payer: str, rail: str, dest: str, amount: str, want: str, visibility: str) -> str:
    give_amount = parse_coins(amount) if rail == "akshaya" and amount.strip() else 0
    if visibility == "hide":
        _seal(
            path,
            {
                "kind": "swap",
                "rail": rail,
                "dest": dest,
                "amount": amount,
                "want": want,
                "payer": payer,
            },
        )
        return _hidden("The swap offer is sealed on this device. No coins moved.")
    offer = add_offer(path, "akshaya" if rail == "akshaya" else rail, give_amount, want, dest or amount)
    return (
        f"Shown swap offer {offer['id']}: give {amount or '0'} {rail}, want {want}.\n"
        "This records a bid. It does not deliver the other asset.\n"
        + quote(_issued(path), load_offers(path))
        + _security()
    )


def _reveal(path: Path) -> str:
    payload = _open_sealed(path)
    if payload is None:
        raise RuntimeError("there is no hidden payment on this device")
    kind = payload.get("kind")
    if kind == "pay":
        raw = bytes.fromhex(payload["raw"])
        txid = payload["txid"]
        if _already_sent(path, txid):
            raise RuntimeError("this transaction was already sent")
        _mark_sent(path, txid)
        from akshaya_net import store_payment

        store_payment(path, raw)
        (path / "hidden-payment.bin").unlink(missing_ok=True)
        return "Shown. The hidden payment is now queued for the next link.\n" + _security()
    if kind == "voucher":
        key = _load_key(path)
        saved = voucher_for(path, payload["rail"], payload["dest"], payload["amount"], key.address())
        (path / "hidden-payment.bin").unlink(missing_ok=True)
        return (
            f"Shown voucher on the {payload['rail']} rail for {payload['amount']} to {payload['dest']}.\n"
            "The other network was not paid.\n"
            f"voucher {saved.name}\n"
            + _security()
        )
    offer = add_offer(
        path,
        payload.get("rail") or "akshaya",
        parse_coins(payload["amount"]) if str(payload.get("amount") or "").strip() else 0,
        payload["want"],
        payload.get("dest") or payload.get("amount") or "",
    )
    (path / "hidden-payment.bin").unlink(missing_ok=True)
    return f"Shown swap offer {offer['id']}.\n" + quote(_issued(path), load_offers(path)) + _security()


def _hidden(sentence: str) -> str:
    return sentence + "\nThe amount and destination stay off this screen.\n" + _security()


def _security() -> str:
    return (
        "Security: new coins spend with ML-DSA-87. Older coins still spend with ECDSA. "
        "A hidden payment is sealed to this wallet, and a shown transaction cannot be sent twice.\n"
    )
