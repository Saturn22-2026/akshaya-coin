"""A spend that can name any rail. Only the Akshaya rail moves coins on this chain."""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path

from akshaya import script_for_address

_KNOWN = {
    "akshaya": "Pay a native address on this chain.",
    "bitcoin": "Record a Bitcoin address. This chain does not broadcast it.",
    "lightning": "Record a Lightning invoice. This chain does not pay it.",
    "evm": "Record an 0x account. This chain does not submit it.",
    "iban": "Record a bank account number. This chain does not send a bank payment.",
}


def _rails_path(directory: Path) -> Path:
    return Path(directory) / "rails.json"


def load_rails(directory: Path) -> dict[str, str]:
    path = _rails_path(directory)
    rails = dict(_KNOWN)
    if path.exists():
        stored = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(stored, dict):
            rails.update({str(k): str(v) for k, v in stored.items()})
    return rails


def ensure_rail(directory: Path, name: str) -> str:
    """Return the rail note. A rail that has never been seen is saved and becomes usable."""
    rail = name.strip().lower()
    if not rail or any(ch.isspace() for ch in rail):
        raise ValueError("a rail needs a single name")
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    rails = load_rails(directory)
    if rail not in rails:
        rails[rail] = f"User rail {rail}. A voucher can name it. This chain does not settle it."
        _rails_path(directory).write_text(json.dumps(rails, indent=2), encoding="utf-8")
    return rails[rail]


def split_destination(address: str, rail: str = "") -> tuple[str, str]:
    chosen = rail.strip().lower()
    dest = address.strip()
    if not chosen and ":" in dest:
        head, tail = dest.split(":", 1)
        if head.isidentifier():
            return head.lower(), tail.strip()
    return chosen or "akshaya", dest


def _check_destination(rail: str, dest: str) -> None:
    if not dest:
        raise ValueError("the destination is empty")
    if rail == "akshaya":
        script_for_address(dest)
    elif rail == "bitcoin":
        if not (dest.startswith(("1", "3", "bc1")) and 14 <= len(dest) <= 90):
            raise ValueError("that is not a Bitcoin address")
    elif rail == "evm":
        body = dest[2:] if dest.startswith("0x") else dest
        if len(body) != 40 or any(ch not in "0123456789abcdefABCDEF" for ch in body):
            raise ValueError("that is not an EVM account")
    elif rail == "iban":
        compact = "".join(dest.split()).upper()
        if len(compact) < 15 or not compact.isalnum():
            raise ValueError("that is not an IBAN")
    elif rail == "lightning" and not dest.lower().startswith("ln"):
        raise ValueError("that is not a Lightning invoice")


def voucher_for(directory: Path, rail: str, dest: str, amount: str, payer: str) -> Path:
    note = ensure_rail(directory, rail)
    _check_destination(rail, dest)
    body = {
        "rail": rail,
        "note": note,
        "destination": dest,
        "amount": amount,
        "asset": "AKSHAYA",
        "payer": payer,
    }
    raw = json.dumps(body, sort_keys=True).encode()
    folder = Path(directory) / "vouchers"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / sha256(raw).hexdigest()
    path.write_bytes(raw)
    return path
