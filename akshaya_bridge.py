"""Offers to swap or pay across other assets. Only an Akshaya address moves coins on this chain."""

from __future__ import annotations

import json
from pathlib import Path

from akshaya import TOTAL, coins

SPECTRUM = (
    "akshaya",
    "bitcoin",
    "lightning",
    "evm",
    "solana",
    "xrp",
    "tron",
    "cardano",
    "stellar",
    "monero",
    "zcash",
    "stable",
    "gold",
    "iban",
)


def _book(directory: Path) -> Path:
    return Path(directory) / "bridge-book.json"


def load_offers(directory: Path) -> list[dict]:
    path = _book(directory)
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, list) else []


def _save(directory: Path, offers: list[dict]) -> None:
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    _book(directory).write_text(json.dumps(offers, indent=2), encoding="utf-8")


def quote(issued: int, offers: list[dict]) -> str:
    """Price from coins still unissued and the Akshaya offered in open swaps. Not a dollar price."""
    remaining = max(TOTAL - max(issued, 0), 0)
    demand = 0
    for offer in offers:
        if offer.get("status") == "open" and offer.get("give") == "akshaya":
            demand += int(offer.get("give_amount") or 0)
    if remaining == 0 or demand == 0:
        ratio = 0
    else:
        ratio = demand / remaining
    return (
        f"supply remaining {coins(remaining)}\n"
        f"open demand {coins(demand)}\n"
        f"quote {ratio:.8f} demanded per coin still unissued\n"
        "The quote uses a fixed supply and the bids on this chain, the same blueprint as Bitcoin.\n"
        "It is not a dollar price.\n"
    )


def add_offer(directory: Path, give: str, give_amount: int, want: str, want_amount: str) -> dict:
    offers = load_offers(directory)
    offer = {
        "id": len(offers) + 1,
        "status": "open",
        "give": give,
        "give_amount": give_amount,
        "want": want,
        "want_amount": want_amount,
    }
    offers.append(offer)
    _save(directory, offers)
    return offer
