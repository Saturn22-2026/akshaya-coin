"""Adaptive scores for peers that send broken data. It only refuses them. It does not attack."""

from __future__ import annotations


class Guard:
    """Raise the weight of each failure it sees, then refuse a peer that keeps failing."""

    def __init__(self) -> None:
        self.weights = {
            "oversize": 1.0,
            "bad-message": 1.0,
            "bad-block": 1.0,
            "bad-payment": 1.0,
            "bad-signature": 1.0,
        }
        self.hits: dict[str, list[str]] = {}
        self.banned: set[str] = set()
        self.pressure = 0.0
        self.max_message = 8_000_000

    def allow(self, peer: str) -> None:
        if peer in self.banned:
            raise ConnectionError("the guard is refusing this peer after repeated broken messages")

    def note(self, peer: str, kind: str) -> str:
        kind = kind if kind in self.weights else "bad-message"
        grown = 1.5 if kind == "bad-signature" else 1.25
        self.weights[kind] = min(8.0, self.weights[kind] * grown)
        for other in self.weights:
            if other != kind:
                self.weights[other] = max(0.5, self.weights[other] * 0.98)
        recent = self.hits.setdefault(peer, [])
        recent.append(kind)
        del recent[:-8]
        score = sum(self.weights[item] for item in recent)
        self.pressure = min(20.0, self.pressure * 0.9 + 1)
        if self.pressure >= 8:
            self.max_message = 1_000_000
        if len(recent) >= 3 and score >= 6:
            self.banned.add(peer)
            return "banned"
        return "watched"

    def status(self) -> str:
        banned = ", ".join(sorted(self.banned)) or "none"
        return (
            "Guard\n"
            f"message cap {self.max_message}\n"
            f"pressure {self.pressure:.2f}\n"
            f"refusing {banned}\n"
            "A broken signature, an oversized message, or a bad block raises that peer's score.\n"
            "Three repeated failures get the peer refused.\n"
            "ECDSA spends can still be broken by a quantum computer. This guard does not change that.\n"
        )


GUARD = Guard()
