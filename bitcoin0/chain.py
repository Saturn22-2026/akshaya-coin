"""A chain of blocks: subsidy, coinbase maturity, proof of work, and most-work selection."""

from __future__ import annotations

import struct
import time

from .block import Block, mine_nonce
from .crypto import bits_to_target, block_work, target_to_bits
from .script import verify_script
from .tx import COIN, MAX_MONEY, Transaction, TxIn, TxOut, coinbase_transaction

MAX_BLOCK_SIZE = 1_000_000
COINBASE_MATURITY = 100
RETARGET_INTERVAL = 2016
TARGET_TIMESPAN = 14 * 24 * 60 * 60
SUBSIDY_HALVING = 210_000
MAX_FUTURE_DRIFT = 2 * 60 * 60
LOCKTIME_THRESHOLD = 500_000_000


class ConsensusError(Exception):
    pass


def _is_final(tx: Transaction, height: int, block_time: int) -> bool:
    """IsFinalTx: lock time already passed, or every input sequence is final."""
    if tx.locktime == 0:
        return True
    limit = height if tx.locktime < LOCKTIME_THRESHOLD else block_time
    if tx.locktime < limit:
        return True
    return all(inp.sequence == 0xFFFFFFFF for inp in tx.inputs)


def _output_total(tx: Transaction) -> int:
    total = 0
    for out in tx.outputs:
        if out.value < 0 or out.value > MAX_MONEY:
            raise ConsensusError("output value out of range")
        total += out.value
        if total > MAX_MONEY:
            raise ConsensusError("output total out of range")
    return total


class UTXO:
    def __init__(self, value: int, script: bytes, height: int, coinbase: bool):
        self.value = value
        self.script = script
        self.height = height
        self.coinbase = coinbase


class StoredBlock:
    def __init__(
        self,
        block: Block,
        block_hash: bytes,
        height: int,
        chainwork: int,
        prev_hash: bytes | None,
        issued: int = 0,
    ):
        self.block = block
        self.hash = block_hash
        self.height = height
        self.chainwork = chainwork
        self.prev_hash = prev_hash
        self.issued = issued


class ChainParams:
    def __init__(
        self,
        genesis_bits: int,
        pow_limit_bits: int | None = None,
        initial_subsidy: int = 50 * COIN,
        *,
        max_supply: int | None = None,
        era_percent: int = 10,
        target_spacing: int = 10 * 60,
        retarget_interval: int = RETARGET_INTERVAL,
        min_spacing: int = 0,
        reserve_amount: int = 0,
        reserve_script: bytes | None = None,
    ):
        self.genesis_bits = genesis_bits
        self.pow_limit_bits = genesis_bits if pow_limit_bits is None else pow_limit_bits
        self.initial_subsidy = initial_subsidy
        self.max_supply = max_supply
        self.era_percent = era_percent
        self.target_spacing = target_spacing
        self.retarget_interval = retarget_interval
        self.target_timespan = target_spacing * retarget_interval
        self.min_spacing = min_spacing
        self.reserve_amount = reserve_amount
        self.reserve_script = reserve_script


def supply_subsidy(issued: int, max_supply: int, initial: int, era_percent: int) -> int:
    """Reward left in this era. The reward halves after each era_percent of supply is mined."""
    if issued >= max_supply or initial <= 0:
        return 0
    if not 1 <= era_percent <= 50 or 100 % era_percent != 0:
        raise ValueError("era percent must divide 100")
    era_size = max_supply * era_percent // 100
    eras = 100 // era_percent
    era = min(issued // era_size, eras - 1)
    reward = initial >> era
    era_end = era_size * (era + 1) if era < eras - 1 else max_supply
    room = min(era_end - issued, max_supply - issued)
    if reward <= 0:
        return room
    return min(reward, room)


class Chain:
    """In-memory chain. The active tip is whichever valid branch has the most work."""

    def __init__(self, params: ChainParams | None = None):
        # 0x207fffff is the easy regtest-style ceiling so a CPU can mine.
        # The retarget, subsidy, and maturity rules are the 2009 ones.
        self.params = params or ChainParams(0x207FFFFF)
        self.blocks: dict[bytes, StoredBlock] = {}
        self.utxo: dict[tuple[bytes, int], UTXO] = {}
        self.tip: bytes | None = None

    @property
    def height(self) -> int:
        if self.tip is None:
            return -1
        return self.blocks[self.tip].height

    def subsidy(self, height: int) -> int:
        halvings = height // SUBSIDY_HALVING
        if halvings >= 64:
            return 0
        return self.params.initial_subsidy >> halvings

    def block_subsidy(self, height: int, issued: int) -> int:
        if self.params.max_supply is None:
            return self.subsidy(height)
        remaining = self.params.max_supply - issued
        if remaining <= 0:
            return 0
        reserve = self.params.reserve_amount
        mined_cap = self.params.max_supply - reserve
        if reserve and issued >= mined_cap:
            return remaining
        reward = supply_subsidy(issued, self.params.max_supply, self.params.initial_subsidy, self.params.era_percent)
        if reserve:
            reward = min(reward, mined_cap - issued)
        return reward

    def issued_through(self, block_hash: bytes | None) -> int:
        if block_hash is None:
            return 0
        return self.blocks[block_hash].issued

    def expected_bits(self, prev_hash: bytes | None) -> int:
        if prev_hash is None:
            return self.params.genesis_bits
        prev = self.blocks[prev_hash]
        height = prev.height + 1
        interval = self.params.retarget_interval
        timespan = self.params.target_timespan
        if height % interval != 0:
            return prev.block.bits
        cursor = prev
        for _ in range(interval - 1):
            cursor = self.blocks[cursor.prev_hash]
        actual = prev.block.timestamp - cursor.block.timestamp
        actual = max(timespan // 4, min(timespan * 4, actual))
        target = bits_to_target(prev.block.bits) * actual // timespan
        limit = bits_to_target(self.params.pow_limit_bits)
        if target <= 0 or target > limit:
            target = limit
        return target_to_bits(target)

    def median_time(self, block_hash: bytes) -> int:
        times = []
        current: bytes | None = block_hash
        while current is not None and len(times) < 11:
            stored = self.blocks[current]
            times.append(stored.block.timestamp)
            current = stored.prev_hash
        times.sort()
        return times[len(times) // 2]

    def add(self, block: Block, now: int | None = None) -> bytes:
        block_hash = block.hash()
        if block_hash in self.blocks:
            raise ConsensusError("duplicate block")
        if not block.transactions:
            raise ConsensusError("empty block")
        if len(block.serialize()) > MAX_BLOCK_SIZE:
            raise ConsensusError("block larger than 1 MB")
        if not block.proof_valid():
            raise ConsensusError("proof of work failed")
        now = int(time.time()) if now is None else now
        if block.timestamp > now + MAX_FUTURE_DRIFT:
            raise ConsensusError("block timestamp too far in the future")

        if block.prev_hash == b"\x00" * 32:
            if self.blocks:
                raise ConsensusError("chain already has a genesis block")
            if block.bits != self.params.genesis_bits:
                raise ConsensusError("unexpected genesis difficulty")
            stored = StoredBlock(block, block_hash, 0, block_work(block.bits), None)
        else:
            parent = self.blocks.get(block.prev_hash)
            if parent is None:
                raise ConsensusError("unknown parent block")
            if block.bits != self.expected_bits(block.prev_hash):
                raise ConsensusError("unexpected difficulty")
            if block.timestamp <= self.median_time(block.prev_hash):
                raise ConsensusError("block timestamp is not after the median of the last 11")
            if block.timestamp < parent.block.timestamp + self.params.min_spacing:
                raise ConsensusError("block is earlier than the minimum spacing")
            stored = StoredBlock(
                block,
                block_hash,
                parent.height + 1,
                parent.chainwork + block_work(block.bits),
                block.prev_hash,
            )

        self.blocks[block_hash] = stored
        extending = self.tip is None or block.prev_hash == self.tip
        previous = self.utxo
        try:
            if extending:
                self.utxo = dict(previous)
                self._apply(block, stored.height)
                utxo = self.utxo
            else:
                utxo = self._replay(block_hash)
        except ConsensusError:
            self.utxo = previous
            del self.blocks[block_hash]
            raise
        self.utxo = previous

        tip_work = -1 if self.tip is None else self.blocks[self.tip].chainwork
        if stored.chainwork > tip_work:
            self.utxo = utxo
            self.tip = block_hash
        return block_hash

    def mine_to(
        self,
        pay_script: bytes,
        txs: list[Transaction] | None = None,
        timestamp: int | None = None,
        now: int | None = None,
        parent: bytes | None = None,
    ) -> Block:
        txs = list(txs or [])
        if parent is None:
            parent = self.tip
        if parent is None:
            prev_hash = b"\x00" * 32
            height = 0
        else:
            prev_hash = parent
            height = self.blocks[parent].height + 1
        if timestamp is None:
            timestamp = int(time.time()) if now is None else now
            if parent is not None:
                timestamp = max(timestamp, self.median_time(parent) + 1)
        fees = self._fees(txs, height, parent, timestamp)
        reward = self.block_subsidy(height, self.issued_through(parent)) + fees
        coinbase_script = struct.pack("<II", height, reward & 0xFFFFFFFF)
        coinbase = coinbase_transaction(coinbase_script, reward, pay_script)
        clock = timestamp if now is None else now
        block = Block([coinbase, *txs], prev_hash, timestamp, self.expected_bits(parent))
        mine_nonce(block)
        self.add(block, now=clock)
        return block

    def balance(self, script: bytes) -> tuple[int, int]:
        """Return (spendable in the next block, still-immature coinbase) for a script."""
        spendable = 0
        immature = 0
        next_height = self.height + 1
        for entry in self.utxo.values():
            if entry.script != script:
                continue
            if entry.coinbase and next_height - entry.height < COINBASE_MATURITY:
                immature += entry.value
            else:
                spendable += entry.value
        return spendable, immature

    def create_payment(self, key, pay_script: bytes, amount: int) -> Transaction:
        if amount <= 0 or amount > MAX_MONEY:
            raise ConsensusError("bad payment amount")
        from .wallet import Key

        if not isinstance(key, Key):
            raise TypeError("key must be a wallet key")
        next_height = self.height + 1
        selected = []
        total = 0
        for (txid, index), entry in self.utxo.items():
            if entry.script != key.p2pkh_script():
                continue
            if entry.coinbase and next_height - entry.height < COINBASE_MATURITY:
                continue
            selected.append((txid, index, entry))
            total += entry.value
            if total >= amount:
                break
        if total < amount:
            raise ConsensusError("not enough mature coins")
        inputs = [TxIn(txid, index) for txid, index, _ in selected]
        outputs = [TxOut(amount, pay_script)]
        change = total - amount
        if change:
            outputs.append(TxOut(change, key.p2pkh_script()))
        tx = Transaction(inputs, outputs)
        for i, (_, _, entry) in enumerate(selected):
            key.sign(tx, i, entry.script)
        return tx

    def _path(self, tip_hash: bytes) -> list[bytes]:
        path = []
        current: bytes | None = tip_hash
        while current is not None:
            path.append(current)
            current = self.blocks[current].prev_hash
        path.reverse()
        return path

    def _replay(self, tip_hash: bytes) -> dict[tuple[bytes, int], UTXO]:
        previous = self.utxo
        self.utxo = {}
        try:
            for block_hash in self._path(tip_hash):
                stored = self.blocks[block_hash]
                self._apply(stored.block, stored.height)
            return dict(self.utxo)
        finally:
            self.utxo = previous

    def _fees(self, txs: list[Transaction], height: int, parent: bytes | None, block_time: int) -> int:
        if not txs:
            return 0
        if parent is None:
            view: dict[tuple[bytes, int], UTXO] = {}
        elif parent == self.tip:
            view = self.utxo
        else:
            view = self._replay(parent)
        previous = self.utxo
        self.utxo = dict(view)
        try:
            fees = 0
            for tx in txs:
                if tx.is_coinbase:
                    raise ConsensusError("extra coinbase in the block")
                fees += self._spend(tx, height, block_time)
            return fees
        finally:
            self.utxo = previous

    def _apply(self, block: Block, height: int) -> None:
        txs = block.transactions
        if len({tx.txid() for tx in txs}) != len(txs):
            raise ConsensusError("duplicate transaction")
        if not txs[0].is_coinbase:
            raise ConsensusError("first transaction is not coinbase")
        for tx in txs[1:]:
            if tx.is_coinbase:
                raise ConsensusError("extra coinbase in the block")
        fees = 0
        for tx in txs[1:]:
            fees += self._spend(tx, height, block.timestamp)
        coinbase = txs[0]
        if not coinbase.outputs:
            raise ConsensusError("transaction is missing inputs or outputs")
        script = coinbase.inputs[0].script_sig
        if not 2 <= len(script) <= 100:
            raise ConsensusError("coinbase script must be 2 to 100 bytes")
        paid = _output_total(coinbase)
        parent_issued = 0 if block.prev_hash == b"\x00" * 32 else self.blocks[block.prev_hash].issued
        allowed = self.block_subsidy(height, parent_issued)
        if paid > allowed + fees:
            raise ConsensusError("coinbase pays more than subsidy plus fees")
        reserve = self.params.reserve_amount
        mined_cap = (self.params.max_supply or 0) - reserve
        if reserve and self.params.reserve_script is not None and parent_issued >= mined_cap and allowed > 0:
            to_wallet = sum(out.value for out in coinbase.outputs if out.script_pubkey == self.params.reserve_script)
            if to_wallet < allowed:
                raise ConsensusError("reserve must be paid to the mine wallet")
        self.blocks[block.hash()].issued = parent_issued + (paid - fees)
        self._add_outputs(coinbase, height)

    def _spend(self, tx: Transaction, height: int, block_time: int) -> int:
        if not tx.inputs or not tx.outputs:
            raise ConsensusError("transaction is missing inputs or outputs")
        if any(inp.is_coinbase for inp in tx.inputs):
            raise ConsensusError("non-coinbase input is null")
        keys = [(inp.prev_hash, inp.prev_index) for inp in tx.inputs]
        if len(keys) != len(set(keys)):
            raise ConsensusError("transaction spends an input twice")
        if not _is_final(tx, height, block_time):
            raise ConsensusError("transaction is not final")
        incoming = 0
        for index, inp in enumerate(tx.inputs):
            key = (inp.prev_hash, inp.prev_index)
            entry = self.utxo.get(key)
            if entry is None:
                raise ConsensusError("input is not available")
            if entry.coinbase and height - entry.height < COINBASE_MATURITY:
                raise ConsensusError("coinbase is not mature yet")
            if not verify_script(inp.script_sig, entry.script, tx, index):
                raise ConsensusError("script verification failed")
            incoming += entry.value
        outgoing = _output_total(tx)
        if incoming < outgoing:
            raise ConsensusError("outputs are worth more than inputs")
        for key in keys:
            del self.utxo[key]
        self._add_outputs(tx, height)
        return incoming - outgoing

    def _add_outputs(self, tx: Transaction, height: int) -> None:
        txid = tx.txid()
        for index, out in enumerate(tx.outputs):
            key = (txid, index)
            if key in self.utxo:
                raise ConsensusError("transaction overwrites an existing output")
            self.utxo[key] = UTXO(out.value, out.script_pubkey, height, tx.is_coinbase)
