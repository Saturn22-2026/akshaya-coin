import hashlib
import struct
import unittest

from bitcoin0.block import (
    GENESIS_HASH,
    GENESIS_MERKLE,
    Block,
    satoshi_genesis_block,
    satoshi_genesis_transaction,
)
from bitcoin0.chain import (
    COINBASE_MATURITY,
    SUBSIDY_HALVING,
    TARGET_TIMESPAN,
    Chain,
    ChainParams,
    ConsensusError,
    StoredBlock,
    supply_subsidy,
)
from bitcoin0.crypto import bits_to_target, ecdsa_sign, ecdsa_verify, hash160, privkey_to_pubkey, sha256d, target_to_bits
from bitcoin0.tx import COIN, TxIn, TxOut, Transaction, coinbase_transaction
from bitcoin0.wallet import Key

GENESIS_TX = (
    "01000000010000000000000000000000000000000000000000000000000000000000000000"
    "ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368"
    "616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f75742066"
    "6f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a671"
    "30b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c38"
    "4df7ba0b8d578a4c702b6bf11d5fac00000000"
)


class BitcoinCoreTest(unittest.TestCase):
    def test_ripemd160_is_available(self):
        self.assertEqual(len(hash160(b"")), 20)

    def test_satoshi_genesis_block(self):
        genesis = satoshi_genesis_block()
        self.assertEqual(satoshi_genesis_transaction().serialize().hex(), GENESIS_TX)
        self.assertEqual(genesis.merkle()[::-1].hex(), GENESIS_MERKLE)
        self.assertEqual(genesis.hash_hex(), GENESIS_HASH)
        self.assertTrue(genesis.proof_valid())
        self.assertEqual(sha256d(genesis.header())[::-1].hex(), GENESIS_HASH)

    def test_signatures_roundtrip(self):
        secret = 1
        pubkey = privkey_to_pubkey(secret)
        message = hashlib.sha256(b"Chancellor on brink of second bailout for banks").digest()
        signature = ecdsa_sign(secret, message)
        self.assertTrue(ecdsa_verify(pubkey, message, signature))
        self.assertFalse(ecdsa_verify(pubkey, hashlib.sha256(b"other").digest(), signature))

    def test_akshaya_halves_every_ten_percent(self):
        total = 8_888_888 * COIN
        initial = 4 * COIN
        era = total // 10
        self.assertEqual(era, 888_888 * COIN + 8 * COIN // 10)
        self.assertEqual(supply_subsidy(0, total, initial, 10), 4 * COIN)
        self.assertEqual(supply_subsidy(era - 80_000_000, total, initial, 10), 80_000_000)
        self.assertEqual(supply_subsidy(era, total, initial, 10), 2 * COIN)
        self.assertEqual(supply_subsidy(2 * era, total, initial, 10), 1 * COIN)
        self.assertEqual(supply_subsidy(total - 1, total, initial, 10), 1)
        self.assertEqual(supply_subsidy(total, total, initial, 10), 0)
        reserve_script = b"\x51"
        reserved = Chain(
            ChainParams(
                0x207FFFFF,
                initial_subsidy=initial,
                max_supply=total,
                era_percent=10,
                reserve_amount=800_000 * COIN,
                reserve_script=reserve_script,
            )
        )
        cap = 8_088_888 * COIN
        self.assertEqual(reserved.block_subsidy(0, cap - 1), 1)
        self.assertEqual(reserved.block_subsidy(0, cap), 800_000 * COIN)
        self.assertEqual(reserved.block_subsidy(0, total), 0)
        slot = 1_800_000_000
        reserved.mine_to(reserve_script, timestamp=slot, now=slot)
        reserved.blocks[reserved.tip].issued = cap
        with self.assertRaises(ConsensusError):
            reserved.mine_to(b"\x52", timestamp=slot + 12, now=slot + 12)
        reserved.mine_to(reserve_script, timestamp=slot + 12, now=slot + 12)
        self.assertEqual(reserved.issued_through(reserved.tip), total)
        self.assertEqual(reserved.balance(reserve_script)[1], 4 * COIN + 800_000 * COIN)

        when = 1_700_000_000
        chain = Chain(
            ChainParams(
                0x207FFFFF,
                initial_subsidy=initial,
                max_supply=total,
                era_percent=10,
                target_spacing=12,
                min_spacing=12,
            )
        )
        miner = Key.generate()
        chain.mine_to(miner.p2pkh_script(), timestamp=when, now=when)
        self.assertEqual(chain.issued_through(chain.tip), 4 * COIN)
        _, immature = chain.balance(miner.p2pkh_script())
        self.assertEqual(immature, 4 * COIN)
        chain.mine_to(miner.p2pkh_script(), timestamp=when + 12, now=when + 12)
        with self.assertRaises(ConsensusError):
            chain.mine_to(miner.p2pkh_script(), timestamp=when + 23, now=when + 23)

    def test_hundred_btc_block(self):
        when = 1_700_000_000
        chain = Chain(ChainParams(0x207FFFFF, initial_subsidy=100 * COIN))
        miner = Key.generate()
        chain.mine_to(miner.p2pkh_script(), timestamp=when, now=when)
        spendable, immature = chain.balance(miner.p2pkh_script())
        self.assertEqual(spendable, 0)
        self.assertEqual(immature, 100 * COIN)
        self.assertEqual(chain.subsidy(0), 100 * COIN)
        self.assertEqual(chain.subsidy(SUBSIDY_HALVING), 50 * COIN)

    def test_subsidy_halving(self):
        chain = Chain()
        self.assertEqual(chain.subsidy(0), 50 * COIN)
        self.assertEqual(chain.subsidy(SUBSIDY_HALVING - 1), 50 * COIN)
        self.assertEqual(chain.subsidy(SUBSIDY_HALVING), 25 * COIN)
        self.assertEqual(chain.subsidy(SUBSIDY_HALVING * 2), int(12.5 * COIN))

    def test_mine_mature_and_spend(self):
        when = 1_700_000_000
        miner = Key.generate()
        receiver = Key.generate()
        chain = Chain()
        chain.mine_to(miner.p2pkh_script(), timestamp=when, now=when)
        for i in range(1, COINBASE_MATURITY):
            chain.mine_to(miner.p2pkh_script(), timestamp=when + i, now=when + i)
        self.assertEqual(chain.height, COINBASE_MATURITY - 1)
        spendable, immature = chain.balance(miner.p2pkh_script())
        self.assertEqual(spendable, 50 * COIN)
        self.assertEqual(immature, 50 * COIN * (COINBASE_MATURITY - 1))

        with self.assertRaises(ConsensusError):
            chain.create_payment(miner, receiver.p2pkh_script(), spendable + 1)

        payment = chain.create_payment(miner, receiver.p2pkh_script(), 10 * COIN)
        chain.mine_to(
            miner.p2pkh_script(),
            txs=[payment],
            timestamp=when + COINBASE_MATURITY,
            now=when + COINBASE_MATURITY,
        )
        got, _ = chain.balance(receiver.p2pkh_script())
        self.assertEqual(got, 10 * COIN)
        change, _ = chain.balance(miner.p2pkh_script())
        self.assertGreaterEqual(change, 40 * COIN)

    def test_immature_coinbase_is_rejected(self):
        when = 1_700_000_000
        miner = Key.generate()
        chain = Chain()
        chain.mine_to(miner.p2pkh_script(), timestamp=when, now=when)
        with self.assertRaises(ConsensusError):
            chain.create_payment(miner, miner.p2pkh_script(), COIN)

    def test_overspend_and_bad_signature_do_not_move_the_tip(self):
        when = 1_700_000_000
        miner = Key.generate()
        chain = Chain()
        chain.mine_to(miner.p2pkh_script(), timestamp=when, now=when)
        for i in range(1, COINBASE_MATURITY):
            chain.mine_to(miner.p2pkh_script(), timestamp=when + i, now=when + i)
        tip = chain.tip
        payment = chain.create_payment(miner, miner.p2pkh_script(), 10 * COIN)
        payment.outputs[0].value = 1000 * COIN
        if len(payment.outputs) > 1:
            del payment.outputs[1]
        miner.sign(payment, 0, miner.p2pkh_script())
        with self.assertRaises(ConsensusError):
            chain.mine_to(miner.p2pkh_script(), txs=[payment], timestamp=when + 1000, now=when + 1000)
        self.assertEqual(chain.tip, tip)

        payment = chain.create_payment(miner, miner.p2pkh_script(), 10 * COIN)
        payment.inputs[0].script_sig = payment.inputs[0].script_sig[:-1] + bytes(
            [payment.inputs[0].script_sig[-1] ^ 0xFF]
        )
        with self.assertRaises(ConsensusError):
            chain.mine_to(miner.p2pkh_script(), txs=[payment], timestamp=when + 1000, now=when + 1000)
        self.assertEqual(chain.tip, tip)

    def test_bad_proof_is_rejected(self):
        when = 1_700_000_000
        chain = Chain()
        good = chain.mine_to(b"\x51", timestamp=when, now=when)
        for nonce in range(1000):
            bad = Block(good.transactions, good.hash(), good.timestamp + 1, good.bits, nonce)
            if bad.proof_valid():
                continue
            with self.assertRaises(ConsensusError) as caught:
                chain.add(bad, now=when + 1)
            self.assertIn("proof of work", str(caught.exception))
            self.assertEqual(chain.tip, good.hash())
            return
        self.fail("expected to find a nonce that fails proof of work")

    def test_heavier_branch_becomes_tip(self):
        when = 1_700_000_000
        script = b"\x51"
        chain = Chain()
        genesis = chain.mine_to(script, timestamp=when, now=when)
        chain.mine_to(script, timestamp=when + 1, now=when + 1)
        self.assertEqual(chain.height, 1)
        side = chain.mine_to(script, timestamp=when + 10, now=when + 10, parent=genesis.hash())
        self.assertEqual(chain.height, 1)
        winner = chain.mine_to(script, timestamp=when + 11, now=when + 11, parent=side.hash())
        self.assertEqual(chain.tip, winner.hash())
        self.assertEqual(chain.height, 2)

    def test_fast_blocks_raise_difficulty(self):
        chain = Chain()
        prev = None
        bits = 0x207FFFFF
        start = 1_000_000
        last = None
        for height in range(2016):
            tx = coinbase_transaction(struct.pack("<I", height) + b"\x00", 50 * COIN, b"\x51")
            parent = b"\x00" * 32 if prev is None else prev
            block = Block([tx], parent, start + height, bits, nonce=height)
            block_hash = block.hash()
            chain.blocks[block_hash] = StoredBlock(block, block_hash, height, 0, prev)
            prev = block_hash
            last = block_hash
        new_bits = chain.expected_bits(last)
        actual = max(TARGET_TIMESPAN // 4, min(TARGET_TIMESPAN * 4, 2015))
        expected = target_to_bits(bits_to_target(bits) * actual // TARGET_TIMESPAN)
        self.assertEqual(new_bits, expected)
        self.assertLess(bits_to_target(new_bits), bits_to_target(bits))

    def test_locktime(self):
        tx = Transaction([TxIn(b"\x11" * 32, 0, sequence=1)], [TxOut(1, b"\x51")], locktime=50)
        from bitcoin0.chain import _is_final

        self.assertFalse(_is_final(tx, 50, 0))
        self.assertTrue(_is_final(tx, 51, 0))
        tx.inputs[0].sequence = 0xFFFFFFFF
        self.assertTrue(_is_final(tx, 1, 0))


class NetworkTests(unittest.TestCase):
    def test_follower_downloads_the_signed_chain(self):
        import socket
        import tempfile
        import threading
        from pathlib import Path

        import akshaya_net
        from bitcoin0.block import parse_block

        source = Path(__file__).resolve().parent / "akshaya-data"
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        ready = threading.Event()

        def serve_one():
            listener = socket.socket()
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", port))
            listener.listen(1)
            ready.set()
            conn, addr = listener.accept()
            try:
                akshaya_net._serve_peer(conn, addr, source)
            finally:
                listener.close()

        thread = threading.Thread(target=serve_one)
        thread.start()
        self.assertTrue(ready.wait(5))
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            akshaya_net.follow("127.0.0.1", port, dest)
            got = sorted(dest.glob("*.blk"))
            self.assertEqual(len(got), 2)
            expected = parse_block((source / "00000001.blk").read_bytes()).hash_hex()
            self.assertEqual(parse_block(got[-1].read_bytes()).hash_hex(), expected)
        thread.join(10)
        self.assertFalse(thread.is_alive())

    def test_mature_payment_is_accepted(self):
        from bitcoin0.chain import Chain

        chain = Chain()
        payer = Key.generate()
        payee = Key.generate()
        when = 1_700_000_000
        for step in range(100):
            chain.mine_to(payer.p2pkh_script(), timestamp=when + step * 600, now=when + step * 600)
        tx = chain.create_payment(payer, payee.p2pkh_script(), COIN)
        checked, end = __import__("bitcoin0.tx", fromlist=["parse_transaction"]).parse_transaction(tx.serialize(), 0)
        self.assertEqual(end, len(tx.serialize()))
        chain._fees([checked], chain.height + 1, chain.tip, when + 100 * 600)
        young = Chain()
        young.mine_to(payer.p2pkh_script(), timestamp=when, now=when)
        with self.assertRaises(ConsensusError):
            young.create_payment(payer, payee.p2pkh_script(), COIN)

    def test_node_rejects_a_bad_payment(self):
        import socket
        import threading
        from pathlib import Path

        import akshaya_net

        source = Path(__file__).resolve().parent / "akshaya-data"
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        ready = threading.Event()

        def serve_one():
            listener = socket.socket()
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", port))
            listener.listen(1)
            ready.set()
            conn, addr = listener.accept()
            try:
                akshaya_net._serve_peer(conn, addr, source)
            finally:
                listener.close()

        thread = threading.Thread(target=serve_one)
        thread.start()
        self.assertTrue(ready.wait(5))
        with self.assertRaises(RuntimeError):
            akshaya_net.submit_payment("127.0.0.1", port, b"\x00")
        thread.join(20)
        self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()
