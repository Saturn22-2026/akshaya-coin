"""The 2009 script machine, enough to run the standard pay-to-pubkey and pay-to-pubkey-hash programs."""

from __future__ import annotations

from .crypto import ecdsa_verify, hash160
from .tx import Transaction, signature_hash

OP_DUP = 0x76
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_HASH160 = 0xA9
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CODESEPARATOR = 0xAB


def push_data(data: bytes) -> bytes:
    n = len(data)
    if n < 76:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([0x4C, n]) + data
    if n <= 0xFFFF:
        return bytes([0x4D]) + n.to_bytes(2, "little") + data
    return bytes([0x4E]) + n.to_bytes(4, "little") + data


def p2pkh_script(pubkey_hash: bytes) -> bytes:
    if len(pubkey_hash) != 20:
        raise ValueError("pubkey hash must be 20 bytes")
    return bytes([OP_DUP, OP_HASH160, 20]) + pubkey_hash + bytes([OP_EQUALVERIFY, OP_CHECKSIG])


def p2pk_script(pubkey: bytes) -> bytes:
    return push_data(pubkey) + bytes([OP_CHECKSIG])


def _cast_bool(item: bytes) -> bool:
    for i, byte in enumerate(item):
        if byte != 0:
            if i == len(item) - 1 and byte == 0x80:
                return False
            return True
    return False


def _parse_op(script: bytes, i: int) -> tuple[int, bytes, int]:
    op = script[i]
    i += 1
    if op == 0:
        return op, b"", i
    if op <= 75:
        return op, script[i : i + op], i + op
    if op == 76:
        size = script[i]
        i += 1
        return op, script[i : i + size], i + size
    if op == 77:
        size = int.from_bytes(script[i : i + 2], "little")
        i += 2
        return op, script[i : i + size], i + size
    if op == 78:
        size = int.from_bytes(script[i : i + 4], "little")
        i += 4
        return op, script[i : i + size], i + size
    return op, b"", i


def _find_and_delete(script: bytes, signature: bytes) -> bytes:
    needle = push_data(signature)
    out = bytearray()
    i = 0
    while i < len(script):
        if script.startswith(needle, i):
            i += len(needle)
            continue
        out.append(script[i])
        i += 1
    return bytes(out)


def verify_script(script_sig: bytes, script_pubkey: bytes, tx: Transaction, input_index: int) -> bool:
    """Run scriptSig, then scriptPubKey, on one stack. Succeed if the top is true."""
    stack: list[bytes] = []
    try:
        _eval(script_sig, stack, tx, input_index, script_pubkey)
        _eval(script_pubkey, stack, tx, input_index, script_pubkey)
    except (IndexError, ValueError):
        return False
    return bool(stack) and _cast_bool(stack[-1])


def _eval(script: bytes, stack: list[bytes], tx: Transaction, input_index: int, script_code: bytes) -> None:
    i = 0
    while i < len(script):
        op, data, i = _parse_op(script, i)
        if op <= 78:
            stack.append(data)
        elif op == OP_DUP:
            stack.append(stack[-1])
        elif op == OP_HASH160:
            stack.append(hash160(stack.pop()))
        elif op == OP_EQUAL:
            a, b = stack.pop(), stack.pop()
            stack.append(b"\x01" if a == b else b"")
        elif op == OP_EQUALVERIFY:
            a, b = stack.pop(), stack.pop()
            if a != b:
                raise ValueError("EQUALVERIFY failed")
        elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
            pubkey = stack.pop()
            signature = stack.pop()
            ok = _check_sig(signature, pubkey, script_code, tx, input_index)
            if op == OP_CHECKSIGVERIFY:
                if not ok:
                    raise ValueError("CHECKSIGVERIFY failed")
            else:
                stack.append(b"\x01" if ok else b"")
        elif op == OP_CODESEPARATOR:
            continue
        else:
            raise ValueError(f"opcode {op:#x} is not part of this recreation")


def _check_sig(signature: bytes, pubkey: bytes, script_code: bytes, tx: Transaction, input_index: int) -> bool:
    if not signature:
        return False
    if len(pubkey) == 1952 and len(signature) == 3309:
        from dilithium_py.ml_dsa import ML_DSA_65

        digest = signature_hash(tx, input_index, script_code, 1)
        return ML_DSA_65.verify(pubkey, digest, signature, ctx=b"Akshaya-ML-DSA-65-spend")
    if len(pubkey) == 2592 and len(signature) == 4627:
        from dilithium_py.ml_dsa import ML_DSA_87

        digest = signature_hash(tx, input_index, script_code, 1)
        return ML_DSA_87.verify(pubkey, digest, signature, ctx=b"Akshaya-ML-DSA-87-spend")
    hash_type = signature[-1]
    der = signature[:-1]
    cleaned = _find_and_delete(script_code, signature)
    digest = signature_hash(tx, input_index, cleaned, hash_type)
    return ecdsa_verify(pubkey, digest, der)
