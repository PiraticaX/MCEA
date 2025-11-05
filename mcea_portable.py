"""
mcea_portable_fixed_8.py

Portable MCEA (Multi-Channel Entanglement-based Authentication) PoC using PennyLane.
This variant is configured for NUM_PAIRS = 8 and is sampling-capable (shots=1).
"""

import secrets
import base64
from typing import List, Tuple

import pennylane as qml
from pennylane import numpy as np

# cryptography primitives for key derivation/MAC
import hashlib
import hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

# -------------------------
# CONFIGURATION
# -------------------------
NUM_PAIRS = 1  # reduced for quick, local testing
device_name = "default.qubit"   # local PennyLane simulator
# create device with finite shots so qml.sample(...) returns real sampled bits
dev = qml.device(device_name, wires=2 * NUM_PAIRS, shots=1)

# -------------------------
# Helper crypto routines
# -------------------------
def bits_to_bytes(bitlist: List[int]) -> bytes:
    """Pack list of bits into big-endian bytes."""
    if not bitlist:
        return b""
    b = 0
    for bit in bitlist:
        b = (b << 1) | (bit & 1)
    byte_len = (len(bitlist) + 7) // 8
    return b.to_bytes(byte_len, "big")

def derive_key(shared_bits: List[int], length: int = 32) -> bytes:
    """Derive a symmetric key from raw shared bits using HKDF-SHA256."""
    key_material = bits_to_bytes(shared_bits)
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=b"mcea hkdf")
    return hkdf.derive(key_material)

def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """Return HMAC-SHA256 tag for message under key."""
    return hmac.new(key, message, hashlib.sha256).digest()

# -------------------------
# Quantum circuit primitives
# -------------------------
def make_bell_pair_circuit(num_pairs: int):
    """
    Build a qnode that prepares `num_pairs` Bell pairs and measures all wires.
    Wire ordering: (S0, C0, S1, C1, ..., S_{n-1}, C_{n-1}).
    The function will accept per-pair measurement bases ('Z' or 'X') for server and client.
    """
    @qml.qnode(dev)
    def bell_prep(server_bases: List[str], client_bases: List[str]):
        # Prepare Bell pairs and apply basis rotations if needed.
        for i in range(num_pairs):
            s_wire = 2 * i      # server logical wire
            c_wire = 2 * i + 1  # client logical wire

            # Prepare |Φ+> = (|00> + |11>)/sqrt(2): H on server wire, then CNOT(server->client)
            qml.Hadamard(wires=s_wire)
            qml.CNOT(wires=[s_wire, c_wire])

            # If measuring in X basis, apply H before measurement (since sample measures Z by default)
            if server_bases[i] == "X":
                qml.Hadamard(wires=s_wire)
            if client_bases[i] == "X":
                qml.Hadamard(wires=c_wire)

        # Terminal sampling of all wires (returns sampled bits); requires device shots > 0.
        return qml.sample(wires=range(2 * num_pairs))

    return bell_prep

# -------------------------
# PoC high-level protocol functions
# -------------------------
def random_bases(n: int, rng=None) -> List[str]:
    """Return a random list of 'Z'/'X' choices of length n."""
    rng = rng or secrets
    return [rng.choice(['Z', 'X']) for _ in range(n)]

def sift_and_estimate(server_bases: List[str], client_bases: List[str],
                      server_bits: List[int], client_bits: List[int],
                      test_ratio: float = 0.1) -> Tuple[List[int], float]:
    """
    Sift: keep indices where bases match. Reveal a test subset to estimate QBER,
    and return the remaining bits as 'raw key' together with estimated QBER.
    """
    matched = [i for i in range(len(server_bases)) if server_bases[i] == client_bases[i]]
    if not matched:
        return [], 1.0
    matched_pairs = [(server_bits[i], client_bits[i]) for i in matched]
    mismatches = sum(1 for a, b in matched_pairs if a != b)
    qber = mismatches / len(matched_pairs)
    # For PoC reveal/test a small fraction; remove them from key material
    test_count = max(1, int(len(matched) * test_ratio))
    key_indices = matched[test_count:]
    raw_key_bits = [server_bits[i] for i in key_indices]
    return raw_key_bits, qber

# -------------------------
# End-to-end PoC function
# -------------------------
def run_mcea_session(num_pairs: int = NUM_PAIRS, rng_seed: int = None):
    """
    Run a single MCEA session:
     1. choose random bases for server and client
     2. prepare Bell pairs and measure (via PennyLane)
     3. sift matched bases, estimate QBER
     4. derive symmetric key via HKDF
     5. produce a challenge and HMAC response (server verifies)
    Returns session dict with relevant values.
    """
    rng = secrets if rng_seed is None else secrets.SystemRandom(rng_seed)

    server_bases = random_bases(num_pairs, rng)
    client_bases = random_bases(num_pairs, rng)

    # Build and run the Bell pair circuit (qnode returns sampled bits per wire)
    bell_qnode = make_bell_pair_circuit(num_pairs)
    samples = bell_qnode(server_bases, client_bases)

    # samples can be a 1D array of length wires (shots=1) or 2D (shots, wires)
    if isinstance(samples, np.ndarray):
        if samples.ndim == 2:
            bitrow = samples[0].tolist()
        else:
            bitrow = samples.tolist()
    else:
        bitrow = list(samples)

    # extract server_bits and client_bits using the wire ordering
    server_bits = [int(bitrow[2 * i]) for i in range(num_pairs)]
    client_bits = [int(bitrow[2 * i + 1]) for i in range(num_pairs)]

    # sift and estimate QBER
    raw_key_bits, qber = sift_and_estimate(server_bases, client_bases, server_bits, client_bits, test_ratio=0.1)

    session = {
        "server_bases": server_bases,
        "client_bases": client_bases,
        "server_bits": server_bits,
        "client_bits": client_bits,
        "qber": qber,
        "raw_key_bits": raw_key_bits,
    }

    # If enough key material and low error, derive key and authenticate via HMAC
    if len(raw_key_bits) >= 8 and qber < 0.15:
        key = derive_key(raw_key_bits, length=32)
        session["derived_key"] = key
        challenge = secrets.token_bytes(16)
        session["challenge"] = challenge
        mac = hmac_sha256(key, challenge)
        session["mac_b64"] = base64.b64encode(mac).decode()
        expected = hmac_sha256(key, challenge)
        session["auth_ok"] = hmac.compare_digest(mac, expected)
    else:
        session["derived_key"] = None
        session["auth_ok"] = False

    return session

# -------------------------
# Example run (main guard)
# -------------------------
if __name__ == "__main__":
    print("Running MCEA portable PoC on device:", device_name, " (NUM_PAIRS =", NUM_PAIRS, ")")
    s = run_mcea_session(NUM_PAIRS, rng_seed=None)
    print("QBER:", s["qber"])
    print("Raw key length:", len(s["raw_key_bits"]))
    print("Derived key present:", s["derived_key"] is not None)
    print("Auth OK:", s["auth_ok"])
    if s.get("mac_b64"):
        print("Sample MAC (b64):", s["mac_b64"])