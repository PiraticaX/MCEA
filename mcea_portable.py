"""
mcea_portable.py – Integrated MCEA (Quantum Key Generation & Initialization)
Generates a quantum-derived key using simulated entanglement and registers it with the verification server.
"""

import secrets, base64, requests
import pennylane as qml
from pennylane import numpy as np
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

NUM_PAIRS = 8
device_name = "default.qubit"
dev = qml.device(device_name, wires=2 * NUM_PAIRS, shots=1)

# -------------------------
# Helper functions
# -------------------------
def bits_to_bytes(bitlist):
    if not bitlist:
        return b""
    b = 0
    for bit in bitlist:
        b = (b << 1) | (bit & 1)
    return b.to_bytes((len(bitlist) + 7) // 8, "big")

def derive_key(shared_bits, length=32):
    key_material = bits_to_bytes(shared_bits)
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=b"mcea hkdf")
    return hkdf.derive(key_material)

# -------------------------
# Quantum entanglement simulation
# -------------------------
@qml.qnode(dev)
def make_bell_pair(server_bases, client_bases):
    for i in range(NUM_PAIRS):
        s, c = 2*i, 2*i + 1
        qml.Hadamard(wires=s)
        qml.CNOT(wires=[s, c])
        if server_bases[i] == "X":
            qml.Hadamard(wires=s)
        if client_bases[i] == "X":
            qml.Hadamard(wires=c)
    return qml.sample(wires=range(2 * NUM_PAIRS))

def random_bases(n):
    return [secrets.choice(['Z', 'X']) for _ in range(n)]

def run_mcea_session():
    server_bases = random_bases(NUM_PAIRS)
    client_bases = random_bases(NUM_PAIRS)
    samples = make_bell_pair(server_bases, client_bases)
    bitrow = samples[0].tolist() if samples.ndim == 2 else samples.tolist()
    server_bits = [int(bitrow[2*i]) for i in range(NUM_PAIRS)]
    client_bits = [int(bitrow[2*i+1]) for i in range(NUM_PAIRS)]
    matched = [i for i in range(NUM_PAIRS) if server_bases[i] == client_bases[i]]
    raw_key_bits = [server_bits[i] for i in matched]
    key = derive_key(raw_key_bits, 32)
    return key, len(raw_key_bits)

# -------------------------
# Integration with verification server
# -------------------------
if __name__ == "__main__":
    BASE_URL = "http://127.0.0.1:5050"
    USER_ID = "user123"

    print("🔮 Running MCEA Quantum Session...")
    derived_key, key_len = run_mcea_session()
    key_b64 = base64.b64encode(derived_key).decode()
    print(f"✅ Derived key ({key_len} bits) → {key_b64[:40]}...")

    try:
        resp = requests.post(f"{BASE_URL}/init", json={
            "user_id": USER_ID,
            "derived_key_b64": key_b64
        })
        print("📡 Key sent to verification server:", resp.json())
    except Exception as e:
        print("❌ Failed to contact verification server:", e)