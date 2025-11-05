# verify_client.py
import requests, base64, hmac, hashlib

USER_ID = "user123"
BASE_URL = "http://127.0.0.1:5050"

# Step 1: Get challenge
print("[1] Requesting challenge from server...")
resp = requests.get(f"{BASE_URL}/challenge", params={"user_id": USER_ID})
if resp.status_code != 200:
    print("❌ Challenge failed:", resp.text)
    exit(1)
challenge_b64 = resp.json()["challenge_b64"]
challenge = base64.b64decode(challenge_b64)
print("   ↳ Challenge:", challenge_b64)

# Step 2: Ask user for key (to simulate user possession)
key_b64 = input("\n🔑 Paste your derived key (Base64): ").strip()
DERIVED_KEY = base64.b64decode(key_b64)

# Step 3: Compute HMAC
mac = hmac.new(DERIVED_KEY, challenge, hashlib.sha256).digest()
mac_b64 = base64.b64encode(mac).decode()
print("   ↳ Computed MAC:", mac_b64)

# Step 4: Verify
print("\n[2] Sending MAC for verification...")
resp = requests.post(f"{BASE_URL}/verify", json={
    "user_id": USER_ID,
    "mac_b64": mac_b64
})
print("   ↳ Server response:", resp.json())