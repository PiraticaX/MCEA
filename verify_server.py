# verify_server.py
from flask import Flask, request, jsonify
import secrets, hmac, hashlib, base64

app = Flask(__name__)

ACTIVE_SESSIONS = {}

@app.route("/init", methods=["POST"])
def init():
    data = request.json
    user_id = data["user_id"]
    key_b64 = data["derived_key_b64"]
    ACTIVE_SESSIONS[user_id] = base64.b64decode(key_b64)
    return jsonify({"status": "session initialized", "user_id": user_id})

@app.route("/challenge", methods=["GET"])
def challenge():
    user_id = request.args.get("user_id")
    if user_id not in ACTIVE_SESSIONS:
        return jsonify({"error": "unknown user"}), 404
    challenge = secrets.token_bytes(16)
    ACTIVE_SESSIONS[user_id + "_challenge"] = challenge
    return jsonify({"challenge_b64": base64.b64encode(challenge).decode()})

@app.route("/verify", methods=["POST"])
def verify():
    data = request.json
    user_id = data["user_id"]
    mac_b64 = data["mac_b64"]

    if user_id not in ACTIVE_SESSIONS:
        return jsonify({"verified": False, "error": "unknown user"}), 404

    key = ACTIVE_SESSIONS[user_id]
    challenge = ACTIVE_SESSIONS.get(user_id + "_challenge")
    if not challenge:
        return jsonify({"verified": False, "error": "no challenge"}), 400

    expected = hmac.new(key, challenge, hashlib.sha256).digest()
    verified = hmac.compare_digest(expected, base64.b64decode(mac_b64))
    return jsonify({"verified": verified})

if __name__ == "__main__":
    print("✅ MCEA Verification Server running on http://127.0.0.1:5050")
    app.run(port=5050)