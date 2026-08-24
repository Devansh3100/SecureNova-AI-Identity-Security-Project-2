from flask import Flask, request, jsonify
from jose import jwt
import json, urllib.request, os
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

DOMAIN = os.getenv("AUTH0_DOMAIN")
AUDIENCE = os.getenv("API_AUDIENCE")

jwks = json.loads(urllib.request.urlopen(f"https://{DOMAIN}/.well-known/jwks.json").read())

def verify_token(token):
    unverified_header = jwt.get_unverified_header(token)
    rsa_key = {}
    for key in jwks["keys"]:
        if key["kid"] == unverified_header["kid"]:
            rsa_key = {"kty": key["kty"], "kid": key["kid"], "use": key["use"], "n": key["n"], "e": key["e"]}
    return jwt.decode(token, rsa_key, algorithms=["RS256"], audience=AUDIENCE, issuer=f"https://{DOMAIN}/")

@app.route("/chat", methods=["GET"])
def chat():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify({"error": "missing token"}), 401
    token = auth.split(" ")[1]
    try:
        payload = verify_token(token)
        return jsonify({"message": "Chat response OK", "scope": payload.get("scope")}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 401

if __name__ == "__main__":
    app.run(port=3000)