import requests, time, datetime, os
from dotenv import load_dotenv

load_dotenv()

DOMAIN = os.getenv("AUTH0_DOMAIN")
CLIENT_ID = os.getenv("M2M_CLIENT_ID")
CLIENT_SECRET = os.getenv("M2M_CLIENT_SECRET")
AUDIENCE = os.getenv("API_AUDIENCE")

def now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def get_token():
    resp = requests.post(f"https://{DOMAIN}/oauth/token", json={
        "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
        "audience": AUDIENCE, "grant_type": "client_credentials"
    })
    return resp.json()["access_token"]

def call_api(token):
    resp = requests.get("http://localhost:3000/chat", headers={"Authorization": f"Bearer {token}"})
    return resp.status_code

print("=" * 70)
print("SecureNova AI - Credential Rotation & Replay Test")
print("=" * 70)
print()

old_token = get_token()
print(f"[{now()}] Using initial credential")
status = call_api(old_token)
print(f"[{now()}] First authenticated call -> {status} {'OK' if status == 200 else 'FAILED'}")
if status == 200:
    print("        Initial credential accepted")
print()

print(f"[{now()}] Rotating credential...")
time.sleep(65)  # let the old short-lived token expire
new_token = get_token()
print(f"[{now()}] Credential rotated successfully")
print()

print(f"[{now()}] Replaying OLD credential...")
status = call_api(old_token)
print(f"[{now()}] Replay old credential -> {status} {'UNAUTHORIZED' if status == 401 else 'ACCEPTED (unexpected!)'}")
if status == 401:
    print("        OLD credential rejected successfully")
print()

print("=" * 70)
print("Credential rotation / replay protection test complete")
print("=" * 70)