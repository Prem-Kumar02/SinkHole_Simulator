import requests
import time

url = "http://localhost:5000/sinkhole"

# Different fake attack payloads
attacks = [
    {"attack": "SQL Injection", "payload": "' OR '1'='1"},
    {"attack": "Cross-Site Scripting (XSS)", "payload": "<script>alert('Hacked')</script>"},
    {"attack": "Brute Force Login", "payload": "username=admin&password=123456"},
    {"attack": "Malware Upload", "payload": "malware.exe"},
    {"attack": "DDoS Attempt", "payload": "大量请求 flood"},
]

for attack in attacks:
    try:
        response = requests.post(url, json=attack)
        print(f"✅ Sent {attack['attack']}")
        print("   Server response:", response.json())
    except Exception as e:
        print("❌ Error sending attack:", e)
    time.sleep(1)  # Small delay so logs look natural
