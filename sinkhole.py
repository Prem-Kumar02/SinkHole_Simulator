# sinkhole.py
from flask import Flask, request, render_template, jsonify
from flask_socketio import SocketIO, emit
import datetime, os, threading, subprocess, time

app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret!'
socketio = SocketIO(app, async_mode='threading') 

# simple in-memory store for demo (persist to DB for scaling)
captured_data = []

# mitigation config (tweak these for demo)
THRESHOLD = 5            # number of hits
WINDOW_SECONDS = 30      # time window to count hits
BLOCK_COMMAND = "ufw"    # or "iptables" — change below if you prefer iptables
AUTO_BLOCK_ENABLED = False  # default Off — set True only on lab VM

# track per-IP timestamps for thresholding
ip_times = {}
blocked_ips = set()
blocked_file = "/app/data/blocked_ips.txt"
os.makedirs("/app/data", exist_ok=True)

def save_blocked(ip):
    blocked_ips.add(ip)
    with open(blocked_file, "a") as f:
        f.write(f"{ip}\n")

def attempt_block_ip(ip):
    """
    Attempt to block the IP at OS level.
    Requires sudo privileges. Use with caution.
    """
    if not AUTO_BLOCK_ENABLED:
        # just save to file for demo/no-priv mode
        save_blocked(ip)
        return True, "Saved to blocked_ips.txt (AUTO_BLOCK disabled)"
    try:
        # using ufw example (Ubuntu)
        cmd = ["sudo", "ufw", "deny", "from", ip]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            save_blocked(ip)
            return True, r.stdout.strip()
        else:
            return False, r.stderr.strip() or r.stdout.strip()
    except Exception as e:
        return False, str(e)

def register_request(ip):
    now = time.time()
    times = ip_times.get(ip, [])
    # add new timestamp and remove old ones
    times = [t for t in times if now - t <= WINDOW_SECONDS]
    times.append(now)
    ip_times[ip] = times
    return len(times)

@app.route('/')
def index():
    return render_template("index.html", logs=captured_data)

@app.route('/sinkhole', methods=['POST', 'GET'])
def sinkhole():
    payload = None
    try:
        payload = request.get_json(force=True, silent=True)
    except Exception:
        payload = None
    entry = {
        "time": datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
        "ip": request.remote_addr,
        "payload": payload or {"attack": "Unknown", "payload": "-"},
    }
    captured_data.append(entry)

    # mitigation: check threshold
    count = register_request(entry["ip"])
    blocked_message = None
    if count >= THRESHOLD and entry["ip"] not in blocked_ips:
        ok, msg = attempt_block_ip(entry["ip"])
        blocked_message = {"ip": entry["ip"], "ok": ok, "msg": msg}
    # emit to all browsers
    socketio.emit('new_event', {"entry": entry, "blocked": blocked_message}, broadcast=True)
    return jsonify({"status": "captured", "blocked": blocked_message}), 200

@app.route('/blocked')
def list_blocked():
    # show blocked list from file
    ips = []
    if os.path.exists(blocked_file):
        with open(blocked_file) as f:
            ips = [l.strip() for l in f if l.strip()]
    return jsonify({"blocked": ips})

if __name__ == '__main__':
    # Run with SocketIO (eventlet recommended)
    socketio.run(app, host='0.0.0.0', port=5000)
