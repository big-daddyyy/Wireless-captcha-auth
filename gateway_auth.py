import os
import time
import uuid
import base64
from flask import Flask, request, jsonify, render_template_string, session
from captcha.image import ImageCaptcha

app = Flask(__name__)
app.secret_key = os.urandom(24)

# In-memory store simulating wireless client MAC/IP session table
AUTHORIZED_CLIENTS = {}
FAILED_ATTEMPTS = {}
SESSION_TTL_SECONDS = 3600  # 1 hour wireless access lease
MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 300

HTML_PORTAL = """
<!DOCTYPE html>
<html>
<head><title>Wireless Security Gateway</title></head>
<body style="font-family: sans-serif; max-width: 450px; margin: 50px auto;">
    <h2>Wireless Access Verification</h2>
    <p>Complete the security challenge to authorize your device on this network.</p>
    {% if error %}<p style="color: red;">{{ error }}</p>{% endif %}
    <img src="data:image/png;base64,{{ captcha_img }}" alt="CAPTCHA Challenge"/><br><br>
    <form method="POST" action="/verify">
        <input type="text" name="captcha_input" placeholder="Enter characters above" required />
        <button type="submit">Authorize Device</button>
    </form>
</body>
</html>
"""

def generate_captcha_challenge() -> str:
    code = uuid.uuid4().hex[:6].upper()
    session["expected_captcha"] = code
    image = ImageCaptcha(width=220, height=80)
    data = image.generate(code)
    return base64.b64encode(data.read()).decode("utf-8")

def is_client_blocked(client_ip: str) -> bool:
    record = FAILED_ATTEMPTS.get(client_ip)
    if not record:
        return False
    count, last_attempt = record
    if (time.time() - last_attempt) >= LOCKOUT_SECONDS:
        del FAILED_ATTEMPTS[client_ip]
        return False
    return count >= MAX_ATTEMPTS

@app.route("/", methods=["GET"])
def captive_portal():
    client_ip = request.remote_addr
    if is_client_blocked(client_ip):
        return jsonify({"status": "blocked", "reason": "Automated brute-force threshold exceeded"}), 429

    expiry = AUTHORIZED_CLIENTS.get(client_ip)
    if expiry and time.time() < expiry:
        return jsonify({
            "status": "authorized",
            "client_ip": client_ip,
            "lease_remaining": int(expiry - time.time())
        })

    captcha_b64 = generate_captcha_challenge()
    return render_template_string(HTML_PORTAL, captcha_img=captcha_b64, error=None)

@app.route("/verify", methods=["POST"])
def verify_client():
    client_ip = request.remote_addr
    if is_client_blocked(client_ip):
        return jsonify({"status": "blocked", "reason": "Too many failed attempts"}), 429

    user_input = request.form.get("captcha_input", "").strip().upper()
    expected = session.pop("expected_captcha", "")

    if user_input and user_input == expected:
        AUTHORIZED_CLIENTS[client_ip] = time.time() + SESSION_TTL_SECONDS
        FAILED_ATTEMPTS.pop(client_ip, None)
        return jsonify({
            "status": "access_granted",
            "client_ip": client_ip,
            "lease_seconds": SESSION_TTL_SECONDS
        }), 200

    count, _ = FAILED_ATTEMPTS.get(client_ip, (0, 0))
    FAILED_ATTEMPTS[client_ip] = (count + 1, time.time())
    captcha_b64 = generate_captcha_challenge()
    return render_template_string(
        HTML_PORTAL,
        captcha_img=captcha_b64,
        error="Invalid CAPTCHA. Bot mitigation active."
    ), 403

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
