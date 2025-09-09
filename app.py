# ================================================================
#   PYTHON + FLASK + SECURITY DEMO PROJECT
#   ---------------------------------------------------------------
#   This project demonstrates:
#       1. Python concepts → dicts, functions, file handling, modules
#       2. Flask concepts  → routing, requests, sessions, flash, templates
#       3. Security basics → password hashing, encryption, logging
# ================================================================


# ---------------------- Imports ----------------------
# Flask → micro web framework to build web applications
# request → to access form input data
# render_template_string → embed HTML directly in Python
# redirect, url_for → navigation helpers
# session → to track logged-in users
# flash → one-time notification messages to users
from flask import Flask, request, render_template_string, redirect, url_for, session, flash

# werkzeug.security → hashing and verifying passwords (PBKDF2)
from werkzeug.security import generate_password_hash, check_password_hash

# cryptography.fernet → symmetric encryption (AES + HMAC for integrity)
from cryptography.fernet import Fernet, InvalidToken

# Python standard modules
import os, datetime


# ---------------------- Flask App Setup ----------------------
# Every Flask project starts with initializing the app
# secret_key → required for session cookies and flash messages (must be random/secret in real apps)
app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", "super-secret-change-me")


# ---------------------- Persistent Encryption Key ----------------------
# To encrypt/decrypt messages we need a key.
# Fernet key must be the SAME across app restarts, so we store it in a file.
KEYFILE = "fernet.key"

if os.path.exists(KEYFILE):
    fernet_key = open(KEYFILE, "rb").read()     # load key if it exists
else:
    fernet_key = Fernet.generate_key()          # generate new key
    open(KEYFILE, "wb").write(fernet_key)       # save it in file

cipher = Fernet(fernet_key)  # object used for encryption/decryption


# ---------------------- In-Memory Data ----------------------
# Instead of a real DB, we use Python dictionaries for demo
users = {}                # {username: hashed_password}
user_messages = {}        # {username: [encrypted_tokens]}
login_stats = {"success": 0, "failed": 0}  # count login attempts
LOGFILE = "logs.txt"      # basic log file (auditing/security)


# ---------------------- HTML Template ----------------------
# Bootstrap 5 is used for styling. This is a single-page dashboard
# with tabs for Register, Login, Encrypt, Decrypt, Logs, Stats.
template = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Python Security Dashboard</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.1/dist/css/bootstrap.min.css" rel="stylesheet">
<style>
body {background:#f0f2f5;}
.card {border-radius:1rem; box-shadow:0 0 15px rgba(0,0,0,0.1);}
.alert {border-radius:.5rem;}
</style>
</head>
<body>
<div class="container mt-5">
  <div class="card mx-auto p-4" style="max-width:900px;">
    <h2 class="text-center mb-4">🔐 Security Dashboard</h2>

    <!-- Flash messages (temporary notifications) -->
    {% with messages = get_flashed_messages() %}
      {% if messages %}
        {% for msg in messages %}
          <div class="alert alert-info">{{msg}}</div>
        {% endfor %}
      {% endif %}
    {% endwith %}

    <!-- Tabs for navigation -->
    <ul class="nav nav-tabs" id="tabMenu" role="tablist">
      {% for tab in tabs %}
      <li class="nav-item" role="presentation">
        <button class="nav-link {% if loop.first %}active{% endif %}" id="{{tab}}-tab"
                data-bs-toggle="tab" data-bs-target="#{{tab}}" type="button">{{tab.capitalize()}}</button>
      </li>
      {% endfor %}
    </ul>

    <!-- Tab Content -->
    <div class="tab-content p-3">
      {{ body|safe }}
    </div>
  </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.1/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
"""


# ---------------------- Utility Functions ----------------------
def log_event(user, status):
    """
    Writes logs to a file with UTC timestamp.
    Logs are important for security monitoring and auditing.
    """
    with open(LOGFILE, "a") as f:
        f.write(f"{datetime.datetime.utcnow().isoformat()} | {user} | {status}\n")


def build_tabs():
    """
    Dynamically builds HTML for each tab:
      - Register
      - Login
      - Encrypt
      - Decrypt
      - Logs
      - Stats
    Demonstrates Python string handling, conditionals, and loops.
    """

    # Registration form
    reg_form = """<form method='post' action='/register'>
      <div class='mb-3'><label>Username</label><input class='form-control' name='username'></div>
      <div class='mb-3'><label>Password</label><input class='form-control' type='password' name='password'></div>
      <input class='btn btn-primary w-100' type='submit' value='Register'></form>"""

    # Login form
    login_form = """<form method='post' action='/login'>
      <div class='mb-3'><label>Username</label><input class='form-control' name='username'></div>
      <div class='mb-3'><label>Password</label><input class='form-control' type='password' name='password'></div>
      <input class='btn btn-success w-100' type='submit' value='Login'></form>"""

    # Encrypt form (available only if logged in)
    encrypt_form = """<form method='post' action='/encrypt'>
      <div class='mb-3'><label>Message</label><input class='form-control' name='message'></div>
      <input class='btn btn-warning w-100' type='submit' value='Encrypt'></form>"""

    # Decrypt form (available only if logged in)
    decrypt_form = """<form method='post' action='/decrypt'>
      <div class='mb-3'><label>Token</label><input class='form-control' name='token'></div>
      <input class='btn btn-dark w-100' type='submit' value='Decrypt'></form>"""

    # Show last 10 log entries
    try:
        with open(LOGFILE, "r") as f: logs = f.readlines()
    except:
        logs = []
    logs_table = "<table class='table table-striped'><tr><th>Time</th><th>User</th><th>Status</th></tr>"
    for l in logs[-10:]:
        parts = l.strip().split(" | ")
        if len(parts) == 3:
            logs_table += f"<tr><td>{parts[0]}</td><td>{parts[1]}</td><td>{parts[2]}</td></tr>"
    logs_table += "</table>"

    # Stats (success/failed logins + messages per user)
    stats_table = f"<h5>Login Stats</h5><ul><li>Success: {login_stats['success']}</li><li>Failed: {login_stats['failed']}</li></ul>"
    stats_table += "<h5>User Messages</h5><table class='table table-bordered'><tr><th>User</th><th># Messages</th><th>Avg Len</th></tr>"
    for u, msgs in user_messages.items():
        avg = sum(len(cipher.decrypt(t.encode()).decode()) for t in msgs) / len(msgs) if msgs else 0
        stats_table += f"<tr><td>{u}</td><td>{len(msgs)}</td><td>{avg:.1f}</td></tr>"
    stats_table += "</table>"

    return {
        "register": reg_form,
        "login": login_form,
        "encrypt": encrypt_form if session.get("user") else "<p class='text-muted'>Login required.</p>",
        "decrypt": decrypt_form if session.get("user") else "<p class='text-muted'>Login required.</p>",
        "logs": logs_table,
        "stats": stats_table
    }


# ---------------------- Routes ----------------------
@app.route("/")
def dashboard():
    """
    Main dashboard (home page).
    Loads all tabs dynamically → register, login, encrypt, decrypt, logs, stats.
    """
    tabs = ['register','login','encrypt','decrypt','logs','stats']
    body_content = "".join([f"<div class='tab-pane fade {'show active' if i==0 else ''}' id='{t}'>{build_tabs()[t]}</div>" for i,t in enumerate(tabs)])
    return render_template_string(template, body=body_content, tabs=tabs)


@app.route("/register", methods=["POST"])
def register():
    """
    Handles user registration:
      - Takes username & password from form
      - Hashes password (never store plaintext!)
      - Saves in 'users' dictionary
      - Logs the event
    """
    username = request.form["username"].strip()
    password = request.form["password"]
    if not username or not password:
        flash("Both fields required")
    elif username in users:
        flash("Username already exists")
    else:
        users[username] = generate_password_hash(password)
        log_event(username, "registered")
        flash("Registration successful. Please login.")
    return redirect(url_for("dashboard"))


@app.route("/login", methods=["POST"])
def login():
    """
    Handles login:
      - Verifies password using check_password_hash
      - Tracks login stats
      - Stores user in Flask session
    """
    username = request.form["username"].strip()
    password = request.form["password"]
    if username in users and check_password_hash(users[username], password):
        session["user"] = username
        login_stats["success"] += 1
        log_event(username, "login-success")
        flash(f"Welcome, {username}!")
    else:
        login_stats["failed"] += 1
        log_event(username, "login-failed")
        flash("Invalid credentials")
    return redirect(url_for("dashboard"))


@app.route("/encrypt", methods=["POST"])
def encrypt_msg():
    """
    Encrypts a message:
      - Only logged-in users can use this
      - Message converted into ciphertext (token)
      - Token is stored in user_messages
    """
    if "user" not in session:
        flash("Login required")
        return redirect(url_for("dashboard"))
    message = request.form["message"]
    token = cipher.encrypt(message.encode()).decode()
    user_messages.setdefault(session["user"], []).append(token)
    log_event(session["user"], "encrypted")
    flash(f"Encrypted token: {token}")
    return redirect(url_for("dashboard"))


@app.route("/decrypt", methods=["POST"])
def decrypt_msg():
    """
    Decrypts a token:
      - Only logged-in users can use this
      - If token is valid, shows plaintext
      - If token invalid, shows error
    """
    if "user" not in session:
        flash("Login required")
        return redirect(url_for("dashboard"))
    token = request.form["token"]
    try:
        plaintext = cipher.decrypt(token.encode()).decode()
        log_event(session["user"], "decrypted")
        flash(f"Decrypted message: {plaintext}")
    except InvalidToken:
        flash("Invalid token or wrong key!")
    return redirect(url_for("dashboard"))


# ---------------------- Run ----------------------
if __name__ == "__main__":
    # Debug=True → auto reload + error messages in browser (for development only)
    app.run(debug=True)
