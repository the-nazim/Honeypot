from flask import Flask, request, render_template_string
from datetime import datetime
import logging
import os
import json

app = Flask(__name__)
os.makedirs("logs", exist_ok=True)
logging.basicConfig(
    filename="logs/honeypot.log",
    level=logging.INFO,
    format="%(asctime)s %(message)s"
)

TEMPLATE = """
<!doctype html>
<title>Login</title>
<h2>Sign In</h2>
<form method="post">
  <input name="username" placeholder="username"><br>
  <input name="password" placeholder="password" type="password"><br>
  <button type="submit">Login</button>
</form>
"""

def log_attempt(extra=None):
    entry = {
        "time": datetime.utcnow().isoformat() + "Z",
        "ip": request.remote_addr,
        "path": request.path,
        "method": request.method,
        "user_agent": request.headers.get("User-Agent"),
        "headers": dict(request.headers),
        "args": request.args.to_dict(),
        "form": request.form.to_dict(),
    }
    if extra:
        entry.update(extra)
    logging.info(json.dumps(entry))
    # also print to stdout for immediate observation
    print(json.dumps(entry))

@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        log_attempt({"event": "post"})
        # fake failed login to keep attacker interacting
        return render_template_string("<h3>Login failed — try again</h3>" + TEMPLATE), 401
    log_attempt({"event": "get"})
    return render_template_string(TEMPLATE)

@app.route("/health")
def health():
    return "OK"

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
