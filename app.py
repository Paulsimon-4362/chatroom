from flask import Flask, render_template, request, redirect
from flask_socketio import SocketIO, emit, disconnect
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from PIL import Image
from datetime import datetime
import sqlite3
import os
import re
import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

# -------- APP CONFIG --------

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # Limit upload size to 10MB
app.config["UPLOAD_FOLDER"] = "static/uploads"
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}

# Cloudflare TURN credentials stay on the server. When these variables are not
# set, the app uses Cloudflare's free STUN service for best-effort direct calls.
CLOUDFLARE_TURN_KEY_ID = os.environ.get("CLOUDFLARE_TURN_KEY_ID")
CLOUDFLARE_TURN_API_TOKEN = os.environ.get("CLOUDFLARE_TURN_API_TOKEN")

socketio = SocketIO(app, async_mode="threading")

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

limiter = Limiter(get_remote_address, app=app, default_limits=[])
csrf = CSRFProtect(app)

users = {}          # sid -> {"username": ...}
voice_users = {}    # sid -> username (users currently in the voice room)

# -------- DATABASE --------

def get_db():
    return sqlite3.connect("database.db")

def init_db():
    db = get_db()
    try:
        db.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,
            background TEXT
        )""")
        db.commit()
    finally:
        db.close()

def migrate_db():
    db = get_db()
    try:
        db.execute("ALTER TABLE users ADD COLUMN settings TEXT")
        db.commit()
    except sqlite3.OperationalError:
        pass  # column already exists, safe to ignore
    finally:
        db.close()

def ensure_username_index():
    db = get_db()
    try:
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_nocase "
                   "ON users(username COLLATE NOCASE)")
        db.commit()
    except sqlite3.DatabaseError:
        pass  # existing accounts differ only by case; the register route still checks
    finally:
        db.close()

init_db()
migrate_db()
ensure_username_index()

# -------- LOGIN SYSTEM --------

class User(UserMixin):
    def __init__(self, id, username):
        self.id = id
        self.username = username

@login_manager.user_loader
def load_user(user_id):
    db = get_db()
    try:
        user = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    finally:
        db.close()
    if user:
        return User(user[0], user[1])
    return None

# -------- FILE UPLOAD HELPERS --------

def allowed_file(filename):
    return "." in filename and \
           filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def get_ice_servers():
    """Return public WebRTC servers without ever exposing the TURN key."""
    fallback = {"iceServers": [{"urls": ["stun:stun.cloudflare.com:3478"]}]}
    if not CLOUDFLARE_TURN_KEY_ID or not CLOUDFLARE_TURN_API_TOKEN:
        return fallback

    url = (
        "https://rtc.live.cloudflare.com/v1/turn/keys/"
        f"{CLOUDFLARE_TURN_KEY_ID}/credentials/generate-ice-servers"
    )
    payload = json.dumps({"ttl": 14400}).encode("utf-8")  # Four-hour calls.
    request_obj = Request(
        url,
        data=payload,
        headers={
            "Authorization": f"Bearer {CLOUDFLARE_TURN_API_TOKEN}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urlopen(request_obj, timeout=8) as response:
            result = json.load(response)
        if isinstance(result.get("iceServers"), list):
            return {"iceServers": result["iceServers"]}
    except (HTTPError, URLError, TimeoutError, ValueError) as error:
        app.logger.warning("Unable to obtain TURN credentials: %s", error)
    return fallback

# -------- ROUTES --------

@app.route("/")
def home():
    return redirect("/login")

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("15 per minute")
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        db = get_db()
        try:
            user = db.execute(
                "SELECT * FROM users WHERE username=?",
                (username,)
            ).fetchone()
        finally:
            db.close()

        if user and check_password_hash(user[2], password):
            login_user(User(user[0], user[1]))
            return redirect("/chat")
        return render_template("login.html", error="Invalid username or password."), 401

    return render_template("login.html", registered=request.args.get("registered") == "1")

USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,20}")   # no spaces: "/w name" whispers split on spaces
RESERVED_USERNAMES = {"system", "guest", "admin"}   # names the server itself speaks as
PASSWORD_MIN, PASSWORD_MAX = 8, 128

def validate_registration(username, password, confirm):
    """Return an error message, or None if the details are acceptable."""
    if not USERNAME_RE.fullmatch(username):
        return "Username must be 3-20 characters: letters, numbers and underscores only."
    if username.lower() in RESERVED_USERNAMES:
        return "That username is reserved."
    if not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        return f"Password must be {PASSWORD_MIN}-{PASSWORD_MAX} characters."
    if password != confirm:
        return "Passwords do not match."
    return None

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        error = validate_registration(username, password, confirm)
        status = 400

        if not error:
            db = get_db()
            try:
                taken = db.execute(
                    "SELECT 1 FROM users WHERE lower(username)=lower(?)",
                    (username,)
                ).fetchone()
                if taken:
                    error, status = "That username is already taken.", 409
                else:
                    db.execute(
                        "INSERT INTO users(username,password) VALUES (?,?)",
                        (username, generate_password_hash(password))
                    )
                    db.commit()
            except sqlite3.IntegrityError:  # lost a race with another signup
                error, status = "That username is already taken.", 409
            finally:
                db.close()

        if not error:
            return redirect("/login?registered=1")
        return render_template("register.html", error=error, username=username), status

    return render_template("register.html", error=None, username="")

@app.route("/chat")
@login_required
def chat():
    db = get_db()
    try:
        row = db.execute(
            "SELECT background, settings FROM users WHERE id=?",
            (current_user.id,)
        ).fetchone()
    finally:
        db.close()

    background = row[0] if row and row[0] else None
    settings = json.loads(row[1]) if row and row[1] else {}

    return render_template(
        "chat.html",
        username=current_user.username,
        background=background,
        settings=settings
    )

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect("/login")

@app.errorhandler(413)
def too_large(e):
    return "File too large! Max size is 10MB.", 413

@app.route("/upload_background", methods=["POST"])
@login_required
def upload_background():
    if "background" not in request.files:
        return redirect("/chat")

    file = request.files["background"]

    if file.filename == "":
        return redirect("/chat")

    if file and allowed_file(file.filename):

        try:
            img = Image.open(file.stream)
            img.verify()
            file.stream.seek(0)
        except Exception:
            return "Invalid image file.", 400

        filename = secure_filename(current_user.username + "_" + file.filename)
        path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        file.save(path)

        db = get_db()
        try:
            db.execute(
                "UPDATE users SET background=? WHERE id=?",
                (filename, current_user.id)
            )
            db.commit()
        finally:
            db.close()

    return redirect("/chat")

@app.route("/save_settings", methods=["POST"])
@login_required
def save_settings():
    data = request.get_json()
    if not isinstance(data, dict):
        return {"error": "invalid data"}, 400

    settings_json = json.dumps(data)

    db = get_db()
    try:
        db.execute(
            "UPDATE users SET settings=? WHERE id=?",
            (settings_json, current_user.id)
        )
        db.commit()
    finally:
        db.close()

    return {"status": "ok"}

@app.route("/ice_servers")
@login_required
def ice_servers():
    return get_ice_servers()

# -------- LIVE CHAT --------

@socketio.on("connect")
def handle_connect():
    if not current_user.is_authenticated:
        disconnect()
        return

@socketio.on("join")
def handle_join(data):
    username = current_user.username

    users[request.sid] = {
        "username": username
    }

    user_list = [user["username"] for user in users.values()]

    socketio.emit("user_list", user_list)
    socketio.emit("user_count", len(user_list))

@socketio.on("disconnect")
def handle_disconnect():
    users.pop(request.sid, None)
    if request.sid in voice_users:
        voice_users.pop(request.sid, None)
        socketio.emit("voice_user_left", {"sid": request.sid})

    user_list = [user["username"] for user in users.values()]

    socketio.emit("user_list", user_list)
    socketio.emit("user_count", len(user_list))

@socketio.on("voice_join")
def handle_voice_join():
    """Join the small, public audio-only voice room."""
    if not current_user.is_authenticated:
        return

    # The joining browser creates offers to existing members.
    socketio.emit(
        "voice_users",
        [{"sid": sid, "username": username} for sid, username in voice_users.items() if sid != request.sid],
        to=request.sid,
    )
    voice_users[request.sid] = current_user.username
    socketio.emit(
        "voice_user_joined",
        {"sid": request.sid, "username": current_user.username},
        skip_sid=request.sid,
    )

@socketio.on("voice_leave")
def handle_voice_leave():
    if request.sid in voice_users:
        voice_users.pop(request.sid, None)
        socketio.emit("voice_user_left", {"sid": request.sid})

@socketio.on("voice_mute")
def handle_voice_mute(data):
    """Broadcast a voice room member's mute state to the other members."""
    if not current_user.is_authenticated or request.sid not in voice_users:
        return
    if not isinstance(data, dict):
        return
    muted = bool(data.get("muted"))
    socketio.emit(
        "voice_mute",
        {"sid": request.sid, "muted": muted},
        skip_sid=request.sid,
    )

@socketio.on("voice_camera")
def handle_voice_camera(data):
    """Broadcast a voice room member's camera on/off state."""
    if not current_user.is_authenticated or request.sid not in voice_users:
        return
    if not isinstance(data, dict):
        return
    socketio.emit(
        "voice_camera",
        {"sid": request.sid, "on": bool(data.get("on"))},
        skip_sid=request.sid,
    )

@socketio.on("voice_signal")
def handle_voice_signal(data):
    """Relay WebRTC setup data only between authenticated room members."""
    if (
        not current_user.is_authenticated
        or request.sid not in voice_users
        or not isinstance(data, dict)
    ):
        return

    target = data.get("target")
    signal = data.get("signal")
    if target not in voice_users or not isinstance(signal, dict):
        return
    if signal.get("type") not in {"offer", "answer", "candidate"}:
        return

    socketio.emit("voice_signal", {"from": request.sid, "signal": signal}, to=target)

@socketio.on("message")
def handle_message(data):
    if not isinstance(data, dict) or not isinstance(data.get("message", ""), str):
        return
    msg = data.get("message", "").strip()
    if len(msg) > 500:
        return

    color = data.get("color", "#ffffff")
    username = users.get(request.sid, {}).get("username", "Guest")
    time = datetime.now().strftime("%H:%M:%S")

    if msg == "":
        return

    # WHISPER
    if msg.startswith("/w "):
        parts = msg.split(" ", 2)

        if len(parts) < 3:
            return

        target_name = parts[1]
        whisper_msg = parts[2]

        for sid, user in users.items():
            if user["username"].lower() == target_name.lower():

                socketio.emit("message", {
                    "time": time,
                    "username": username,
                    "message": whisper_msg,
                    "color": color,
                    "whisper": True,
                    "to": target_name
                }, to=sid)

                socketio.emit("message", {
                    "time": time,
                    "username": username,
                    "message": whisper_msg,
                    "color": color,
                    "whisper": True,
                    "to": target_name
                }, to=request.sid)

                return

        emit("message", {
            "time": time,
            "username": "System",
            "message": "User not found.",
            "color": "#ff0000",
            "whisper": False
        }, to=request.sid)

        return

    # NORMAL MESSAGE
    socketio.emit("message", {
        "time": time,
        "username": username,
        "message": msg,
        "color": color,
        "whisper": False
    })

if __name__ == "__main__":
    socketio.run(app, host="0.0.0.0", port=5000, debug=False, allow_unsafe_werkzeug=True)
