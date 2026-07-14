import qrcode
import io
import base64
import os
import re
import sqlite3
import logging

from datetime import datetime, timedelta
from flask import Flask, request, render_template, redirect, url_for, session, flash, g, abort
from flask_bcrypt import Bcrypt
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import pyotp

app = Flask(__name__)

app.secret_key = os.environ.get("SECUREFIN_SECRET_KEY")
if not app.secret_key:
    raise RuntimeError("SECUREFIN_SECRET_KEY is not set.")
    
bcrypt = Bcrypt(app)

DATABASE = "securefin.db"

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,
)

limiter = Limiter(get_remote_address, app=app, default_limits=[])

logging.basicConfig(
    filename = "audit.log",
    level = logging.INFO,
    format = "%(asctime)s | %(message)s",
    )

def audit(event, username, ip):
    logging.info(f"EVENT = {event} | USER = {username} | IP = {ip}")
    
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row 
    return g.db

@app.teardown_appcontext 
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()
        

def init_db():
    db = sqlite3.connect(DATABASE)
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            username        TEXT UNIQUE NOT NULL,
            password_hash   TEXT NOT NULL,
            mfa_secret      TEXT NOT NULL,
            role            TEXT NOT NULL DEFAULT 'user',
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until    TEXT
        )
    """)
    db.commit()
    db.close()

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,20}$")

def valid_username(username):
    return bool(USERNAME_PATTERN.match(username or ""))

def valid_password(password):
    if not password or len(password) < 12:
        return False
    has_letter = any(c.isalpha() for c in password)
    has_number = any(c.isdigit() for c in password)
    return has_letter and has_number

@app.route("/")
def home():
    return render_template("home.html", user = session.get("username"))
def make_qr_code(username, secret):
    #Build the otpauth URI that authenticator apps understand
    uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name = username, issuer_name = "SecureFin"
    )
    #Turn that URI into a QR code image held in memory
    img = qrcode.make(uri)
    buffer = io.BytesIO()
    img.save(buffer, format = "PNG")
    #Convert the image to base64 text so it can go straight into the web page
    img_text = base64.b64encode(buffer.getvalue()).decode("utf-8")
    return img_text

@app.route("/register", methods = ["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ip = get_remote_address()
        
        if not valid_username(username):
            flash("Username must be 3-20 characters: letters, numbers, underscore.")
            return redirect(url_for("register"))
        if not valid_password(password):
            flash("Password must be at least 12 characters and include a letter and a number.")
            return redirect(url_for("register"))
        
        password_hash = bcrypt.generate_password_hash(password, 12).decode("utf-8")
        mfa_secret = pyotp.random_base32()
        
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password_hash, mfa_secret, role) VALUES (?, ?, ?, ?)",
                (username, password_hash, mfa_secret, "user"),
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash("That username is already taken.")
            return redirect(url_for("register"))
        
        audit("REGISTER_SUCCESS", username, ip)
        qr_code = make_qr_code(username, mfa_secret)
        return render_template("mfa_setup.html", username = username, secret = mfa_secret, qr_code = qr_code)
    
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("8 per minute")
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ip = get_remote_address()

        if not valid_username(username):
            flash("Invalid username or password.")
            audit("LOGIN_FAIL_BADINPUT", username, ip)
            return redirect(url_for("login"))
        
        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        # Account lockout check (T1 mitigation)
        if user is not None and user["locked_until"]:
            locked_until = datetime.fromisoformat(user["locked_until"])
            if datetime.now() < locked_until:
                audit("LOGIN_LOCKED", username, ip)
                flash("Account temporarily locked. Try again later.")
                return redirect(url_for("login"))

        if user is None or not bcrypt.check_password_hash(user["password_hash"], password):
            # Wrong password: count the failure (T1 mitigation)
            if user is not None:
                attempts = user["failed_attempts"] + 1
                if attempts >= 5:
                    lock_time = (datetime.now() + timedelta(minutes=15)).isoformat()
                    db.execute(
                        "UPDATE users SET failed_attempts = 0, locked_until = ? WHERE username = ?",
                        (lock_time, username),
                    )
                    audit("ACCOUNT_LOCKED", username, ip)
                else:
                    db.execute(
                        "UPDATE users SET failed_attempts = ? WHERE username = ?",
                        (attempts, username),
                    )
                db.commit()
            audit("LOGIN_FAIL", username, ip)
            flash("Invalid username or password.")
            return redirect(url_for("login"))

        db.execute("UPDATE users SET failed_attempts = 0 WHERE username = ?", (username,))
        db.commit()
        session["pending_user"] = username
        audit("LOGIN_PASSWORD_OK", username, ip)
        return redirect(url_for("mfa"))
    
    return render_template("login.html")

@app.route("/mfa", methods=["GET", "POST"])
def mfa():
    pending = session.get("pending_user")
    if not pending:
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        ip = get_remote_address()

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (pending,)
        ).fetchone()

        totp = pyotp.TOTP(user["mfa_secret"])
        if totp.verify(code):
            session.pop("pending_user", None)
            session["username"] = user["username"]
            session["role"] = user["role"]
            audit("LOGIN_SUCCESS", pending, ip)
            return redirect(url_for("dashboard"))
        else:
            audit("MFA_FAIL", pending, ip)
            flash("Incorrect code. Try again.")
            return redirect(url_for("mfa"))

    return render_template("mfa.html")

@app.route("/dashboard")
def dashboard():
    if "username" not in session:
        return redirect(url_for("login"))
    return render_template("dashboard.html", user=session["username"], role=session["role"])

@app.route("/admin")
def admin():
    if "username" not in session:
        return redirect(url_for("login"))
    if session.get("role") != "admin":
        audit("RBAC_DENIED", session["username"], get_remote_address())
        abort(403)
    return render_template("admin.html", user=session["username"])

@app.route("/logout")
def logout():
    if "username" in session:
        audit("LOGOUT", session["username"], get_remote_address())
    session.clear()
    return redirect(url_for("home"))

@app.errorhandler(403)
def forbidden(e):
    return render_template("forbidden.html"), 403

if __name__ == "__main__":
    init_db()
    app.run(debug = False)
    
