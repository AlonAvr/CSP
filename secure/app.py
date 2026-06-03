"""
Comunication_LTD - SECURE version
Defenses applied:
 - All SQL uses parameterized queries (prevents SQLi)
 - Jinja2 autoescape is ENABLED (default) - prevents Stored XSS
 - User-rendered fields go through markupsafe.escape as belt-and-suspenders
 - Email/username inputs validated before use
"""

from flask import Flask, render_template, request, redirect, url_for, session, flash
from markupsafe import escape
import pymysql
import hmac
import hashlib
import re
import secrets
from config import (
    PASSWORD_CONFIG, COMMON_PASSWORDS, HMAC_KEY, DB_CONFIG, SECRET_KEY, SMTP_SIMULATE
)

app = Flask(__name__)
app.secret_key = SECRET_KEY
# autoescape is on by default in Flask - we leave it on (this is the secure version)


def get_db():
    return pymysql.connect(**DB_CONFIG, autocommit=True)


# -------- password helpers ---------

def hash_password(password, salt):
    msg = (salt + password).encode("utf-8")
    return hmac.new(HMAC_KEY, msg, hashlib.sha256).hexdigest()


def make_salt():
    return secrets.token_hex(16)


def validate_password(password):
    cfg = PASSWORD_CONFIG
    if len(password) < cfg["min_length"]:
        return False, f"Password must be at least {cfg['min_length']} characters"
    if cfg["require_uppercase"] and not re.search(r"[A-Z]", password):
        return False, "Password must contain an uppercase letter"
    if cfg["require_lowercase"] and not re.search(r"[a-z]", password):
        return False, "Password must contain a lowercase letter"
    if cfg["require_digits"] and not re.search(r"[0-9]", password):
        return False, "Password must contain a digit"
    if cfg["require_special"] and not re.search(r"[!@#\$%\^&\*\(\)\-_=\+\[\]\{\};:,\.<>\?/\\|`~]", password):
        return False, "Password must contain a special character"
    if cfg["use_dictionary_check"] and password in COMMON_PASSWORDS:
        return False, "This password is too common"
    return True, "ok"


def password_in_history(user_id, new_password):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT password_hash, salt FROM password_history "
        "WHERE user_id = %s ORDER BY created_at DESC LIMIT %s",
        (user_id, PASSWORD_CONFIG["history_count"])
    )
    for old_hash, old_salt in cur.fetchall():
        if hash_password(new_password, old_salt) == old_hash:
            cur.close(); conn.close()
            return True
    cur.close(); conn.close()
    return False


def add_to_history(user_id, password_hash, salt):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO password_history (user_id, password_hash, salt) VALUES (%s, %s, %s)",
        (user_id, password_hash, salt)
    )
    cur.close(); conn.close()


# small input validation - just so basic noise doesn't reach the DB
def is_valid_username(u):
    return bool(re.match(r"^[A-Za-z0-9_.\-]{2,100}$", u))


def is_valid_email(e):
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", e)) and len(e) <= 150


# -------- routes ---------

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("system"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        if not is_valid_username(username):
            flash("Invalid username format", "error")
            return render_template("register.html")
        if not is_valid_email(email):
            flash("Invalid email format", "error")
            return render_template("register.html")

        ok, msg = validate_password(password)
        if not ok:
            flash(msg, "error")
            return render_template("register.html")

        salt = make_salt()
        pw_hash = hash_password(password, salt)

        conn = get_db()
        cur = conn.cursor()
        try:
            # SECURE: parameterized query
            cur.execute(
                "INSERT INTO users (username, email, password_hash, salt) "
                "VALUES (%s, %s, %s, %s)",
                (username, email, pw_hash, salt)
            )
            user_id = cur.lastrowid
            add_to_history(user_id, pw_hash, salt)
            flash("Registered successfully, please log in", "ok")
            return redirect(url_for("login"))
        except pymysql.err.IntegrityError:
            flash("Username already taken", "error")
        except Exception:
            # don't leak the error
            flash("Registration failed", "error")
        finally:
            cur.close(); conn.close()

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if not is_valid_username(username):
            flash("User does not exist", "error")
            return render_template("login.html")

        # SECURE: parameterized query
        conn = get_db()
        cur = conn.cursor()
        cur.execute(
            "SELECT id, password_hash, salt, failed_attempts, is_locked "
            "FROM users WHERE username = %s",
            (username,)
        )
        row = cur.fetchone()
        cur.close(); conn.close()

        if not row:
            flash("User does not exist", "error")
            return render_template("login.html")

        user_id, stored_hash, salt, failed_attempts, is_locked = row

        if is_locked:
            flash("Account is locked due to too many failed attempts", "error")
            return render_template("login.html")

        if hash_password(password, salt) == stored_hash:
            conn = get_db(); cur = conn.cursor()
            cur.execute("UPDATE users SET failed_attempts = 0 WHERE id = %s", (user_id,))
            cur.close(); conn.close()
            session["user_id"] = user_id
            session["username"] = username
            return redirect(url_for("system"))
        else:
            failed_attempts += 1
            locked = 1 if failed_attempts >= PASSWORD_CONFIG["max_login_attempts"] else 0
            conn = get_db(); cur = conn.cursor()
            cur.execute(
                "UPDATE users SET failed_attempts = %s, is_locked = %s WHERE id = %s",
                (failed_attempts, locked, user_id)
            )
            cur.close(); conn.close()
            if locked:
                flash("Too many failed attempts - account locked", "error")
            else:
                flash("Wrong password", "error")
            return render_template("login.html")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/system", methods=["GET", "POST"])
def system():
    if "user_id" not in session:
        return redirect(url_for("login"))

    new_client_name = None

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        package = request.form.get("package", "").strip()
        sector = request.form.get("sector", "").strip()

        if not name or len(name) > 200:
            flash("Invalid name", "error")
        else:
            conn = get_db()
            cur = conn.cursor()
            try:
                # SECURE: parameterized query
                cur.execute(
                    "INSERT INTO clients (name, package, sector, added_by) "
                    "VALUES (%s, %s, %s, %s)",
                    (name, package, sector, session["user_id"])
                )
                # store escaped name; jinja will also escape - belt-and-suspenders
                new_client_name = escape(name)
            except Exception:
                flash("Insert failed", "error")
            finally:
                cur.close(); conn.close()

    conn = get_db(); cur = conn.cursor()
    cur.execute("SELECT name, package, sector FROM clients ORDER BY id DESC")
    clients = cur.fetchall()
    cur.close(); conn.close()

    return render_template(
        "system.html",
        username=session.get("username"),
        new_client_name=new_client_name,
        clients=clients
    )


@app.route("/change_password", methods=["GET", "POST"])
def change_password():
    if "user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        current = request.form.get("current", "")
        new_pw = request.form.get("new", "")

        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT password_hash, salt FROM users WHERE id = %s", (session["user_id"],))
        row = cur.fetchone()
        cur.close(); conn.close()

        if not row or hash_password(current, row[1]) != row[0]:
            flash("Current password is wrong", "error")
            return render_template("change_password.html")

        ok, msg = validate_password(new_pw)
        if not ok:
            flash(msg, "error")
            return render_template("change_password.html")

        if password_in_history(session["user_id"], new_pw):
            flash("Cannot reuse one of your last passwords", "error")
            return render_template("change_password.html")

        new_salt = make_salt()
        new_hash = hash_password(new_pw, new_salt)

        conn = get_db(); cur = conn.cursor()
        cur.execute(
            "UPDATE users SET password_hash = %s, salt = %s WHERE id = %s",
            (new_hash, new_salt, session["user_id"])
        )
        cur.close(); conn.close()
        add_to_history(session["user_id"], new_hash, new_salt)
        flash("Password changed", "ok")
        return redirect(url_for("system"))

    return render_template("change_password.html")


@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        email = request.form.get("email", "")

        if not is_valid_email(email):
            flash("Invalid email", "error")
            return render_template("forgot.html")

        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT id, username FROM users WHERE email = %s", (email,))
        row = cur.fetchone()
        cur.close(); conn.close()

        if not row:
            # do not leak whether the email exists
            flash("If the email exists, a reset token was sent", "ok")
            return redirect(url_for("reset"))

        user_id, username = row
        random_val = secrets.token_hex(20)
        token = hashlib.sha1(random_val.encode()).hexdigest()

        conn = get_db(); cur = conn.cursor()
        cur.execute("UPDATE users SET reset_token = %s WHERE id = %s", (token, user_id))
        cur.close(); conn.close()

        if SMTP_SIMULATE:
            print("=" * 60)
            print(f"[SIMULATED EMAIL] To: {email}")
            print(f"[SIMULATED EMAIL] Your reset token: {token}")
            print("=" * 60)

        flash("If the email exists, a reset token was sent (check server console in dev mode)", "ok")
        return redirect(url_for("reset"))

    return render_template("forgot.html")


@app.route("/reset", methods=["GET", "POST"])
def reset():
    if request.method == "POST":
        token = request.form.get("token", "")
        new_pw = request.form.get("new", "")

        # tokens are SHA-1 hex - 40 chars
        if not re.match(r"^[a-f0-9]{40}$", token):
            flash("Invalid token", "error")
            return render_template("reset.html")

        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE reset_token = %s", (token,))
        row = cur.fetchone()
        cur.close(); conn.close()

        if not row:
            flash("Invalid token", "error")
            return render_template("reset.html")

        user_id = row[0]

        ok, msg = validate_password(new_pw)
        if not ok:
            flash(msg, "error")
            return render_template("reset.html")

        if password_in_history(user_id, new_pw):
            flash("Cannot reuse one of your last passwords", "error")
            return render_template("reset.html")

        new_salt = make_salt()
        new_hash = hash_password(new_pw, new_salt)

        conn = get_db(); cur = conn.cursor()
        cur.execute(
            "UPDATE users SET password_hash = %s, salt = %s, reset_token = NULL, "
            "failed_attempts = 0, is_locked = 0 WHERE id = %s",
            (new_hash, new_salt, user_id)
        )
        cur.close(); conn.close()
        add_to_history(user_id, new_hash, new_salt)
        flash("Password reset successfully, please log in", "ok")
        return redirect(url_for("login"))

    return render_template("reset.html")


if __name__ == "__main__":
    app.run(debug=True, port=5001)
