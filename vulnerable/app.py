"""
Comunication_LTD - VULNERABLE version
This version contains intentional security flaws for demonstration purposes:
 - SQL injection in login, register, and add-client
 - Stored XSS in add-client (client name is rendered without escaping)

DO NOT USE IN PRODUCTION. This is for educational purposes only.
"""

from flask import Flask, render_template, request, redirect, url_for, session, flash
import pymysql
import hmac
import hashlib
import os
import re
import secrets
from config import (
    PASSWORD_CONFIG, COMMON_PASSWORDS, HMAC_KEY, DB_CONFIG, SECRET_KEY, SMTP_SIMULATE
)

app = Flask(__name__)
app.secret_key = SECRET_KEY

# disable jinja autoescape so the XSS demo works
# (in real life this is a HUGE no-no)
app.jinja_env.autoescape = False


# -------- DB helpers ---------

def get_db():
    return pymysql.connect(**DB_CONFIG, autocommit=True,client_flag=pymysql.constants.CLIENT.MULTI_STATEMENTS)


# -------- password helpers ---------

def hash_password(password, salt):
    # HMAC-SHA256 with salt
    msg = (salt + password).encode("utf-8")
    return hmac.new(HMAC_KEY, msg, hashlib.sha256).hexdigest()


def make_salt():
    return secrets.token_hex(16)


def validate_password(password):
    """returns (ok, message)"""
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
    """check if new_password matches any of last N passwords"""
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

        ok, msg = validate_password(password)
        if not ok:
            flash(msg, "error")
            return render_template("register.html")

        salt = make_salt()
        pw_hash = hash_password(password, salt)

        # !!! VULNERABLE: SQL injection - using string concatenation
        conn = get_db()
        cur = conn.cursor()
        try:
            sql = (
                "INSERT INTO users (username, email, password_hash, salt) VALUES ('"
                + username + "', '" + email + "', '" + pw_hash + "', '" + salt + "')"
            )
            cur.execute(sql)
            user_id = cur.lastrowid
            add_to_history(user_id, pw_hash, salt)
            flash("Registered successfully, please log in", "ok")
            return redirect(url_for("login"))
        except Exception as e:
            flash("Registration failed: " + str(e), "error")
        finally:
            cur.close(); conn.close()

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # !!! VULNERABLE: SQL injection - both username AND password concatenated
        # Classic auth-bypass: payload  ' OR '1'='1' --  in the username field
        # makes the WHERE clause always true, and the first row is returned and trusted.
        conn = get_db()
        cur = conn.cursor()
        # we hash the typed password and compare in SQL - student-style "clever" check
        # this is the part that makes the bypass actually log you in
        salt_lookup_sql = "SELECT salt FROM users WHERE username = '" + username + "' LIMIT 1"
        try:
            cur.execute(salt_lookup_sql)
            srow = cur.fetchone()
            typed_hash = hash_password(password, srow[0]) if srow else ""

            sql = (
                "SELECT id, username, failed_attempts, is_locked FROM users "
                "WHERE username = '" + username + "' "
                "AND password_hash = '" + typed_hash + "'"
            )
            cur.execute(sql)
            row = cur.fetchone()
        except Exception as e:
            flash("DB error: " + str(e), "error")
            return render_template("login.html")
        finally:
            cur.close(); conn.close()

        if not row:
            flash("Wrong username or password", "error")
            return render_template("login.html")

        user_id, db_username, failed_attempts, is_locked = row

        if is_locked:
            flash("Account is locked due to too many failed attempts", "error")
            return render_template("login.html")

        # row exists -> trust it (the bug)
        conn = get_db(); cur = conn.cursor()
        cur.execute("UPDATE users SET failed_attempts = 0 WHERE id = %s", (user_id,))
        cur.close(); conn.close()

        session["user_id"] = user_id
        session["username"] = db_username
        return redirect(url_for("system"))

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
        name = request.form.get("name", "")
        package = request.form.get("package", "")
        sector = request.form.get("sector", "")

        # !!! VULNERABLE: SQL injection
        conn = get_db()
        cur = conn.cursor()
        try:
            sql = (
                "INSERT INTO clients (name, package, sector, added_by) VALUES ('"
                + name + "', '" + package + "', '" + sector + "', "
                + str(session["user_id"]) + ")"
            )
            cur.execute(sql)
            new_client_name = name   # !!! VULNERABLE: rendered as raw HTML (Stored XSS)
        except Exception as e:
            flash("Insert failed: " + str(e), "error")
        finally:
            cur.close(); conn.close()

    # show all clients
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

        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT id, username FROM users WHERE email = %s", (email,))
        row = cur.fetchone()
        cur.close(); conn.close()

        if not row:
            flash("Email not found", "error")
            return render_template("forgot.html")

        user_id, username = row

        # generate random value, hash with SHA-1 (per the spec)
        random_val = secrets.token_hex(20)
        token = hashlib.sha1(random_val.encode()).hexdigest()

        conn = get_db(); cur = conn.cursor()
        cur.execute("UPDATE users SET reset_token = %s WHERE id = %s", (token, user_id))
        cur.close(); conn.close()

        if SMTP_SIMULATE:
            # print to console - simulating email
            print("=" * 60)
            print(f"[SIMULATED EMAIL] To: {email}")
            print(f"[SIMULATED EMAIL] Your reset token: {token}")
            print("=" * 60)
            flash("Reset token sent to your email (check the server console)", "ok")
        else:
            # real SMTP would go here
            flash("Reset token sent to your email", "ok")

        return redirect(url_for("reset"))

    return render_template("forgot.html")


@app.route("/reset", methods=["GET", "POST"])
def reset():
    if request.method == "POST":
        token = request.form.get("token", "")
        new_pw = request.form.get("new", "")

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
    app.run(debug=True, port=5000)
