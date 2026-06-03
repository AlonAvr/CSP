# Comunication_LTD - Cyber Security Final Project

ISP web system written in **Python (Flask)** with **MySQL**.
Two versions are submitted as required by the project:

- `vulnerable/` - intentionally has SQL Injection and Stored XSS holes
- `secure/`     - same app, fixed using parameterized queries + HTML escaping

Both versions share the same DB schema and the same password policy
config file, so you can register on one and log in on the other.

---

## Tech stack

| Layer      | Choice                       |
|------------|------------------------------|
| Language   | Python 3.10+                 |
| Framework  | Flask                        |
| DB         | MySQL (works with MySQL 5.7+ / 8.x) |
| Templates  | Jinja2                       |
| Hashing    | HMAC-SHA256 + per-user salt  |
| Reset token| SHA-1 (per the spec)         |

---

## Folder layout

```
comm_ltd/
├── schema.sql              <-- run once to create DB + tables
├── requirements.txt
├── README.md
├── vulnerable/
│   ├── app.py              <-- runs on port 5000
│   ├── config.py
│   └── templates/...
└── secure/
    ├── app.py              <-- runs on port 5001
    ├── config.py
    └── templates/...
```

---

## Setup

1. Install MySQL locally and start it.
2. Create the DB schema:
   ```
   mysql -u root -p < schema.sql
   ```
3. Edit `vulnerable/config.py` and `secure/config.py` with your MySQL password.
4. Install python deps:
   ```
   pip install -r requirements.txt
   ```
5. Run the vulnerable version:
   ```
   cd vulnerable
   python app.py
   ```
   Open http://localhost:5000

   Run the secure version (in another terminal):
   ```
   cd secure
   python app.py
   ```
   Open http://localhost:5001

---

## Password policy (from `config.py`)

| Setting              | Value                                    |
|----------------------|------------------------------------------|
| Min length           | 10                                       |
| Complexity           | upper + lower + digit + special required |
| History              | last 3 passwords cannot be reused        |
| Dictionary check     | yes (small list in `config.py`)          |
| Max login attempts   | 3 (then account is locked)               |

The admin can change all of these in `config.py`.

---

## How passwords are stored

- A random 16-byte salt is generated per user (`secrets.token_hex(16)`)
- Stored as `HMAC_SHA256(key=HMAC_KEY, msg=salt+password)` (hex)
- Both `password_hash` and `salt` go into the DB
- `password_history` keeps the last N hash+salt pairs for reuse-checking

---

# Part B - Attack demonstrations

Run the **vulnerable** version (port 5000) for these.

## 1. Stored XSS - in "Add client"

Required by the spec: section 4 of part A (the system / add-client screen).

**Steps:**
1. Register a user, log in.
2. Go to the system screen, click "Add client".
3. In the **Name** field paste:
   ```
   <script>alert('XSS! cookies = ' + document.cookie)</script>
   ```
4. Click Add.
5. The success banner says "New client added:" and the script fires. The
   client is also saved to the DB, so every later visit to the page will
   re-fire the script (= **stored** XSS).

**Why it works in the vulnerable version:**
- `app.jinja_env.autoescape = False` was set, so Jinja prints the value as raw HTML.
- The template renders `{{ new_client_name }}` directly inside the page.

**Fix (in the secure version):**
- Jinja autoescape stays ON (the default in Flask). `<` becomes `&lt;` etc.
- The Python side also runs `markupsafe.escape(name)` before passing to the template - belt and suspenders.

---

## 2. SQL Injection - on Login (section 3 of part A)

Classic auth bypass - log in as any user without knowing the password.

**Steps:**
1. Register a normal user first (e.g. `alice` / `GoodPass123!`) so there
   is at least one row in the `users` table.
2. Go to `/login`. Type:
   - **Username:** `alice' -- ` (note the trailing space after `--`)
   - **Password:** anything, e.g. `x`
3. Click Login → you are logged in as alice.

**Why it works:**
The query built by the vulnerable code is:
```sql
SELECT id, username, failed_attempts, is_locked FROM users
WHERE username = 'alice' -- ' AND password_hash = '....'
```
Everything from `--` onward is a SQL comment, so the password check is
removed. The query returns alice's row, and the code trusts any row it
gets back.

**Universal bypass (don't even need to know the username):**
- **Username:** `' OR 1=1 -- `
- **Password:** anything

Returns the first row in the table → you log in as that user.

**Fix in secure version:**
```python
cur.execute(
    "SELECT ... FROM users WHERE username = %s",
    (username,)
)
```
The `%s` placeholder sends the value separately from the query, so
quotes and `--` inside it are treated as data, not SQL.

**Fix in secure version:**
```python
cur.execute(
    "SELECT id, password_hash, salt, ... FROM users WHERE username = %s",
    (username,)
)
```
Plus username is validated with a regex before reaching the DB.

---

## 3. SQL Injection - on Register (section 1 of part A)

**Steps:**
1. Go to /register
2. Username: `bob`
3. Email: a', 'fakehash', 'fakesalt'); DELETE FROM clients#
4. Submit.

In the vulnerable version, the email field is concatenated straight into
an INSERT statement, so the attacker can append arbitrary SQL.
(Some MySQL drivers block multi-statement execution, but the principle
is the same - the attacker can break out of the string.)

**Fix in secure version:**
```python
cur.execute(
    "INSERT INTO users (username, email, password_hash, salt) VALUES (%s, %s, %s, %s)",
    (username, email, pw_hash, salt)
)
```

---

## 4. SQL Injection - on Add Client (section 4 of part A)

**Steps:**
1. Log in to the vulnerable app.
2. In the "Add client" form, set:
   - Name: `x', 'p', 's', 1); DELETE FROM clients; #
3. Submit.

Same idea as #3 - string concatenation lets you escape the value.

**Fix in secure version:**
```python
cur.execute(
    "INSERT INTO clients (name, package, sector, added_by) VALUES (%s, %s, %s, %s)",
    (name, package, sector, session["user_id"])
)
```

---

## Summary of fixes

| Attack            | Fix used in `secure/`                                  |
|-------------------|--------------------------------------------------------|
| Stored XSS        | Jinja2 autoescape (default ON) + `markupsafe.escape`   |
| SQLi (login)      | Parameterized query + input regex validation           |
| SQLi (register)   | Parameterized query + format validation on username/email |
| SQLi (add client) | Parameterized query + length check                     |

The spec also mentions "stored procedures" as an alternative defense.
Parameterized queries achieve the same goal (SQL and data are sent
separately, so injected text can never become code).

---

## Forgot password flow

1. User enters email on `/forgot`.
2. Server creates `random_val = secrets.token_hex(20)` and computes
   `token = SHA-1(random_val)`.
3. Token is stored in `users.reset_token`.
4. Token is "sent" to the user (in dev, printed to the server console).
5. User submits the token + new password on `/reset`.

Note: SHA-1 is required by the project spec. In real life SHA-256 or a
random opaque token would be a better choice.

---

## Known student-level limitations (intentional)

- No CSRF protection (would normally use Flask-WTF)
- No rate limiting on the forgot-password endpoint
- No HTTPS (run behind a reverse proxy in production)
- Token in DB is stored in cleartext (could be hashed-at-rest)
- "Sending mail" is simulated to console - real SMTP wiring is left as
  a config flip
