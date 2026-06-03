# Password policy configuration
# These values can be changed by the system administrator

PASSWORD_CONFIG = {
    "min_length": 10,
    "require_uppercase": True,
    "require_lowercase": True,
    "require_digits": True,
    "require_special": True,
    "history_count": 3,            # cannot reuse last N passwords
    "use_dictionary_check": True,  # block common passwords
    "max_login_attempts": 3        # lock after N failed attempts
}

# small dictionary of common/forbidden passwords
COMMON_PASSWORDS = [
    "password", "Password1", "123456", "qwerty", "letmein",
    "admin", "welcome", "iloveyou", "abc123", "Password123",
    "communication", "Comunication_LTD"
]

# HMAC key (in real life this should be in env vars - but this is a student project)
HMAC_KEY = b"my_secret_hmac_key_for_comm_ltd"

# Database config
DB_CONFIG = {
    "host": "127.0.0.1",
    "user": "root",
    "password": "my-secret-pw",   # change to your local mysql password
    "database": "comm_ltd"
}

# Flask secret
SECRET_KEY = "dev-secret-key-change-me"

# SMTP - for forgot password mail (using a fake one - just printed to console)
SMTP_SIMULATE = True   # if True, the random value is printed to console instead of really sending mail
