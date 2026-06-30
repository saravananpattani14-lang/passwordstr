"""
utils.py — Shared utilities for the Password Strength Analyzer
================================================================
This file contains:
  • A large set of commonly used (weak) passwords
  • A list of common English dictionary words attackers target
  • A helper that securely hashes passwords for storage
  • A helper that verifies a plaintext password against a stored hash

Security decisions explained
------------------------------
1. We use hashlib.sha256 with a per-password random salt instead of bcrypt
   because bcrypt is unavailable in some environments.  SHA-256 + random salt
   is still far stronger than storing plaintext.  In a real production system,
   use bcrypt or argon2 (pip install bcrypt / argon2-cffi).

2. Salt is generated with os.urandom(32) — cryptographically secure random
   bytes, not Python's random module.

3. We store  salt:hash  as a single string so we only need one DB column.

4. Comparison is done with hmac.compare_digest to prevent timing attacks —
   an attacker cannot learn whether their guess was "close" by measuring
   how long the comparison took.
"""

import hashlib   # SHA-256 hashing (stdlib — always available)
import hmac      # Constant-time comparison (stdlib)
import os        # os.urandom for cryptographic salt generation (stdlib)
import base64    # Encode binary salt as readable ASCII (stdlib)


# ---------------------------------------------------------------------------
# Common / Breached Passwords List
# ---------------------------------------------------------------------------
# These are the top passwords found in data breach dumps.
# If the user's password appears here it is flagged as "very weak" immediately.
COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345",
    "1234567", "1234567890", "qwerty", "abc123", "111111",
    "123123", "admin", "letmein", "monkey", "1234",
    "dragon", "master", "sunshine", "princess", "welcome",
    "shadow", "superman", "michael", "football", "batman",
    "trustno1", "iloveyou", "696969", "login", "hello",
    "password1", "password123", "qwerty123", "admin123",
    "passw0rd", "p@ssword", "p@ssw0rd", "test", "guest",
    "123321", "654321", "666666", "88888888", "000000",
    "1111111", "555555", "999999", "777777", "aaaaaa",
    "0987654321", "qazwsx", "1q2w3e4r", "zxcvbnm", "qwertyuiop",
    "asdfghjkl", "pass", "changeme", "secret", "root",
}

# Common English words that are weak as passwords
# (An attacker runs a dictionary attack with these first)
DICTIONARY_WORDS = {
    "love", "hate", "fire", "water", "earth", "wind", "sky",
    "house", "home", "door", "window", "table", "chair", "phone",
    "summer", "winter", "spring", "autumn", "flower", "garden",
    "happy", "angry", "brave", "smart", "funny", "lucky",
    "apple", "banana", "orange", "grape", "cherry", "lemon",
    "tiger", "lion", "eagle", "shark", "wolf", "bear", "horse",
    "music", "dance", "sport", "movie", "color", "light",
    "power", "money", "world", "dream", "heart", "smile",
    "black", "white", "green", "blue", "yellow", "purple",
    "night", "morning", "evening", "today", "tomorrow", "weekend",
}


# ---------------------------------------------------------------------------
# Password Hashing  (storage)
# ---------------------------------------------------------------------------

def hash_password(plaintext: str) -> str:
    """
    Hash a plaintext password for secure storage.

    Process
    -------
    1. Generate 32 random bytes as salt  (os.urandom — CSPRNG)
    2. Encode salt as base64 so it is printable / storable
    3. Concatenate  salt_bytes + plaintext_bytes  and SHA-256 hash them
    4. Return  "<b64_salt>:<hex_digest>"  — both parts needed to verify later

    Parameters
    ----------
    plaintext : str  — the password the user typed

    Returns
    -------
    str — a single storable string like  "abc123==:d4e5f6..."
    """
    # Step 1 & 2: cryptographically secure random salt, base64-encoded
    salt_bytes = os.urandom(32)                        # 256 bits of randomness
    salt_b64   = base64.b64encode(salt_bytes).decode() # ASCII-safe string

    # Step 3: hash  salt + password  together
    combined = salt_bytes + plaintext.encode("utf-8")
    digest   = hashlib.sha256(combined).hexdigest()    # 64-char hex string

    # Step 4: return both parts separated by ":"
    return f"{salt_b64}:{digest}"


def verify_password(plaintext: str, stored_hash: str) -> bool:
    """
    Check whether a plaintext password matches a stored hash.

    Process
    -------
    1. Split the stored string into salt and expected digest
    2. Re-hash  salt + plaintext  the same way hash_password did
    3. Compare with hmac.compare_digest (constant-time — prevents timing attacks)

    Parameters
    ----------
    plaintext   : str — the password to check
    stored_hash : str — the value previously returned by hash_password()

    Returns
    -------
    bool — True if the password matches, False otherwise
    """
    try:
        salt_b64, expected_digest = stored_hash.split(":", 1)
        salt_bytes = base64.b64decode(salt_b64)

        combined      = salt_bytes + plaintext.encode("utf-8")
        actual_digest = hashlib.sha256(combined).hexdigest()

        # Constant-time comparison — prevents timing side-channel attacks
        return hmac.compare_digest(actual_digest, expected_digest)
    except Exception:
        # Malformed stored hash — treat as no match
        return False
