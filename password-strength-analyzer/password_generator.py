"""
password_generator.py — Cryptographically Secure Password Generator
====================================================================
This module uses Python's `secrets` module (not `random`) to generate
passwords.

Why `secrets` and not `random`?
---------------------------------
Python's `random` module uses a Mersenne Twister PRNG.  Its output is
mathematically predictable if an attacker observes enough values.
`secrets` is backed by the OS's CSPRNG (e.g. /dev/urandom on Linux,
CryptGenRandom on Windows) which is designed to be unpredictable even
to an observer who knows the algorithm.

For anything security-related — passwords, tokens, API keys — ALWAYS
use `secrets`, never `random`.
"""

import secrets      # CSPRNG — cryptographically secure random (stdlib)
import string       # Predefined character sets: ascii_letters, digits, … (stdlib)


# ---------------------------------------------------------------------------
# Character pools
# ---------------------------------------------------------------------------
UPPERCASE = string.ascii_uppercase          # A–Z  (26 chars)
LOWERCASE = string.ascii_lowercase          # a–z  (26 chars)
DIGITS    = string.digits                   # 0–9  (10 chars)
# We exclude visually ambiguous characters (l, 1, I, O, 0) from the default
# special set to avoid user confusion, but still keep it cryptographically varied.
SYMBOLS   = "!@#$%^&*()-_=+[]{}|;:,.<>?"  # 28 special characters


def generate_password(
    length    : int  = 16,
    use_upper : bool = True,
    use_lower : bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> str:
    """
    Generate a single cryptographically secure random password.

    Algorithm
    ----------
    1. Build a pool of allowed characters from the selected categories.
    2. Guarantee at least ONE character from each selected category
       (prevents a password that accidentally skips a required category).
    3. Fill the remaining positions by picking from the full pool.
    4. Shuffle with secrets.SystemRandom to remove positional bias
       (without shuffling, required characters always appear at the start).

    Parameters
    ----------
    length      : int   — desired password length (8–64)
    use_upper   : bool  — include uppercase letters
    use_lower   : bool  — include lowercase letters
    use_digits  : bool  — include digits
    use_symbols : bool  — include special characters

    Returns
    -------
    str — the generated password
    """
    # --- Build pool ---
    pool = ""
    mandatory = []   # We'll force at least one from each chosen category

    if use_upper:
        pool += UPPERCASE
        mandatory.append(secrets.choice(UPPERCASE))

    if use_lower:
        pool += LOWERCASE
        mandatory.append(secrets.choice(LOWERCASE))

    if use_digits:
        pool += DIGITS
        mandatory.append(secrets.choice(DIGITS))

    if use_symbols:
        pool += SYMBOLS
        mandatory.append(secrets.choice(SYMBOLS))

    # Safety fallback: if all categories disabled, use full alphanumeric pool
    if not pool:
        pool = UPPERCASE + LOWERCASE + DIGITS
        mandatory = [secrets.choice(pool)]

    # Ensure length is sane
    length = max(8, min(64, length))

    # --- Fill remaining characters from pool ---
    remaining_count = length - len(mandatory)
    remaining = [secrets.choice(pool) for _ in range(remaining_count)]

    # --- Combine and shuffle ---
    password_chars = mandatory + remaining

    # secrets.SystemRandom is a CSPRNG-backed random.Random subclass
    # suitable for shuffling security-sensitive data
    sysrand = secrets.SystemRandom()
    sysrand.shuffle(password_chars)

    return "".join(password_chars)


def generate_multiple(
    count     : int  = 3,
    length    : int  = 16,
    use_upper : bool = True,
    use_lower : bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> list[str]:
    """
    Generate `count` unique passwords with the given options.

    We loop until we have `count` *distinct* passwords.  In practice,
    the probability of collision with 16-char random passwords is
    astronomically small, but uniqueness checking costs nothing extra.

    Parameters
    ----------
    count : int — number of passwords to generate (typically 3)
    (others)    — same as generate_password()

    Returns
    -------
    list[str] — list of unique passwords
    """
    passwords = set()

    while len(passwords) < count:
        pw = generate_password(length, use_upper, use_lower, use_digits, use_symbols)
        passwords.add(pw)   # set ensures uniqueness

    return list(passwords)


def generate_passphrase(word_count: int = 4) -> str:
    """
    Generate a Diceware-style passphrase: multiple random common words
    joined by hyphens.  Passphrases are easy to remember but still strong.

    Example output:  "correct-horse-battery-staple"

    Parameters
    ----------
    word_count : int — number of words in the passphrase (4–6 recommended)

    Returns
    -------
    str — the passphrase
    """
    # A short word list — in a production app you'd load the full 7776-word
    # EFF Diceware list from a file.
    word_list = [
        "correct", "horse", "battery", "staple", "purple",
        "monkey", "random", "solar", "planet", "bridge",
        "forest", "marble", "copper", "frozen", "jacket",
        "mirror", "castle", "dragon", "silver", "golden",
        "tiger", "falcon", "river", "cloud", "thunder",
        "winter", "crystal", "shadow", "amber", "cobalt",
        "storm", "island", "rocket", "jungle", "beacon",
        "anchor", "spiral", "lantern", "arctic", "velvet",
    ]
    words = [secrets.choice(word_list) for _ in range(word_count)]

    # Add a random number at the end to satisfy "must include digits" policies
    number = secrets.randbelow(9000) + 1000   # 1000–9999
    words.append(str(number))

    return "-".join(words)
