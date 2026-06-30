"""
password_checker.py — Core Password Strength Analysis Engine
=============================================================
This file does ALL the analysis work:
  • Checks every rule (length, character sets, repeats, sequences, …)
  • Calculates Shannon entropy in bits
  • Estimates crack time for different attack scenarios
  • Builds a score (0–100) and maps it to a strength label
  • Generates human-readable weakness explanations and fix suggestions

Why each check matters
-----------------------
• Length         — Longer passwords grow the search space exponentially.
• Uppercase      — Adds 26 more possible characters per position.
• Lowercase      — Same; both must be present to get full charset diversity.
• Digits         — Adds 10 more symbols per position.
• Specials       — Adds ~32 more symbols per position; most cracking lists skip them.
• Repeats        — "aaa" or "111" slashes effective entropy dramatically.
• Sequences      — "abc", "123", "qwerty" are in every cracker's word list.
• Common pass    — Checked against a breach dump extract; instant crack.
• Dictionary     — Common English words are tried before brute-force.
• Entropy        — Information-theoretic measure of unpredictability (bits).
• Crack time     — Human-friendly estimate at realistic attack speeds.
"""

import re    # Regular expressions for pattern detection (stdlib)
import math  # log2 for entropy calculation (stdlib)

from utils import COMMON_PASSWORDS, DICTIONARY_WORDS  # our word lists


# ---------------------------------------------------------------------------
# Constants — attack speed assumptions
# ---------------------------------------------------------------------------
# Modern GPU rigs crack hashed passwords at billions of guesses per second.
# For un-hashed online attacks, servers rate-limit to ~10 tries/second.
# We show both so the user understands context.

ONLINE_ATTACK_SPEED  = 10            # guesses/second (rate-limited web login)
OFFLINE_ATTACK_SPEED = 1_000_000_000 # guesses/second (GPU cracking hashed DB)


# ---------------------------------------------------------------------------
# Main analysis function
# ---------------------------------------------------------------------------

def analyze_password(password: str) -> dict:
    """
    Fully analyze a password and return a results dictionary.

    Parameters
    ----------
    password : str — the password to analyze (NOT stored, only analyzed)

    Returns
    -------
    dict with keys:
        score        int   0–100
        strength     str   "Very Weak" … "Very Strong"
        color        str   hex color matching strength level
        entropy      float Shannon entropy in bits
        crack_times  dict  human-readable crack-time estimates
        checks       dict  individual rule pass/fail results
        weaknesses   list  plain-English explanations of what is wrong
        suggestions  list  actionable tips to improve the password
        char_stats   dict  counts of each character category
    """
    # Guard: empty password
    if not password:
        return _empty_result()

    # -----------------------------------------------------------------------
    # 1. Individual Rule Checks
    # -----------------------------------------------------------------------
    length        = len(password)
    has_upper     = bool(re.search(r'[A-Z]', password))
    has_lower     = bool(re.search(r'[a-z]', password))
    has_digit     = bool(re.search(r'\d', password))
    has_special   = bool(re.search(r'[^A-Za-z0-9]', password))
    has_repeat    = _has_repeated_chars(password)
    has_sequence  = _has_sequential_chars(password)
    is_common     = password.lower() in COMMON_PASSWORDS
    is_dictionary = _is_dictionary_word(password)

    checks = {
        "length_ok"   : length >= 12,          # NIST recommends ≥ 12
        "has_upper"   : has_upper,
        "has_lower"   : has_lower,
        "has_digit"   : has_digit,
        "has_special" : has_special,
        "no_repeat"   : not has_repeat,
        "no_sequence" : not has_sequence,
        "not_common"  : not is_common,
        "not_dict"    : not is_dictionary,
    }

    # -----------------------------------------------------------------------
    # 2. Character Statistics
    # -----------------------------------------------------------------------
    char_stats = {
        "length"  : length,
        "upper"   : sum(1 for c in password if c.isupper()),
        "lower"   : sum(1 for c in password if c.islower()),
        "digits"  : sum(1 for c in password if c.isdigit()),
        "special" : sum(1 for c in password if not c.isalnum()),
    }

    # -----------------------------------------------------------------------
    # 3. Entropy Calculation  (Shannon entropy / bits of randomness)
    # -----------------------------------------------------------------------
    # Entropy = log2( charset_size ^ length )
    # We infer charset_size from which character categories are used.
    charset_size = 0
    if has_lower  : charset_size += 26
    if has_upper  : charset_size += 26
    if has_digit  : charset_size += 10
    if has_special: charset_size += 32   # approximate special character count

    # Fallback if password uses only one type
    if charset_size == 0:
        charset_size = 26

    entropy = length * math.log2(charset_size)

    # Penalty: repeated/sequential patterns halve effective entropy
    if has_repeat or has_sequence:
        entropy *= 0.75

    # -----------------------------------------------------------------------
    # 4. Score Calculation  (0–100)
    # -----------------------------------------------------------------------
    score = 0

    # --- Length points (up to 30) ---
    if length >= 8:  score += 10
    if length >= 12: score += 10
    if length >= 16: score += 10

    # --- Character diversity (up to 40) ---
    if has_upper  : score += 10
    if has_lower  : score += 10
    if has_digit  : score += 10
    if has_special: score += 10

    # --- Pattern penalties ---
    if has_repeat   : score -= 10
    if has_sequence : score -= 10

    # --- Instant-fail penalties ---
    if is_common    : score = min(score, 5)
    if is_dictionary: score = min(score, 15)

    # --- Entropy bonus/penalty (up to 30) ---
    if   entropy >= 80: score += 30
    elif entropy >= 60: score += 20
    elif entropy >= 40: score += 10
    elif entropy >= 25: score += 5
    else:               score -= 5

    # Clamp to [0, 100]
    score = max(0, min(100, score))

    # -----------------------------------------------------------------------
    # 5. Strength Label + Color
    # -----------------------------------------------------------------------
    strength, color = _score_to_strength(score)

    # -----------------------------------------------------------------------
    # 6. Crack Time Estimates
    # -----------------------------------------------------------------------
    search_space = charset_size ** length
    # If flagged common/dictionary, crack is essentially instant
    if is_common or is_dictionary:
        search_space = 1

    crack_times = {
        "online_throttled" : _format_time(search_space / ONLINE_ATTACK_SPEED),
        "offline_fast_gpu" : _format_time(search_space / OFFLINE_ATTACK_SPEED),
    }

    # -----------------------------------------------------------------------
    # 7. Weaknesses + Suggestions
    # -----------------------------------------------------------------------
    weaknesses, suggestions = _build_feedback(
        password, checks, length, entropy,
        is_common, is_dictionary, has_repeat, has_sequence
    )

    return {
        "score"      : score,
        "strength"   : strength,
        "color"      : color,
        "entropy"    : round(entropy, 2),
        "crack_times": crack_times,
        "checks"     : checks,
        "weaknesses" : weaknesses,
        "suggestions": suggestions,
        "char_stats" : char_stats,
    }


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------

def _has_repeated_chars(password: str) -> bool:
    """
    Return True if any character appears 3+ times consecutively.
    e.g. "aaa", "111", "!!!!"
    """
    for i in range(len(password) - 2):
        if password[i] == password[i+1] == password[i+2]:
            return True
    return False


def _has_sequential_chars(password: str) -> bool:
    """
    Return True if there are 3+ consecutive characters in alphabetical
    or numerical order (forward or backward).
    Examples:  "abc", "xyz", "123", "987", "qwerty"
    """
    p = password.lower()
    for i in range(len(p) - 2):
        c1, c2, c3 = ord(p[i]), ord(p[i+1]), ord(p[i+2])
        # Ascending sequence
        if c2 == c1 + 1 and c3 == c2 + 1:
            return True
        # Descending sequence
        if c2 == c1 - 1 and c3 == c2 - 1:
            return True
    return False


def _is_dictionary_word(password: str) -> bool:
    """
    Return True if the password (ignoring case and simple l33t substitutions)
    matches a common English dictionary word.
    """
    p = password.lower()
    # Reverse common leet-speak substitutions so "p@ssw0rd" → "password"
    leet_map = str.maketrans("@013", "aoie")
    normalized = p.translate(leet_map).replace(" ", "")
    return normalized in DICTIONARY_WORDS or p in DICTIONARY_WORDS


def _score_to_strength(score: int) -> tuple[str, str]:
    """Map numeric score to (label, hex color)."""
    if   score >= 80: return ("Very Strong", "#00e676")  # bright green
    elif score >= 60: return ("Strong",      "#69f0ae")  # light green
    elif score >= 40: return ("Medium",      "#ffd740")  # amber
    elif score >= 20: return ("Weak",        "#ff6d00")  # orange
    else:             return ("Very Weak",   "#f44336")  # red


def _format_time(seconds: float) -> str:
    """
    Convert a number of seconds into a human-readable string.
    Examples: "3 minutes", "47 years", "Instantly"
    """
    if seconds < 1:
        return "Instantly"

    minutes = seconds / 60
    hours   = minutes / 60
    days    = hours   / 24
    years   = days    / 365.25

    if   years   > 1_000_000_000: return "Longer than the age of the universe"
    elif years   > 1_000_000:     return f"{years/1_000_000:.1f} million years"
    elif years   > 1_000:         return f"{years/1_000:.1f} thousand years"
    elif years   >= 1:            return f"{years:.1f} year{'s' if years >= 2 else ''}"
    elif days    >= 1:            return f"{days:.1f} day{'s' if days >= 2 else ''}"
    elif hours   >= 1:            return f"{hours:.1f} hour{'s' if hours >= 2 else ''}"
    elif minutes >= 1:            return f"{minutes:.1f} minute{'s' if minutes >= 2 else ''}"
    else:                         return f"{seconds:.0f} second{'s' if seconds >= 2 else ''}"


def _build_feedback(
    password, checks, length, entropy,
    is_common, is_dictionary, has_repeat, has_sequence
) -> tuple[list, list]:
    """
    Build lists of plain-English weakness descriptions and actionable suggestions.
    """
    weaknesses  = []
    suggestions = []

    if is_common:
        weaknesses.append("🚨 This is one of the most commonly used passwords in the world — it will be cracked in milliseconds.")
        suggestions.append("Never use dictionary words or well-known passwords. Start from scratch with a random phrase.")

    if is_dictionary:
        weaknesses.append("📖 Your password is (or closely resembles) a common dictionary word, even with letter substitutions.")
        suggestions.append("Avoid simple word-based passwords. Mix unrelated words or use a random passphrase of 4+ words.")

    if length < 8:
        weaknesses.append(f"📏 Too short ({length} characters). Minimum recommended length is 12.")
        suggestions.append("Use at least 12 characters. Every extra character multiplies the cracking time exponentially.")
    elif length < 12:
        weaknesses.append(f"📏 Moderate length ({length} characters). 12 or more is recommended.")
        suggestions.append("Extend your password to at least 12 characters for significantly better security.")

    if not checks["has_upper"]:
        weaknesses.append("🔠 No uppercase letters — reduces the character set attackers must search.")
        suggestions.append("Add at least one uppercase letter (A–Z) to increase complexity.")

    if not checks["has_lower"]:
        weaknesses.append("🔡 No lowercase letters.")
        suggestions.append("Include lowercase letters to diversify your character set.")

    if not checks["has_digit"]:
        weaknesses.append("🔢 No numbers — missing an entire character category.")
        suggestions.append("Include at least one digit (0–9).")

    if not checks["has_special"]:
        weaknesses.append("💥 No special characters — these are the hardest for crackers to handle.")
        suggestions.append("Add special characters like !@#$%^&*()-_=+ to dramatically raise complexity.")

    if has_repeat:
        weaknesses.append("🔁 Repeated characters detected (e.g. 'aaa', '111') — this reduces effective entropy.")
        suggestions.append("Avoid repeating the same character three or more times in a row.")

    if has_sequence:
        weaknesses.append("➡️ Sequential characters detected (e.g. 'abc', '123', 'xyz') — these appear in every cracker wordlist.")
        suggestions.append("Replace sequential patterns with random characters or unrelated symbol combinations.")

    if entropy < 40:
        weaknesses.append(f"📉 Very low entropy ({entropy:.1f} bits) — password is statistically predictable.")
        suggestions.append("Aim for at least 60 bits of entropy by using longer passwords with diverse character sets.")

    # If no weaknesses found, the password is strong
    if not weaknesses:
        weaknesses.append("✅ No significant weaknesses detected!")
        suggestions.append("Keep using unique passwords for every account and consider a password manager.")

    return weaknesses, suggestions


def _empty_result() -> dict:
    """Return a safe default result for an empty password input."""
    return {
        "score"      : 0,
        "strength"   : "Very Weak",
        "color"      : "#f44336",
        "entropy"    : 0.0,
        "crack_times": {"online_throttled": "Instantly", "offline_fast_gpu": "Instantly"},
        "checks"     : {},
        "weaknesses" : ["Password is empty."],
        "suggestions": ["Enter a password to analyze."],
        "char_stats" : {"length": 0, "upper": 0, "lower": 0, "digits": 0, "special": 0},
    }
