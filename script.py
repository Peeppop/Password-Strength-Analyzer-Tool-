import re
import string
import secrets
import hashlib
import sqlite3
from datetime import datetime

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123",
    "monkey", "1234567", "letmein", "trustno1", "dragon",
    "baseball", "iloveyou", "master", "sunshine", "ashley",
    "bailey", "shadow", "123123", "654321", "superman",
    "qazwsx", "michael", "football"
}

def evaluate_password(password: str) -> dict:
    """
    Returns a dictionary with:
      - score: 0 (Very Weak) .. 4 (Very Strong)
      - reasons: list of positive points
      - warnings: list of weaknesses
      - entropy_estimate: rough entropy in bits
    """
    score = 0
    reasons = []
    warnings = []
    
    length = len(password)
    if length >= 12:
        score += 1
        reasons.append("Length ≥ 12 characters (great)")
    elif length >= 8:
        score += 1
        reasons.append("Length ≥ 8 characters (good)")
    else:
        warnings.append("Too short (minimum 8 characters recommended)")

    has_upper = bool(re.search(r"[A-Z]", password))
    has_lower = bool(re.search(r"[a-z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^A-Za-z0-9]", password))
    
    varieties = sum([has_upper, has_lower, has_digit, has_symbol])
    if varieties >= 3:
        score += 1
        reasons.append("Uses at least 3 character types (upper, lower, digit, symbol)")
    elif varieties == 2:
        warnings.append("Only 2 character types used – add more variety")
    else:
        warnings.append("Only 1 character type – mix letters, digits, symbols")

    lower_pwd = password.lower()
    common_patterns = [
        r"1234", r"abcd", r"qwerty", r"asdf", r"zxcv",
        r"password", r"admin", r"welcome", r"letmein"
    ]
    pattern_found = False
    for pat in common_patterns:
        if pat in lower_pwd:
            warnings.append(f"Contains common pattern: '{pat}'")
            pattern_found = True
            break
    if re.search(r"(.)\1{2,}", password):
        warnings.append("Repeated characters (e.g., 'aaa')")
        pattern_found = True

    if not pattern_found:
        reasons.append("No obvious keyboard walks or sequential patterns")
        if length >= 10:
            score += 0.5

    if lower_pwd in COMMON_PASSWORDS:
        warnings.append("This is a very common, easily guessed password")
        score = max(0, score - 2)
    else:
        reasons.append("Not in the top‑25 most common passwords list")

    score = max(0, min(4, int(score)))
    
    pool = 0
    if has_lower: pool += 26
    if has_upper: pool += 26
    if has_digit: pool += 10
    if has_symbol: pool += 32
    if pool == 0:
        pool = 1
    import math
    entropy = length * math.log2(pool) if length > 0 else 0

    if lower_pwd in COMMON_PASSWORDS:
        entropy = min(entropy, 10)

    return {
        "score": score,
        "reasons": reasons,
        "warnings": warnings,
        "entropy_estimate": round(entropy, 1)
    }

def score_label(score: int) -> str:
    labels = {0: "Very Weak", 1: "Weak", 2: "Fair", 3: "Strong", 4: "Very Strong"}
    return labels.get(score, "Unknown")

def generate_strong_passphrase(word_count=4):
    """XKCD‑style passphrase: random words from a small list."""
    words = [
        "correct", "horse", "battery", "staple", "apple", "book",
        "chair", "dance", "eagle", "flower", "grape", "happy",
        "ice", "jungle", "kite", "lemon", "moon", "night",
        "orange", "piano", "queen", "river", "sun", "tree",
        "umbrella", "violet", "water", "xray", "yellow", "zebra"
    ]
    chosen = [secrets.choice(words) for _ in range(word_count)]
    passphrase = "-".join(chosen)
    suffix = secrets.choice(string.digits) + secrets.choice("!@#$%^&*")
    return passphrase + suffix

def generate_random_char_password(length=16):
    """Generate a fully random password from all printable characters."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return ''.join(secrets.choice(alphabet) for _ in range(length))

DB_NAME = "password_history.db"

def init_db():
    """Create table if not exists. Stores salted hash of the password."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            timestamp TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

def hash_password(password: str, salt: str = None) -> tuple:
    """
    Hash password with SHA‑256 + salt.
    Returns (salt, hash_hex). For a real system, use bcrypt/scrypt.
    """
    if salt is None:
        salt = secrets.token_hex(16)
    salted = salt + password
    hashed = hashlib.sha256(salted.encode()).hexdigest()
    return salt, hashed

def store_password(username: str, password: str):
    """Store a new password hash in history (plaintext never saved)."""
    salt, pw_hash = hash_password(password)
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO history (username, password_hash, timestamp) VALUES (?, ?, ?)",
        (username, pw_hash, datetime.now().isoformat())
    )
    conn.commit()
    conn.close()
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE history SET password_hash = ? WHERE id = (SELECT MAX(id) FROM history WHERE username = ?)",
        (f"{salt}:{pw_hash}", username)
    )
    conn.commit()
    conn.close()

def check_password_reuse(username: str, new_password: str) -> bool:
    """
    Return True if the new password matches any past password for the user.
    """
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT password_hash FROM history WHERE username = ? ORDER BY id DESC",
        (username,)
    )
    rows = cursor.fetchall()
    conn.close()
    
    for (stored,) in rows:
        if ":" in stored:
            salt, old_hash = stored.split(":", 1)
        else:
            salt = ""
            old_hash = stored
        _, new_hash = hash_password(new_password, salt)
        if new_hash == old_hash:
            return True
    return False

def main():
    init_db()
    print("🔐 Password Strength Analyzer\n")
    username = input("Enter your username (or leave blank to skip history check): ").strip()
    password = input("Enter a password to analyze: ")

    result = evaluate_password(password)
    
    print("\n--- Evaluation ---")
    print(f"Score: {result['score']}/4 ({score_label(result['score'])})")
    print(f"Estimated entropy: ~{result['entropy_estimate']} bits")
    print("\n✅ Strengths:")
    for r in result["reasons"]:
        print("  +", r)
    if result["warnings"]:
        print("\n⚠️  Warnings:")
        for w in result["warnings"]:
            print("  -", w)

    reuse = False
    if username:
        reuse = check_password_reuse(username, password)
        if reuse:
            print("\n🚫 WARNING: You have used this password before! Choose a new one.")
        else:
            print("\n✅ Password not found in your history.")

    if result["score"] < 4:
        print("\n--- Stronger Suggestions ---")
        suggestion1 = generate_strong_passphrase(4)
        suggestion2 = generate_random_char_password(16)
        print("Option 1 (Passphrase):", suggestion1)
        print("Option 2 (Random)     :", suggestion2)

    if username:
        save = input("\nSave this password to your history? (y/n): ").lower()
        if save == 'y':
            store_password(username, password)
            print("Password hash stored securely (plaintext never saved).")

if __name__ == "__main__":
    main()