import re        # regex checks
import math      # math.log2
import time      # optional if you want timing (not used heavily here)

# Some common passwords (all lowercase for easy comparison)
Common_Password = {
    "password", "123456", "123456789", "qwerty", "abc123", "letmein",
    "monkey", "11111", "admin"
}

def has_lower(password):
    # r'' is a raw string literal: avoids needing to escape backslashes in regex
    return bool(re.search(r'[a-z]', password))

def has_upper(password):
    return bool(re.search(r'[A-Z]', password))

def has_digit(password):
    return bool(re.search(r'\d', password))

def has_special(password):
    # a simpler, explicit set of common punctuation characters
    return bool(re.search(r'[!@#$%^&*()\[\]\-+_=;:\'",.<>/?\\`~|{}]', password))

def check_common(password):
    # compare lowercase password against known-common set
    return password.lower() in Common_Password

def estimate_entropy(password):
    """
    Estimate entropy in bits using:
        entropy = length * log2(character_space)
    character_space approximated from presence of categories.
    """
    charset = 0
    if has_lower(password):
        charset += 26
    if has_upper(password):
        charset += 26
    if has_digit(password):
        charset += 10
    if has_special(password):
        # approximate number of special chars allowed
        charset += 32

    if charset == 0:
        return 0.0

    # FIX: use 'charset' (not misspelled) and math.log2(charset)
    entropy_per_char = math.log2(charset)
    entropy = len(password) * entropy_per_char
    return entropy

def estimate_crack_time_seconds(entropy_bits, guesses_per_second=1e9):
    """
    Estimate average time (in seconds) to crack given entropy.
    Assumes uniform distribution of bit-strings: #possible = 2^entropy.
    Average guesses needed ~ half of possible space.
    """
    if entropy_bits <= 0:
        return 0.0

    possible_passwords = 2 ** entropy_bits
    average_guesses = possible_passwords / 2.0
    seconds = average_guesses / float(guesses_per_second)
    return seconds

def human_readable_time(seconds):
    """
    Convert seconds to a readable string. Handles seconds -> minutes -> hours -> days -> years.
    """
    if seconds < 1:
        return f"{seconds:.2f} seconds"

    minute = 60
    hour = minute * 60
    day = hour * 24
    year = day * 365

    years = int(seconds // year)
    seconds %= year
    days = int(seconds // day)
    seconds %= day
    hours = int(seconds // hour)
    seconds %= hour
    minutes = int(seconds // minute)
    secs = int(seconds % minute)

    parts = []
    if years:
        parts.append(f"{years} year{'s' if years > 1 else ''}")
    if days:
        parts.append(f"{days} day{'s' if days > 1 else ''}")
    if hours:
        parts.append(f"{hours} hour{'s' if hours > 1 else ''}")
    if minutes:
        parts.append(f"{minutes} minute{'s' if minutes > 1 else ''}")
    if secs or not parts:
        parts.append(f"{secs} second{'s' if secs > 1 else ''}")

    return ", ".join(parts)

def password_strength_score(password):
    """
    Score from 0..5 (one point for each of: length>=8, mixed case, digit, special, not common)
    Also return suggestions to improve.
    """
    score = 0
    suggestions = []

    if len(password) >= 8:
        score += 1
    else:
        suggestions.append("Make your password at least 8 characters long.")

    if has_lower(password) and has_upper(password):
        score += 1
    else:
        suggestions.append("Use both lowercase and uppercase letters.")

    if has_digit(password):
        score += 1
    else:
        suggestions.append("Include at least one digit (0-9).")

    if has_special(password):
        score += 1
    else:
        suggestions.append("Include at least one special character like !@#$%^&*.")

    if not check_common(password) and len(password) > 0:
        score += 1
    else:
        suggestions.append("Avoid common or easily guessable passwords (e.g., 'password', '123456').")

    return score, suggestions

def evaluate_password(password, guesses_per_second=1e9):
    """
    Combine everything and return a result dict:
      - score 0..5
      - label: Weak / Moderate / Strong
      - entropy_bits
      - crack_time_seconds
      - crack_time_human
      - suggestions
    """
    score, suggestions = password_strength_score(password)
    entropy = estimate_entropy(password)
    crack_seconds = estimate_crack_time_seconds(entropy, guesses_per_second)

    if score == 5 and entropy >= 60:
        label = "Strong"
    elif score >= 3 and entropy >= 40:
        label = "Moderate"
    else:
        label = "Weak"

    return {
        "score": score,
        "label": label,
        "entropy_bits": entropy,
        "crack_time_seconds": crack_seconds,
        "crack_time_human": human_readable_time(crack_seconds),
        "suggestions": suggestions
    }

def main():
    print("====================================================")
    print("           🔐 PASSWORD STRENGTH CHECKER            ")
    print("====================================================")

    pwd = input("Enter a password to test: ")

    result = evaluate_password(pwd, guesses_per_second=1e9)

    print("\n-------------- RESULT -------------")
    print(f"Password: {'*' * len(pwd)} (Length = {len(pwd)})")
    print(f"Score (0-5): {result['score']}")
    print(f"Strength Level: {result['label']}")
    print(f"Estimated Entropy: {result['entropy_bits']:.2f} bits")
    print(f"Time to crack (at 1e9 guesses/sec): {result['crack_time_human']}")

    print("\nSuggestions:")
    if result["suggestions"]:
        for s in result["suggestions"]:
            print("-", s)
    else:
        print("- ✅ Your password meets all suggested strength rules!")

if __name__ == "__main__":
    main()
