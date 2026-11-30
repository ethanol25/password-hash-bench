import csv
import secrets
import string
from pathlib import Path

import config
from hasher import hash_password
from generator import generate_password
from attacks import dictionary_attack, brute_force_attack

ALGORITHMS = ["sha256", "bcrypt", "argon2id"]

# How long to let each attack run before giving up
DICT_TIMEOUT_SEC = 10
BRUTE_TIMEOUT_SEC = 10
BRUTE_MAX_LENGTH = 4

def get_common_password() -> str:
    # Grab a random password from near the top of the wordlist (common passwords)
    with open(config.WORDLIST_FILE, "r", encoding="utf-8", errors="ignore") as f:
        top_words = [next(f).strip() for _ in range(100)]
    return secrets.choice(top_words)

def get_password_types() -> dict:
    return {
        "common_word": get_common_password(),
        "lower6": "".join(secrets.choice(string.ascii_lowercase) for _ in range(6)),
        "mixed8": generate_password(length=8, use_symbols=False),
        "full12": generate_password(length=12),
    }

def run_one(password: str, algorithm: str) -> dict:
    hashed = hash_password(password, algorithm)

    dict_result = dictionary_attack(hashed, algorithm, timeout_sec=DICT_TIMEOUT_SEC)
    brute_result = brute_force_attack(
        hashed, algorithm,
        max_length=BRUTE_MAX_LENGTH,
        charset=string.ascii_lowercase,
        timeout_sec=BRUTE_TIMEOUT_SEC
    )

    return {
        "dict_cracked": dict_result["cracked"],
        "dict_time_ms": dict_result["time_ms"],
        "dict_attempts": dict_result["attempts"],
        "brute_cracked": brute_result["cracked"],
        "brute_time_ms": brute_result["time_ms"],
        "brute_attempts": brute_result["attempts"],
    }

def average_runs(runs: list) -> dict:
    # Average the numeric fields, keep cracked as "ever cracked" across repeats
    n = len(runs)
    avg = {
        "dict_cracked": any(r["dict_cracked"] for r in runs),
        "dict_time_ms": sum(r["dict_time_ms"] for r in runs) / n,
        "dict_attempts": sum(r["dict_attempts"] for r in runs) / n,
        "brute_cracked": any(r["brute_cracked"] for r in runs),
        "brute_time_ms": sum(r["brute_time_ms"] for r in runs) / n,
        "brute_attempts": sum(r["brute_attempts"] for r in runs) / n,
    }
    return avg

def run_all_benchmarks(repeats: int = 3) -> list:
    password_types = get_password_types()
    rows = []

    for algorithm in ALGORITHMS:
        for ptype, password in password_types.items():
            print(f"Running {algorithm} / {ptype} ...")
            runs = [run_one(password, algorithm) for _ in range(repeats)]
            avg = average_runs(runs)
            avg["algorithm"] = algorithm
            avg["password_type"] = ptype
            avg["password_len"] = len(password)
            rows.append(avg)

    return rows

def write_csv(rows: list, out_path: str = "results.csv") -> None:
    fieldnames = [
        "algorithm", "password_type", "password_len",
        "dict_cracked", "dict_time_ms", "dict_attempts",
        "brute_cracked", "brute_time_ms", "brute_attempts",
    ]
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    print(f"\nWrote {len(rows)} rows to {out_path}")

if __name__ == "__main__":
    rows = run_all_benchmarks(repeats=3)
    write_csv(rows)
