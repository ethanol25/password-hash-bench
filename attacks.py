import itertools
import string
import time
from typing import Dict, Any, Optional

import config
from hasher import verify_password

def dictionary_attack(
    hash: str,
    algorithm: str,
    timeout_sec: Optional[float] = None,
    max_words: Optional[int] = None
) -> Dict[str, Any]:
    attempts = 0
    start = time.perf_counter()

    with open(config.WORDLIST_FILE, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            candidate = line.strip()
            if not candidate:
                continue
            attempts += 1
            if verify_password(candidate, hash, algorithm):
                elapsed_ms = time.perf_counter() - start
                return {
                    "cracked": True,
                    "password": candidate,
                    "attempts": attempts,
                    "time_ms": elapsed_ms * 1000,
                    "rate_hps": attempts / elapsed_ms if elapsed_ms > 0 else 0,
                    "timeout": False
                }

            # Stop if the word limit is reached
            if max_words and attempts >= max_words:
                break

            # Stop if the time limit is reached
            if timeout_sec and (time.perf_counter() - start) >= timeout_sec:
                elapsed_ms = time.perf_counter() - start
                return {
                    "cracked": False,
                    "password": None,
                    "attempts": attempts,
                    "time_ms": elapsed_ms * 1000,
                    "rate_hps": attempts / elapsed_ms if elapsed_ms > 0 else 0,
                    "timeout": True
                }

    elapsed_ms = time.perf_counter() - start
    return {
        "cracked": False,
        "password": None,
        "attempts": attempts,
        "time_ms": elapsed_ms * 1000,
        "rate_hps": attempts / elapsed_ms if elapsed_ms > 0 else 0,
        "timeout": False
    }

def brute_force_attack(
    stored_hash: str,
    algorithm: str,
    max_length: int = 3,
    charset: str = string.ascii_lowercase,
    timeout_sec: Optional[float] = 30.0
) -> Dict[str, Any]:
    attempts = 0
    start = time.perf_counter()

    for length in range(1, max_length + 1):
        for combo in itertools.product(charset, repeat=length):
            candidate = "".join(combo)
            attempts += 1

            if verify_password(candidate, stored_hash, algorithm):
                elapsed_ms = time.perf_counter() - start
                return {
                    "cracked": True,
                    "password": candidate,
                    "attempts": attempts,
                    "time_ms": elapsed_ms * 1000,
                    "rate_hps": attempts / elapsed_ms if elapsed_ms > 0 else 0,
                    "timeout": False
                }

            if timeout_sec and (time.perf_counter() - start) >= timeout_sec:
                elapsed_ms = time.perf_counter() - start
                return {
                    "cracked": False,
                    "password": None,
                    "attempts": attempts,
                    "time_ms": elapsed_ms * 1000,
                    "rate_hps": attempts / elapsed_ms if elapsed_ms > 0 else 0,
                    "timeout": True
                }
    elapsed_ms = time.perf_counter() - start
    return {
        "cracked": False,
        "password": None,
        "attempts": attempts,
        "time_ms": elapsed_ms * 1000,
        "rate_hps": attempts / elapsed_ms if elapsed_ms > 0 else 0,
        "timeout": False
    }