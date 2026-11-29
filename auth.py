import json
import time
from typing import Dict, Any, Tuple

import config
from hasher import hash_password, verify_password

def load_users() -> Dict[str, Dict[str, Any]]:
    config.DATA_DIR.mkdir(exist_ok=True)
    if not config.USERS_FILE.exists():
        return {}
    with open(config.USERS_FILE, "r", encoding="utf-8") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return {}

def save_users(user: Dict[str, Dict[str, Any]]) -> None:
    config.DATA_DIR.mkdir(exist_ok=True)
    with open(config.USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(user, f, indent=4)

def register_user(username: str, password: str, algorithm: str) -> float:
    users = load_users()
    algo = algorithm.lower()

    start = time.perf_counter()
    hash = hash_password(password, algo)
    elapsed_ms = (time.perf_counter() - start) * 1000

    users[username] = {
        "algorithm": algo,
        "hash": hash
    }
    save_users(users)
    return elapsed_ms

def auth_user(username: str, password: str) -> Tuple[bool, float, str]:
    users = load_users()
    if username not in users:
        return False, 0.0, "Not Found"

    record = users[username]
    algo = record["algorithm"]
    stored_hash = record["hash"]

    start = time.perf_counter()
    is_valid = verify_password(password, stored_hash, algo)
    elapsed_ms = (time.perf_counter() - start) * 1000

    return is_valid, elapsed_ms, algo