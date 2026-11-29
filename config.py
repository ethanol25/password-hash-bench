from pathlib import Path

DATA_DIR = Path(__file__).parent / "data"
USERS_FILE = DATA_DIR / "users.json"
WORDLIST_FILE = DATA_DIR / "wordlist.txt"

BCRYPT_ROUNDS = 12
ARGON2_TIME_COST = 2
ARGON2_MEMORY_COST = 65536 ## 64 MiB
ARGON2_PARALLELISM = 2