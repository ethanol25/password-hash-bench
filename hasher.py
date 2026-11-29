import hashlib
import hmac
import os
import bcrypt
from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError

import config

passhash = PasswordHasher(
    time_cost=config.ARGON2_TIME_COST,
    memory_cost=config.ARGON2_MEMORY_COST,
    parallelism=config.ARGON2_PARALLELISM,
    type=Type.ID
)

def hash_password(password: str, algorithm: str) -> str:
    algo = algorithm.lower()
    if algo == "sha256":
        salt = os.urandom(16).hex()
        digest = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
        return f"{salt}${digest}"
    elif algo == "bcrypt":
        salt = bcrypt.gensalt(rounds=config.BCRYPT_ROUNDS)
        hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
        return hashed.decode("utf-8")
    elif algo == "argon2id":
        return passhash.hash(password)
    else:
        raise ValueError(f"Unsupported hashing algorithm: {algorithm}")

def verify_password(password: str, hashed: str, algorithm: str) -> bool:
    algo = algorithm.lower()

    if algo == "sha256":
        try:
            salt, expected_digest = hashed.split("$", 1)
        except ValueError:
            return False
        digest = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
        return hmac.compare_digest(digest, expected_digest) ## constant time comparison to prevent timing attacks

    elif algo == "bcrypt":
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))

    elif algo == "argon2id":
        try:
            return passhash.verify(hashed, password)
        except VerifyMismatchError:
            return False

    else:
        return ValueError(f"Unsupported hashing algorithm: {algorithm}")
