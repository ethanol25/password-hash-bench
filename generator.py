import secrets
import string

def generate_password(
        length: int = 12,
        use_upper: bool = True,
        use_digits: bool = True,
        use_symbols: bool = True
) -> str:
    if length < 1:
        raise ValueError("Password length can not be less than 1")

    alphabet = string.ascii_lowercase
    if use_upper:
        alphabet += string.ascii_uppercase
    if use_digits:
        alphabet += string.digits
    if use_symbols:
        alphabet += string.punctuation

    return "".join(secrets.choice(alphabet) for _ in range(length))