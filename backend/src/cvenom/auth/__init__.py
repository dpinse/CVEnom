import hashlib


def sha256_hex(raw: str) -> str:
    """How every stored token (refresh, ticket, invite, recovery code) is hashed."""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
