import secrets
from rsa import is_probable_prime, random_prime


def safe_prime(bits: int) -> int:
    """p = 2q + 1 with p and q both prime. Uses your own is_probable_prime."""
    if bits < 3:
        raise ValueError("Bit length must be at least 3")

    while True:
        # q must have (bits - 1) bits so that p = 2q + 1 has `bits` bits
        q = random_prime(bits - 1)
        p = 2 * q + 1
        if p.bit_length() == bits and is_probable_prime(p):
            return p


def dh_keypair(p: int, g: int) -> tuple[int, int]:
    """Returns (private, public) Diffie-Hellman keypair."""
    # Private key sampled from [2, p - 2]
    private = secrets.randbelow(p - 3) + 2
    public = pow(g, private, p)
    return private, public


def dh_shared(p: int, other_public: int, mine_private: int) -> int:
    """Computes the shared Diffie-Hellman secret, rejecting invalid public values."""
    if not (2 <= other_public <= p - 2):
        raise ValueError(f"Invalid public key: must be in range [2, {p - 2}]")
    return pow(other_public, mine_private, p)