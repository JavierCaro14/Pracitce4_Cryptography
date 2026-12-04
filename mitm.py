import hashlib
from rsa import generate_keypair, sign, verify
from dh import safe_prime, dh_keypair, dh_shared


def derive_key(secret: int) -> bytes:
    """Derives a 32-byte key from an integer shared secret via SHA-256."""
    secret_bytes = secret.to_bytes((secret.bit_length() + 7) // 8 or 1, "big")
    return hashlib.sha256(secret_bytes).digest()


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """XORs data (up to 32 bytes) with key."""
    if len(data) > len(key):
        raise ValueError("Data length cannot exceed key length (32 bytes)")
    return bytes(a ^ b for a, b in zip(data, key))


def hash_int_mod_n(val: int, n: int) -> int:
    """Computes H(val) = SHA-256(val) reduced modulo n."""
    val_bytes = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
    digest = hashlib.sha256(val_bytes).digest()
    return int.from_bytes(digest, "big") % n


class Party:
    def __init__(self, name: str, p: int, g: int, rsa_keypair=None):
        self.name = name
        self.p = p
        self.g = g
        self.priv, self.pub = dh_keypair(p, g)
        self.key: bytes | None = None

        if rsa_keypair:
            self.rsa_pub, self.rsa_priv = rsa_keypair
        else:
            self.rsa_pub, self.rsa_priv = None, None

    def send_public(self) -> int:
        return self.pub

    def send_signed_public(self) -> tuple[int, int]:
        assert self.rsa_priv is not None and self.rsa_pub is not None
        n, _ = self.rsa_pub
        h = hash_int_mod_n(self.pub, n)
        sig = sign(self.rsa_priv, h)
        return self.pub, sig

    def establish_secret(self, other_pub: int) -> None:
        secret = dh_shared(self.p, other_pub, self.priv)
        self.key = derive_key(secret)

    def establish_authenticated_secret(self, other_pub: int, sig: int, peer_rsa_pub: tuple[int, int]) -> None:
        n, _ = peer_rsa_pub
        h = hash_int_mod_n(other_pub, n)
        if not verify(peer_rsa_pub, h, sig):
            raise ValueError(f"[{self.name}] SECURITY ALERT: Signature verification failed! MitM detected.")
        self.establish_secret(other_pub)

    def send_message(self, plaintext: bytes) -> bytes:
        assert self.key is not None
        return xor_bytes(plaintext, self.key)

    def receive_message(self, ciphertext: bytes) -> bytes:
        assert self.key is not None
        return xor_bytes(ciphertext, self.key)


class Mallory:
    def __init__(self, p: int, g: int):
        self.p = p
        self.g = g
        self.priv_for_alice, self.pub_for_alice = dh_keypair(p, g)
        self.priv_for_bob, self.pub_for_bob = dh_keypair(p, g)
        self.key_alice: bytes | None = None
        self.key_bob: bytes | None = None

    def intercept_from_alice(self, alice_pub: int) -> int:
        secret_a = dh_shared(self.p, alice_pub, self.priv_for_alice)
        self.key_alice = derive_key(secret_a)
        return self.pub_for_bob

    def intercept_from_bob(self, bob_pub: int) -> int:
        secret_b = dh_shared(self.p, bob_pub, self.priv_for_bob)
        self.key_bob = derive_key(secret_b)
        return self.pub_for_alice

    def relay_ciphertext(self, ct_from_alice: bytes) -> tuple[bytes, bytes]:
        assert self.key_alice is not None and self.key_bob is not None
        intercepted_pt = xor_bytes(ct_from_alice, self.key_alice)
        ct_for_bob = xor_bytes(intercepted_pt, self.key_bob)
        return intercepted_pt, ct_for_bob
