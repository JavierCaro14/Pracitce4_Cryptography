import math
import secrets

# Small primes for fast trial division before running Miller-Rabin
SMALL_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151,
    157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233,
    239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317,
    331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419,
    421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503,
    509, 521, 523, 541, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607,
    613, 617, 619, 631, 641, 643, 647, 653, 659, 661, 673, 677, 683, 691, 701,
    709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797, 809, 811,
    821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911,
    919, 929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997
]


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Iterative Extended Euclidean Algorithm returning (gcd, x, y)."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t

    return old_r, old_s, old_t


def modinv(a: int, m: int) -> int:
    """Modular multiplicative inverse of a modulo m using your own extended_gcd."""
    g, x, _ = extended_gcd(a, m)
    if g != 1:
        raise ValueError(f"Modular inverse does not exist for {a} mod {m}")
    return x % m


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller–Rabin primality test, after trial division by small primes."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False

    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    r = 0
    d = n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def random_prime(bits: int) -> int:
    """A random prime of exactly `bits` bits using secrets."""
    if bits < 2:
        raise ValueError("Bit length must be at least 2")

    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1)) | 1

        if is_probable_prime(candidate):
            return candidate


def generate_keypair(bits: int = 2048, e: int = 65537) -> tuple[tuple[int, int], tuple[int, int]]:
    """Returns ((n, e), (n, d)). d comes from YOUR modinv."""
    p_bits = bits // 2
    q_bits = bits - p_bits

    while True:
        p = random_prime(p_bits)
        q = random_prime(q_bits)

        if p == q:
            continue

        n = p * q
        if n.bit_length() != bits:
            continue

        phi = (p - 1) * (q - 1)

        if math.gcd(e, phi) == 1:
            d = modinv(e, phi)
            return ((n, e), (n, d))


def encrypt(pub: tuple[int, int], m: int) -> int:
    """Encrypts integer message m using public key (n, e)."""
    n, e = pub
    if not (0 <= m < n):
        raise ValueError(f"Message must satisfy 0 <= m < {n}")
    return pow(m, e, n)


def decrypt(priv: tuple[int, int], c: int) -> int:
    """Decrypts integer ciphertext c using private key (n, d)."""
    n, d = priv
    if not (0 <= c < n):
        raise ValueError(f"Ciphertext must satisfy 0 <= c < {n}")
    return pow(c, d, n)


def sign(priv: tuple[int, int], m: int) -> int:
    """Signs integer message m using private key (n, d)."""
    n, d = priv
    if not (0 <= m < n):
        raise ValueError(f"Message must satisfy 0 <= m < {n}")
    return pow(m, d, n)


def verify(pub: tuple[int, int], m: int, s: int) -> bool:
    """Verifies signature s against message m using public key (n, e)."""
    n, e = pub
    if not (0 <= m < n) or not (0 <= s < n):
        return False
    return pow(s, e, n) == m


def forge_product(pub: tuple[int, int], m1: int, s1: int, m2: int, s2: int) -> tuple[int, int]:
    """Given valid signatures s1 on m1 and s2 on m2, returns (m, s): a valid
    signature on a message that was never signed, exploiting textbook malleability."""
    n, _ = pub
    m = (m1 * m2) % n
    s = (s1 * s2) % n
    return m, s