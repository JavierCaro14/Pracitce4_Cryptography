import time
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from dh import safe_prime, dh_keypair, dh_shared

if __name__ == "__main__":
    print(" 1. TOY DIFFIE-HELLMAN CHECK VALUES")
    p_toy, g_toy = 23, 5
    alice_priv_toy = 6
    bob_priv_toy = 15

    alice_pub_toy = pow(g_toy, alice_priv_toy, p_toy)
    bob_pub_toy = pow(g_toy, bob_priv_toy, p_toy)

    alice_shared_toy = dh_shared(p_toy, bob_pub_toy, alice_priv_toy)
    bob_shared_toy = dh_shared(p_toy, alice_pub_toy, bob_priv_toy)

    print(f"Parameters       : p = {p_toy}, g = {g_toy}")
    print(f"Alice public     : {alice_pub_toy} (Expected: 8)")
    print(f"Bob public       : {bob_pub_toy} (Expected: 19)")
    print(f"Alice shared     : {alice_shared_toy} (Expected: 2)")
    print(f"Bob shared       : {bob_shared_toy} (Expected: 2)")

    assert alice_pub_toy == 8
    assert bob_pub_toy == 19
    assert alice_shared_toy == 2
    assert bob_shared_toy == 2

    print(" 2. INVALID PUBLIC VALUE REJECTION TEST")
    for bad_val in (0, 1, p_toy - 1, p_toy):
        try:
            dh_shared(p_toy, bad_val, alice_priv_toy)
            print(f"FAILED: Accepted invalid public value {bad_val}")
        except ValueError as e:
            print(f"PASSED: Rejected {bad_val:2} -> ValueError: {e}")

    print(" 3. 256-BIT SAFE PRIME & EXCHANGE")
    start = time.perf_counter()
    p_256 = safe_prime(256)
    elapsed = time.perf_counter() - start

    g_256 = 2
    alice_priv, alice_pub = dh_keypair(p_256, g_256)
    bob_priv, bob_pub = dh_keypair(p_256, g_256)

    alice_shared = dh_shared(p_256, bob_pub, alice_priv)
    bob_shared = dh_shared(p_256, alice_pub, bob_priv)

    assert alice_shared == bob_shared, "Shared secrets do not match!"

    print(f"Generation time  : {elapsed:.4f} seconds")
    print(f"256-bit p        : {p_256}")
    print(f"p bit length     : {p_256.bit_length()}")
    print(f"Alice public     : {alice_pub}")
    print(f"Bob public       : {bob_pub}")
    print(f"Shared secret    : {alice_shared}")
    print(f"Secrets match    : {alice_shared == bob_shared}")