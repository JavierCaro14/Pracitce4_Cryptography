import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from mitm import safe_prime, Party , Mallory, generate_keypair

if __name__ == "__main__":
    print("Generating 256-bit safe prime...")
    p = safe_prime(256)
    g = 2

    print(" PART 1 & 2: UNAUTHENTICATED DH (MALLORY IN THE MIDDLE)")
    alice = Party("Alice", p, g)
    bob = Party("Bob", p, g)
    mallory = Mallory(p, g)

    # 1. Key exchange intercepted by Mallory
    a_pub = alice.send_public()
    print(f"1. Alice -> Mallory : A = {a_pub}")
    fake_a_pub = mallory.intercept_from_alice(a_pub)
    print(f"2. Mallory -> Bob   : M_B = {fake_a_pub} (substituted)")
    bob.establish_secret(fake_a_pub)

    b_pub = bob.send_public()
    print(f"3. Bob -> Mallory   : B = {b_pub}")
    fake_b_pub = mallory.intercept_from_bob(b_pub)
    print(f"4. Mallory -> Alice : M_A = {fake_b_pub} (substituted)")
    alice.establish_secret(fake_b_pub)

    print(f"\n[Keys] Alice key == Mallory-Alice key : {alice.key == mallory.key_alice}")
    print(f"[Keys] Bob key   == Mallory-Bob key   : {bob.key == mallory.key_bob}")
    print(f"[Keys] Alice key == Bob key           : {alice.key == bob.key}")

    # 2. Message exchange (<= 32 bytes)
    secret_msg = b"Meet at midnight by the pier."
    print(f"\n5. Alice sends plaintext  : {secret_msg!r}")
    ct_alice = alice.send_message(secret_msg)
    print(f"6. Alice -> Mallory (ct)  : {ct_alice.hex()}")

    stolen_pt, ct_bob = mallory.relay_ciphertext(ct_alice)
    print(f"7. Mallory reads plaintext: {stolen_pt!r}")
    print(f"8. Mallory -> Bob (re-ct) : {ct_bob.hex()}")

    bob_received = bob.receive_message(ct_bob)
    print(f"9. Bob reads plaintext    : {bob_received!r}")
    assert bob_received == secret_msg

    print(" PART 3: AUTHENTICATED DH WITH BOB'S RSA SIGNATURE")
    print("Generating 1024-bit RSA keypair for Bob...")
    bob_rsa_keys = generate_keypair(bits=1024)
    bob_rsa_pub, _ = bob_rsa_keys

    alice_auth = Party("Alice", p, g)
    bob_auth = Party("Bob", p, g, rsa_keypair=bob_rsa_keys)
    mallory_auth = Mallory(p, g)

    # Bob sends (B, sign(priv_bob, H(B)))
    b_pub_auth, b_sig = bob_auth.send_signed_public()
    print(f"1. Bob -> Mallory   : (B={b_pub_auth}, sig={str(b_sig)[:24]}...)")

    # Attempt A: Mallory substitutes B with her own public key, keeping Bob's signature
    fake_b = mallory_auth.intercept_from_bob(b_pub_auth)
    print(f"2. Mallory -> Alice : (M_A={fake_b}, original sig)")
    try:
        alice_auth.establish_authenticated_secret(fake_b, b_sig, bob_rsa_pub)
        print("ERROR: Alice failed to detect tampering!")
    except ValueError as err:
        print(f"3. Result           : {err}")

    # Attempt B: Honest delivery without tampering succeeds
    print("\n4. Honest delivery (no tampering):")
    alice_auth.establish_authenticated_secret(b_pub_auth, b_sig, bob_rsa_pub)
    print(f"   Success! Alice verified Bob's signature and established secure key.")
    print(f"   Alice key derived: {alice_auth.key is not None}")