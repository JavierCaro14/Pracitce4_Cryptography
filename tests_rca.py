import secrets
import time
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from rsa import (
    modinv,
    is_probable_prime,
    generate_keypair,
    encrypt,
    decrypt,
    sign,
    verify,
    forge_product,
)

if __name__ == "__main__":
    print(" 1. PRIMALITY TEST CHECK VALUES")
    tests = [
        ("561", 561, False),
        ("2**67 - 1", 2**67 - 1, False),
        ("2**89 - 1", 2**89 - 1, True),
        ("2**127 - 1", 2**127 - 1, True),
    ]

    for label, val, expected in tests:
        res = is_probable_prime(val)
        status = "PASS" if res == expected else "FAIL"
        print(f"is_probable_prime({label}) -> {str(res):5} (Expected: {str(expected):5}) [{status}]")

    print(" 2. CLASSIC TOY KEY VERIFICATION")
    p_toy, q_toy, e_toy = 61, 53, 17
    n_toy = p_toy * q_toy
    phi_toy = (p_toy - 1) * (q_toy - 1)
    d_toy = modinv(e_toy, phi_toy)

    pub_toy = (n_toy, e_toy)
    priv_toy = (n_toy, d_toy)

    c_toy = encrypt(pub_toy, 65)
    m_toy = decrypt(priv_toy, 2790)
    sig_toy = sign(priv_toy, 65)
    ver_toy = verify(pub_toy, 65, sig_toy)

    print(f"n, phi(n) : {n_toy}, {phi_toy} (Expected: 3233, 3120)")
    print(f"modinv    : {d_toy} (Expected: 2753)")
    print(f"encrypt   : {c_toy} (Expected: 2790)")
    print(f"decrypt   : {m_toy} (Expected: 65)")
    print(f"sign/ver  : signature={sig_toy}, valid={ver_toy}")

    print(" 3. SIGNATURE FORGERY (MALLEABILITY)")
    s1_toy = sign(priv_toy, 2)
    s2_toy = sign(priv_toy, 3)
    forged_m, forged_s = forge_product(pub_toy, 2, s1_toy, 3, s2_toy)
    is_valid_forgery = verify(pub_toy, forged_m, forged_s)

    print(f"sign(2)   : {s1_toy}")
    print(f"sign(3)   : {s2_toy}")
    print(f"Forged m  : {forged_m} (Expected: 6)")
    print(f"Forged s  : {forged_s} (Expected: 2902)")
    print(f"Verify    : {is_valid_forgery} (Expected: True)")
    assert forged_m == 6, "Forged message should be 6"
    assert forged_s == 2902, "Forged signature should be 2902"
    assert is_valid_forgery, "Forged signature must verify successfully"

    print(" 4. 50 RANDOM ROUND-TRIPS (2048-bit key)")
    pub_2048, priv_2048 = generate_keypair(bits=2048)
    n_2048 = pub_2048[0]

    for i in range(1, 51):
        msg = secrets.randbelow(n_2048)
        ciphertext = encrypt(pub_2048, msg)
        recovered = decrypt(priv_2048, ciphertext)
        assert recovered == msg, f"Decryption mismatch on trial {i}"

        signature = sign(priv_2048, msg)
        assert verify(pub_2048, msg, signature), f"Signature verification failed on trial {i}"

    print("All 50 encryption/decryption and sign/verify round-trips PASSED successfully.")

    print(" 5. KEYPAIR GENERATION BENCHMARK")
    for key_bits in (1024, 2048):
        runs = 5
        total_time = 0.0
        for _ in range(runs):
            start = time.perf_counter()
            generate_keypair(bits=key_bits)
            total_time += time.perf_counter() - start

        avg_time = total_time / runs
        print(f"{key_bits}-bit keypair average over {runs} runs: {avg_time:.4f} seconds")