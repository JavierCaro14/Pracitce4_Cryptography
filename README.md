# Pracitce4_Cryptography_Javier_Caro
## 1. How to run everything, with verbatim commands.
All source code files are located in the root directory, and test scripts are organized in the tests/ directory.

### First, install the cryptography package:
```bash
pip install cryptography
```
### Now, to verifying and running tests:

#### Part A (RSA):
```bash
python tests/tests_rca.py
```
#### Part B (Diffie-Hellman & MitM)
```bash
python tests/tests_dh.py
python tests/tests_mitm.py
```
#### Part C (Kerberos Client & Service)
```bash
python tests/tests_kerberos.py
```
## 2. A1 key-generation times, and one sentence on why 1024 bits is no longer enough.

- 1024-bit keypair time: 0.0899 seconds (over 5 runs)

- 2048-bit keypair time: 0.7418 seconds(over 5 runs)

A 1024-bit key is no longer safe because computers have become much faster and mathematical methods for breaking large numbers (like factoring) have improved. Because of this, normally it is required at least 2048-bit keys to keep data secure.

## 3. A2: textbook RSA is deterministic. Explain why that matters when the message is "yes" or "no".
When textbook RSA encryption is deterministic, it means that encrypting the exact same message with the same public key will always produce the exact same ciphertext.

When the possible messages are limited to just two options like "yes" or "no", this creates a massive security vulnerability:

- Tiny Message Space: There are only two possible plaintexts.
- Easy Guessing (Brute Force): An attacker who intercepts the ciphertext can simply take the public key and encrypt both "yes" and "no" themselves.
- Compromised Confidentiality: One of their two test ciphertexts will match the intercepted ciphertext. The attacker instantly knows what the message was, completely breaking the privacy of the communication.

To prevent this, real-world encryption adds random padding so that encrypting the same word twice results in completely different ciphertexts every time.

## 4. A3: the forgery, why it works, and why PSS stops it.
#### The Forgery:
In textbook RSA signatures, an attacker can exploit multiplicative malleability by taking two valid signatures $s_1$ and $s_2$ for messages $m_1$ and $m_2$, and multiplying them together to create a brand new, verifiable signature $s = (s_1 \cdot s_2) \bmod n$ for the composite message $m = (m_1 \cdot m_2) \bmod n$ without ever possessing the private key.
#### Why It Works:
This vulnerability relies on the multiplicative homomorphism property of textbook RSA ($s^e \equiv m \bmod n$). Because raising the product of the signatures to the public exponent yields the product of the messages ($s^e \equiv (s_1 \cdot s_2)^e \equiv m_1 \cdot m_2 \pmod n$), the mathematical relationship holds true and causes the verification check to incorrectly accept the forged signature as authentic.
#### Why PSS Stops It:
PSS (Probabilistic Signature Scheme) prevents this attack by introducing a random cryptographic salt and a strict structural padding layout into the message block before it is signed. Because multiplying two PSS-signed blocks together completely destroys this required internal padding and structural layout, the verification check fails immediately.

## 5. B1: the range question, the safe-prime time, and why 256 bits is not enough.
#### The Range Question (Public Keys Outside $[2, p-2]$):
Failing to validate that a public key is within $[2, p-2]$ allows attackers to inject edge-case values:
- Injecting $1$: Forces the shared secret to $1$ ($S = 1^a \pmod p$), exposing it instantly without solving the discrete logarithm problem.
- Injecting $p-1$: Restricts the shared secret to $\pm 1$ ($S = (p-1)^a \pmod p$ depending on whether $a$ is even or odd), enabling easy brute-forcing.
- Observed Test Results: In our toy implementation ($p = 23$), out-of-range public values (such as $0$, $1$, $22$, and $23$) are successfully rejected with a ValueError.
#### Safe-Prime Generation Time:
Generating a 256-bit safe prime ($p = 2q + 1$, where $q$ is also prime) took 0.3040 seconds in our benchmark test.
#### Why 256 Bits Is Not Enough:
A 256-bit prime field is far too small for modern cryptographic security. Advances in processing power and sub-exponential algorithms specifically the Number Field Sieve (NFS) can easily compute discrete logarithms in a 256-bit group, breaking its security. Secure production environments mandate significantly larger key sizes, typically requiring at least 2048-bit or 3072-bit finite field groups.

## 6. B2: the transcript, the detection, and the question on knowing a key in advance.
#### The Transcript: 
In an unauthenticated Diffie-Hellman exchange, Mallory intercepts Alice's public key and substitutes her own public key to Bob, then intercepts Bob's public key and substitutes her own to Alice. This establishes two separate shared keys (Alice-Mallory and Bob-Mallory), allowing Mallory to transparently intercept, read, and re-encrypt secret messages in transit.
#### The Detection: 
When Bob's public key is authenticated via an RSA signature, Mallory attempts to replace Bob's public key with a fake key while forwarding Bob's original signature. Alice attempts to verify the signature against the received public key, detects the cryptographic mismatch, and raises a ValueError that halts the connection and exposes the man-in-the-middle attack.
#### Knowing a Key in Advance: 
Having Alice know Bob's public key in advance means she holds a pre-configured, trusted copy of his long-term verification key (or certificate) before the network session starts. This prevents an attacker from swapping public keys during the handshake because any unfamiliar or untrusted key will fail validation against the pre-shared root of trust.
