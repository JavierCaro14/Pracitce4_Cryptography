# Pracitce4_Cryptography_Javier_Caro: RSA, Diffie–Hellman and Kerberos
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

## 7. C1: where a wrong password is detected. C2: why the service never contacts the KDC, and what it would cost if it did. C3: the cache size, the retention time, and the load-balancer question.
#### C1: where a wrong password is detected:
- Detection Point: A wrong password is detected during the initial Authentication Service (AS) Exchange (as_exchange).
- How It Happens: The client derives its long-term key from the provided password and uses it to encrypt the pre-authentication timestamp (or decrypt the KDC's encrypted reply). When the password is incorrect, the derived key does not match the user's key stored in the KDC database, causing authenticated decryption (AES-GCM) to fail with a tag verification error (InvalidTag / PermissionError) before a valid TGT or session key can ever be established.
#### C2: Why the Service Never Contacts the KDC, and What It Would Cost If It Did:
##### Why It Never Contacts the KDC:
The service already shares a long-term secret key with the KDC (derived locally from SERVICE_PASSWORD and salt_for(SERVICE)). Because the KDC encrypts the service ticket using this exact key, the service can decrypt the ticket offline, extract the client's identity and service_session_key, and independently validate the client's authenticator.

##### The Cost If It Did: 
Requiring the service to query the KDC on every client request would introduce significant network latency to every authentication, create a severe scalability bottleneck at the central KDC under high traffic, and turn the KDC into a single point of failure—if the KDC went down or experienced network issues, all application services would immediately stop accepting users.

#### C3: the cache size, the retention time, and the load-balancer question.
##### Cache Size:
In our 20-minute simulation (1,200 requests at 1 per second), the replay cache stabilized at 301 entries (covering the SKEW window of 300 seconds plus the current timestamp) because expired entries older than now - SKEW are continuously pruned.
##### Retention Time:
Entries in our implementation are pruned once their timestamp falls behind now - SKEW (300 seconds in the past). However, in production systems that also accept timestamps up to now + SKEW (to tolerate fast client clocks), entries must theoretically be retained for $2 \times \text{SKEW}$ (600 seconds) so an authenticator created near the future boundary cannot be replayed once the server clock catches up.
##### The Load-Balancer Question:
If multiple service instances sit behind a load balancer without sharing a distributed replay cache (e.g., Redis), each server maintains its own isolated local cache. An attacker can intercept a valid (ticket, authenticator) pair sent to Server A and immediately replay it to Server B; because Server B has not seen that authenticator yet and the timestamp is still within SKEW, Server B will accept the replayed request.

## 8. One paragraph: Part B needed Alice to know Bob's public key in advance. Part C authenticated Alice to a service that had never heard of her, with no public key at all. Say what each design has to trust in advance, and what an attacker gains by compromising that one thing.

In Part B, Alice must trust a pre-shared, authentic copy of Bob's long-term public key in advance, whereas in Part C (Kerberos), both Alice and the service must trust a centralized Key Distribution Center (KDC) and their own pre-shared long-term secret keys with that KDC. If an attacker compromises that single point of trust in Part B—such as stealing Bob's private key or tricking Alice into accepting a forged public key—the attacker can impersonate Bob and execute a full man-in-the-middle attack against Alice. Conversely, if an attacker compromises the KDC (or its master database of long-term keys) in Part C, they gain complete control over the entire realm, allowing them to forge valid tickets, impersonate any user to any service, and decrypt all network traffic across the whole system.

## 9. LLM Usage
In accordance with course guidelines on the use of AI tools, Gemini was utilized as an AI assistant to help structure the report sections, format Markdown elements, and refine technical explanations. All Python implementation modules (rsa.py, dh.py, client.py, service.py...) and their corresponding test suites were independently written, executed, and verified by me.
