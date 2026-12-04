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
