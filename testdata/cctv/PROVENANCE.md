# CCTV's accumulated ML-DSA tests

C2SP's CCTV project defines accumulated ML-DSA tests at
https://github.com/C2SP/CCTV/tree/b88c4b206254/ML-DSA/accumulated (commit b88c4b206254;
CCTV's vectors are dedicated to the public domain under CC0 1.0). This note is ours.

The test reads 32-byte seeds from one SHAKE-128 instance; for each seed it generates a key
pair, writes the public key to a second SHAKE-128 instance, signs the empty message with an
empty context deterministically, writes the signature, and checks that it verifies; the
result is 32 bytes read from the second instance. The hashes that CCTV publishes:

| Parameter set | 100 iterations | 10,000 iterations |
|---|---|---|
| ML-DSA-65 | `8358a1843220194417cadbc2651295cd8fc65125b5a5c1a239a16dc8b57ca199` | `5ff5e196f0b830c3b10a9eb5358e7c98a3a20136cb677f3ae3b90175c3ace329` |
| ML-DSA-87 | `8c3ad714777622b8f21ce31bb35f71394f23bc0fcf3c78ace5d608990f3b061b` | `80a8cf39317f7d0be0e24972c51ac152bd2a3e09bc0c32ce29dd82c4e7385e60` |

(CCTV also publishes hashes for 60,000,000 iterations, which take far too long to run here.)
