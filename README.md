# cipher-solver

An all-in-one **classical cipher cracker** for CTFs and crypto practice.
Give it ciphertext — it figures out the cipher and decrypts it. No internet,
no external libraries (pure Python 3 standard library).

> ⚠️ For learning, CTFs, and ciphers you're authorized to work on.

## What it cracks

| Cipher / encoding | Method used |
| --- | --- |
| **Caesar / ROT (any shift)** | chi-squared letter-frequency (works on short text) |
| **ROT13** | special case of Caesar |
| **Atbash** | direct A↔Z reversal |
| **Vigenère** | Index of Coincidence → key length → per-column Caesar |
| **Monoalphabetic substitution** | frequency seed + quadgram hill-climbing |
| **base64 / hex / binary** | auto-detect and decode |

All results are ranked by an English **quadgram** score, so the most
English-looking answer floats to the top.

## Requirements

- Python 3.8+
- Nothing else (offline, no `pip install`)

## Usage

```bash
# Don't know the cipher? Let it try everything and rank the results:
python3 cipher_solver.py auto cipher.txt
cat cipher.txt | python3 cipher_solver.py auto

# Know the type? Call it directly:
python3 cipher_solver.py caesar       < cipher.txt
python3 cipher_solver.py vigenere     < cipher.txt
python3 cipher_solver.py substitution < cipher.txt    # give it LOTS of text
python3 cipher_solver.py atbash       < cipher.txt
python3 cipher_solver.py encoding     < cipher.txt
```

`auto` prints the top 4 candidates, most English-looking first.

## Examples

```text
$ echo "OMQEMDUEQMEK" | python3 cipher_solver.py caesar
# Caesar/ROT (decrypt shift 14)
CAESARISEASY

$ echo "YRIRY GJB CNFFJBEQ EBGGRA" | python3 cipher_solver.py caesar
# Caesar/ROT (decrypt shift 13)
LEVEL TWO PASSWORD ROTTEN

$ echo "VGhlIHBhc3N3b3JkIGlzIHNlY3JldA==" | python3 cipher_solver.py encoding
# base64 decode
The password is secret

$ python3 cipher_solver.py vigenere vig.txt
# Vigenere key='LEMON' ...
WEMUSTEXPLAINTOYOU...
```

## Tips

- **More ciphertext = better results**, especially for substitution and Vigenère.
  Pool every intercept that shares the key into one input.
- Substitution needs ~150+ characters to be reliable; a handful of rare letters
  (K, V, X, Q, Z) may occasionally swap, but the message stays readable.
- Plaintext is assumed to be **English** (the scoring model is English).

## Limitations

- Doesn't handle transposition ciphers, non-English plaintext, or modern crypto
  (AES, RSA, hashing).
- Numbers/symbols inside a substitution alphabet aren't mapped (A–Z only).

## License

MIT