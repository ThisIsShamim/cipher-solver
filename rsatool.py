#!/usr/bin/env python3
"""
================================================================
 rsatool.py  -  RSA public-key analyzer for CTFs
================================================================
Ekta RSA public key dile A-to-Z ja ja ber kora jay shob ber kore:
 n, e -> key length -> factorization -> p, q -> d -> private key -> decrypt

----------------------------------------------------------------
 STEP 0: DEPENDENCY (ekbar install korlei hobe)
----------------------------------------------------------------
    pip3 install pycryptodome
 (install na korleo n/e/p/q/d ber hobe, shudhu PEM file export hobe na)

----------------------------------------------------------------
 STEP 1: SCRIPT CHALAO
----------------------------------------------------------------
 (A) ssh-rsa public key file dile (shobcheye common):
        python3 rsatool.py --pub id_rsa.pub

 (B) PEM public key (-----BEGIN PUBLIC KEY-----) dile:
        python3 rsatool.py --pub key.pem

 (C) pub file nei, shudhu n ar e jana thakle:
        python3 rsatool.py -n 105327569 -e 65537
     (-e na dile default 65537 dhore nebe)

 (D) private key onno naam-e save korte:
        python3 rsatool.py --pub id_rsa.pub --out mykey

 (E) FactorDB online lookup o try korate (internet lagbe):
        python3 rsatool.py --pub id_rsa.pub --online

 (F) ekta ciphertext (number) decrypt korate:
        python3 rsatool.py --pub id_rsa.pub --uncipher 123456789

----------------------------------------------------------------
 STEP 2: OUTPUT BUJHO
----------------------------------------------------------------
 * PUBLIC KEY INFO  -> e, key length (bits), n er last 10 digit, n dec+hex
 * FACTORIZATION    -> kon attack-e p,q ber holo ("SUCCESS via ...")
 * PRIVATE KEY      -> phi, d (phi ar lcm variant), ar id_rsa file save
 * DECRYPT          -> (--uncipher dile) plaintext int + bytes

----------------------------------------------------------------
 STEP 3: PRIVATE KEY BEBOHAR (SSH login)
----------------------------------------------------------------
    chmod 600 id_rsa
    ssh -i id_rsa <username>@<target-ip>

----------------------------------------------------------------
 ATTACKS (druto -> slow order-e try kore, prothom success-e thame):
   1. even          - n jugmo kina
   2. perfect square - p == q kina
   3. small primes  - chhoto factor (3..100000)
   4. Fermat        - p, q kache kache hole (close primes bug)
   5. Pollard rho   - moderate size factor
   6. Wiener        - d chhoto hole (d < n^0.25/3), e/n continued fraction
   7. FactorDB      - (--online) DB-te already factored kina
 Factor na pele: key strong -> RsaCtfTool / onno attack lagbe.
----------------------------------------------------------------
"""
import sys, argparse, base64, struct
from math import isqrt, gcd, lcm

# ---------------- public key parsing ----------------
def parse_ssh_rsa(blob):
    raw = base64.b64decode(blob)
    i, fields = 0, []
    while i < len(raw):
        ln = struct.unpack('>I', raw[i:i+4])[0]; i += 4
        fields.append(raw[i:i+ln]); i += ln
    e = int.from_bytes(fields[1], 'big')
    n = int.from_bytes(fields[2], 'big')
    return n, e

def load_pubkey(path):
    data = open(path).read().strip()
    if data.startswith('ssh-rsa'):
        return parse_ssh_rsa(data.split()[1])
    if 'AAAAB3Nza' in data:                      # bare ssh-rsa blob
        return parse_ssh_rsa(data.split()[-1])
    # otherwise assume PEM / DER -> need pycryptodome
    try:
        from Crypto.PublicKey import RSA
        k = RSA.import_key(data)
        return k.n, k.e
    except Exception as ex:
        sys.exit(f"[!] PEM parse korte parlam na: {ex}\n    pip install pycryptodome")

# ---------------- factorization attacks ----------------
def fac_even(n):
    if n % 2 == 0:
        return 2, n // 2

def fac_perfect_square(n):
    a = isqrt(n)
    if a * a == n:
        return a, a                              # p == q

def fac_small_primes(n, limit=100000):
    d = 3
    while d <= limit:
        if n % d == 0:
            return d, n // d
        d += 2

def fac_fermat(n, max_iter=5_000_000):
    a = isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_iter):
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:
            return a + b, a - b
        a += 1

def fac_pollard_rho(n, max_iter=2_000_000):
    if n % 2 == 0:
        return 2, n // 2
    x = y = 2; c = 1; d = 1; i = 0
    while d == 1 and i < max_iter:
        x = (x * x + c) % n
        y = (y * y + c) % n
        y = (y * y + c) % n
        d = gcd(abs(x - y), n)
        i += 1
    if 1 < d < n:
        return d, n // d

def _cont_frac(num, den):
    """num/den er continued fraction expansion [a0, a1, a2, ...]"""
    cf = []
    while den:
        cf.append(num // den)
        num, den = den, num % den
    return cf

def _convergents(cf):
    """continued fraction theke convergents (k/d joror list)"""
    h0, h1 = 0, 1      # numerator
    k0, k1 = 1, 0      # denominator
    for a in cf:
        h0, h1 = h1, a * h1 + h0
        k0, k1 = k1, a * k1 + k0
        yield h1, k1   # (k, d)

def fac_wiener(n, e):
    """
    Wiener's attack: d chhoto hole (d < n^0.25 / 3) kaj kore.
    e/n er continued-fraction convergents (k/d) try kore phi ber kore,
    tarpor x^2 - (n-phi+1)x + n = 0 solve kore p, q.
    """
    cf = _cont_frac(e, n)
    for k, d in _convergents(cf):
        if k == 0:
            continue
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k           # candidate phi(n)
        # p, q holo: x^2 - (n - phi + 1)x + n = 0 er mul
        b = n - phi + 1
        disc = b * b - 4 * n
        if disc < 0:
            continue
        r = isqrt(disc)
        if r * r != disc:                # perfect square na hole skip
            continue
        p = (b + r) // 2
        q = (b - r) // 2
        if p * q == n:
            return p, q

def fac_factordb(n):
    try:
        import urllib.request, json
        url = f"http://factordb.com/api?query={n}"
        with urllib.request.urlopen(url, timeout=20) as r:
            data = json.load(r)
        if data.get("status") in ("FF", "C", "CF"):
            facs = [int(f[0]) for f in data["factors"] for _ in range(int(f[1]))]
            if len(facs) == 2:
                return facs[0], facs[1]
    except Exception as ex:
        print(f"    [factordb skip: {ex}]")

ATTACKS = [
    ("even number",       fac_even),
    ("perfect square (p==q)", fac_perfect_square),
    ("small primes",      fac_small_primes),
    ("Fermat (close p,q)", fac_fermat),
    ("Pollard's rho",     fac_pollard_rho),
]

def factorize(n, e, online=False):
    for name, fn in ATTACKS:
        print(f"[*] trying: {name} ...")
        res = fn(n)
        if res and res[0] * res[1] == n and 1 < res[0] < n:
            print(f"    -> SUCCESS via {name}")
            return res
    # Wiener-er e lage, tai alada
    print("[*] trying: Wiener (small d) ...")
    res = fac_wiener(n, e)
    if res and res[0] * res[1] == n and 1 < res[0] < n:
        print("    -> SUCCESS via Wiener (small d)")
        return res
    if online:
        print("[*] trying: FactorDB (online) ...")
        res = fac_factordb(n)
        if res and res[0] * res[1] == n:
            print("    -> SUCCESS via FactorDB")
            return res
    return None

# ---------------- private key build ----------------
def build_private_key(n, e, p, q, out):
    phi = (p - 1) * (q - 1)
    d_phi = pow(e, -1, phi)
    d_lcm = pow(e, -1, lcm(p - 1, q - 1))         # CTF ja chay (lcm variant)
    print(f"\n[+] phi(n)      = {phi}")
    print(f"[+] d (via phi) = {d_phi}")
    print(f"[+] d (via lcm) = {d_lcm}")
    try:
        from Crypto.PublicKey import RSA
        key = RSA.construct((n, e, d_lcm, p, q))
        pem = key.export_key("PEM")
        import os
        open(out, "wb").write(pem); os.chmod(out, 0o600)
        print(f"\n[+] Private key saved -> {out}")
        print(pem.decode())
    except Exception as ex:
        print(f"\n[!] PEM export skip ({ex}); n,e,d upore ache -- manually use koro.")
    return d_lcm

# ---------------- main ----------------
def main():
    ap = argparse.ArgumentParser(
        description="RSA public-key analyzer for CTFs — public key dile A-to-Z shob ber kore.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python3 rsatool.py --pub id_rsa.pub              # ssh-rsa pub analyze
  python3 rsatool.py --pub key.pem --out mykey     # PEM pub, custom output
  python3 rsatool.py -n 105327569 -e 65537         # n,e manually
  python3 rsatool.py --pub id_rsa.pub --online     # + FactorDB lookup
  python3 rsatool.py --pub id_rsa.pub --uncipher 123456789

private key use kora:
  chmod 600 id_rsa
  ssh -i id_rsa <user>@<target-ip>
""")
    ap.add_argument("--pub", help="public key file (ssh-rsa .pub or PEM)")
    ap.add_argument("-n", type=int, help="modulus n (if no pub file)")
    ap.add_argument("-e", type=int, default=65537, help="exponent e (default 65537)")
    ap.add_argument("--out", default="id_rsa", help="output private key file")
    ap.add_argument("--online", action="store_true", help="allow FactorDB lookup")
    ap.add_argument("--uncipher", type=int, help="decrypt this ciphertext (int) after factoring")
    args = ap.parse_args()

    if args.pub:
        n, e = load_pubkey(args.pub)
    elif args.n:
        n, e = args.n, args.e
    else:
        ap.error("--pub OR -n lagbe")

    print("=" * 60)
    print("PUBLIC KEY INFO")
    print("=" * 60)
    print(f"e              = {e}")
    print(f"key length     = {n.bit_length()} bits  ({(n.bit_length()+7)//8} bytes)")
    print(f"n last 10 digit= {str(n)[-10:]}")
    print(f"n (dec)        = {n}")
    print(f"n (hex)        = {hex(n)}")

    print("\n" + "=" * 60)
    print("FACTORIZATION")
    print("=" * 60)
    res = factorize(n, e, online=args.online)
    if not res:
        print("\n[!] Factor kora gelo na. Key strong, ba onno attack lagbe")
        print("    (Wiener, Boneh-Durfee, common-modulus, etc). RsaCtfTool try koro.")
        return
    p, q = max(res), min(res)
    print(f"\n[+] p       = {p}")
    print(f"[+] q       = {q}")
    print(f"[+] |p - q| = {abs(p - q)}")

    print("\n" + "=" * 60)
    print("PRIVATE KEY")
    print("=" * 60)
    d = build_private_key(n, e, p, q, args.out)

    if args.uncipher is not None:
        m = pow(args.uncipher, d, n)
        print("\n" + "=" * 60)
        print("DECRYPT")
        print("=" * 60)
        print(f"m (int)   = {m}")
        try:
            mb = m.to_bytes((m.bit_length() + 7) // 8, "big")
            print(f"m (bytes) = {mb}")
        except Exception:
            pass

if __name__ == "__main__":
    main()