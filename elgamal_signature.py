import argparse
import hashlib
import secrets
import math
from typing import Tuple


def modinv(a: int, m: int) -> int:
    return pow(a, -1, m)


def hash_int(message: str, modulus: int) -> int:
    h = int(hashlib.sha256(message.encode("utf-8")).hexdigest(), 16)
    return h % modulus or 1


def keygen(p: int, g: int, x: int | None = None) -> Tuple[int, int]:
    if x is None:
        x = secrets.randbelow(p - 3) + 2
    y = pow(g, x, p)
    return x, y


def sign(p: int, g: int, x: int, message: str) -> Tuple[int, int]:
    h = hash_int(message, p - 1)
    while True:
        k = secrets.randbelow(p - 3) + 2
        if math.gcd(k, p - 1) == 1:
            break
    r = pow(g, k, p)
    k_inv = modinv(k, p - 1)
    s = (k_inv * (h - x * r)) % (p - 1)
    return r, s


def verify(p: int, g: int, y: int, message: str, r: int, s: int) -> bool:
    if not (0 < r < p and 0 <= s < p - 1):
        return False
    h = hash_int(message, p - 1)
    left = pow(g, h, p)
    right = (pow(y, r, p) * pow(r, s, p)) % p
    return left == right


def main() -> None:
    ap = argparse.ArgumentParser(description="ElGamal signature (demo)")
    ap.add_argument("mode", choices=["sign", "verify"])
    ap.add_argument("--p", type=int, default=467, help="prime modulus p")
    ap.add_argument("--g", type=int, default=2, help="generator g")
    ap.add_argument("--x", type=int, help="secret key (for sign)")
    ap.add_argument("--y", type=int, help="public key (for verify)")
    ap.add_argument("--msg", required=True, help="message text")
    ap.add_argument("--r", type=int, help="signature r (verify)")
    ap.add_argument("--s", type=int, help="signature s (verify)")
    args = ap.parse_args()

    if args.mode == "sign":
        if args.x is None:
            x, y = keygen(args.p, args.g)
        else:
            x, y = args.x, pow(args.g, args.x, args.p)
        r, s = sign(args.p, args.g, x, args.msg)
        print(f"Public key y = {y}")
        print(f"Signature: r = {r}, s = {s}")
    else:
        if args.y is None or args.r is None or args.s is None:
            raise SystemExit("Need --y, --r, --s for verify")
        ok = verify(args.p, args.g, args.y, args.msg, args.r, args.s)
        print("Valid" if ok else "Invalid")


if __name__ == "__main__":
    import math
    main()
