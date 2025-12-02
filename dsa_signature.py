import argparse
import hashlib
import secrets
import math
from typing import Tuple


def hash_int(message: str, q: int) -> int:
    h = int(hashlib.sha256(message.encode("utf-8")).hexdigest(), 16) % q
    return h or 1


def modinv(a: int, m: int) -> int:
    return pow(a, -1, m)


def sign(p: int, q: int, g: int, x: int, message: str) -> Tuple[int, int]:
    h = hash_int(message, q)
    while True:
        k = secrets.randbelow(q - 1) + 1
        r = pow(g, k, p) % q
        if r == 0:
            continue
        k_inv = modinv(k, q)
        s = (k_inv * (h + x * r)) % q
        if s != 0:
            return r, s


def verify(p: int, q: int, g: int, y: int, message: str, r: int, s: int) -> bool:
    if not (0 < r < q and 0 < s < q):
        return False
    h = hash_int(message, q)
    w = modinv(s, q)
    u1 = (h * w) % q
    u2 = (r * w) % q
    v = ((pow(g, u1, p) * pow(y, u2, p)) % p) % q
    return v == r % q


def main() -> None:
    ap = argparse.ArgumentParser(description="DSA signature demo")
    ap.add_argument("mode", choices=["sign", "verify"])
    # Toy parameters (from FIPS 186-2 sample sized down; not secure)
    ap.add_argument("--p", type=int, default=809, help="prime p")
    ap.add_argument("--q", type=int, default=101, help="prime q (divides p-1)")
    ap.add_argument("--g", type=int, default=256, help="generator g with order q")
    ap.add_argument("--x", type=int, help="secret key (sign)")
    ap.add_argument("--y", type=int, help="public key (verify)")
    ap.add_argument("--msg", required=True, help="message")
    ap.add_argument("--r", type=int, help="r (verify)")
    ap.add_argument("--s", type=int, help="s (verify)")
    args = ap.parse_args()

    if args.mode == "sign":
        if args.x is None:
            x = secrets.randbelow(args.q - 1) + 1
        else:
            x = args.x
        y = pow(args.g, x, args.p)
        r, s = sign(args.p, args.q, args.g, x, args.msg)
        print(f"Public key y = {y}")
        print(f"Signature: r = {r}, s = {s}")
    else:
        if args.y is None or args.r is None or args.s is None:
            raise SystemExit("Need --y, --r, --s for verify")
        ok = verify(args.p, args.q, args.g, args.y, args.msg, args.r, args.s)
        print("Valid" if ok else "Invalid")


if __name__ == "__main__":
    main()
