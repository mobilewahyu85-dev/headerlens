#!/usr/bin/env python3
"""HeaderLens - Lightweight zero-dependency HTTP security header checker."""

import argparse
import sys
import urllib.error
import urllib.request

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Mencegah downgrade HTTPS ke HTTP (HSTS).",
    "Content-Security-Policy": "Membatasi sumber script/konten untuk mencegah XSS.",
    "X-Frame-Options": "Mencegah serangan clickjacking via iframe.",
    "X-Content-Type-Options": "Mencegah browser menebak MIME type (nosniff).",
    "Referrer-Policy": "Mengontrol informasi referrer yang dikirim ke situs lain.",
    "Permissions-Policy": "Membatasi akses fitur browser (kamera, mikrofon, lokasi).",
}


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        return f"https://{raw}"
    return raw


def check_headers(url: str, timeout: int = 10) -> int:
    req = urllib.request.Request(url, headers={"User-Agent": "HeaderLens/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            status = resp.status
            final_url = resp.geturl()
    except urllib.error.HTTPError as e:
        headers = {k.lower(): v for k, v in e.headers.items()}
        status = e.code
        final_url = e.geturl()
    except urllib.error.URLError as e:
        print(f"[ERROR] Gagal terhubung ke {url}: {e.reason}")
        return 1

    print("\n=== HeaderLens Scan ===")
    print(f"Target : {final_url}")
    print(f"Status : {status}\n")

    present = 0
    for header, desc in SECURITY_HEADERS.items():
        val = headers.get(header.lower())
        if val:
            present += 1
            short_val = val if len(val) <= 70 else val[:67] + "..."
            print(f"[OK]      {header}: {short_val}")
        else:
            print(f"[MISSING] {header} -> {desc}")

    total = len(SECURITY_HEADERS)
    score = round((present / total) * 100)
    print(f"\nSkor: {present}/{total} header aktif ({score}%)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="HeaderLens: cek HTTP security headers sebuah website.")
    parser.add_argument("url", help="URL atau domain target (contoh: https://github.com)")
    parser.add_argument("--timeout", type=int, default=10, help="Timeout koneksi dalam detik")
    args = parser.parse_args()

    return check_headers(normalize_url(args.url), timeout=args.timeout)


if __name__ == "__main__":
    sys.exit(main())
