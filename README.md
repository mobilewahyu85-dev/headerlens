# HeaderLens

Lightweight zero-dependency Python CLI tool untuk mengecek kelengkapan HTTP security headers sebuah website.

## Header yang Dicek
- `Strict-Transport-Security` (HSTS)
- `Content-Security-Policy` (CSP)
- `X-Frame-Options`
- `X-Content-Type-Options`
- `Referrer-Policy`
- `Permissions-Policy`

## Penggunaan
Scan URL atau domain:
    python3 headerlens.py https://example.com

Atur batas timeout (detik):
    python3 headerlens.py example.com --timeout 15
