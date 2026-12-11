# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.x     | :white_check_mark: |

## Reporting a Vulnerability

Jika Anda menemukan celah keamanan pada `syahrizaldev/sso-one-time`:

1. **Jangan** membuat public GitHub issue untuk kerentanan keamanan.
2. Laporkan melalui **GitHub Security Advisories** di repository `syahrizal-as/sso-one-time` atau hubungi maintainer secara langsung.
3. Sertakan deskripsi singkat, langkah reproduksi, dan potensi dampaknya.

## Security Notes for Integrators

- Gunakan `SSO_SHARED_SECRET` minimal 32 byte acak (`php artisan sso:secret`) dan jangan pernah commit secret ke Git.
- Selalu panggil `SsoToken::assertNotReplayed($claims['jti'], ...)` setelah `SsoToken::verify()` agar token benar-benar sekali pakai.
- Pastikan driver cache production bersifat atomik (`redis`, `memcached`, atau `database`) agar `Cache::add()` aman terhadap race condition.
