# SSO One-Time Token (`syahrizaldev/sso-one-time`)

Paket internal untuk perpindahan sesi antar aplikasi Laravel menggunakan token HMAC-SHA256 berumur pendek (TTL 60 detik, one-time `jti`) yang dikirim via auto-submit `POST` form (tanpa query string).

## Cara Pasang

Tambahkan repository VCS ke `composer.json` aplikasi:

```json
{
    "repositories": [
        {
            "type": "vcs",
            "url": "git@github.com:syahrizal-as/sso-one-time.git"
        }
    ]
}
```

Lalu pasang package:

```bash
composer require syahrizaldev/sso-one-time:^1.0
```

## Konfigurasi

Publish config (opsional, karena package sudah melakukan `mergeConfigFrom` ke `config('sso')`):

```bash
php artisan vendor:publish --tag=sso-config
```

Contoh `.env` di masing-masing aplikasi:

```env
SSO_ENABLED=true
SSO_APP_ID=app1
SSO_SHARED_SECRET=min-32-bytes-random-secret-key-here
```

Untuk generate `SSO_SHARED_SECRET` secara otomatis:

```bash
php artisan sso:secret          # generate & tulis ke .env (tampilkan nilainya untuk disalin ke app lain)
php artisan sso:secret --show   # tampilkan secret tanpa mengubah .env
php artisan sso:secret --force  # timpa .env di environment production tanpa prompt
```

Contoh `config/sso.php`:

```php
<?php

return [
    'enabled' => (bool) env('SSO_ENABLED', false),
    'app_id' => env('SSO_APP_ID'),
    'secret' => env('SSO_SHARED_SECRET'),
    'targets' => [
        'app1' => 'https://app1.example.com/sso/login',
        'app2' => 'https://app2.example.com/sso/login',
    ],
];
```

## Keamanan & Risiko Shared Secret

- Saat ini seluruh 8 aplikasi berbagi `SSO_SHARED_SECRET` simetris (minimal 32 byte acak, disimpan di `.env` dengan permission `600`, tidak pernah di Git).
- **Risiko:** jika salah satu aplikasi terkompromi dan secret bocor, penyerang dapat menandatangani token untuk aplikasi lain dalam grup yang sama.
- **Mitigasi jangka panjang:** migrasi ke Central IdP / OIDC dengan kunci asimetris (Ed25519 / RS256) sehingga aplikasi target hanya menyimpan public key untuk verifikasi.
