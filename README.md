# SSO One-Time Token (`syahrizaldev/sso-one-time`)

Paket internal untuk perpindahan sesi antar aplikasi Laravel menggunakan token HMAC-SHA256 berumur pendek (TTL 60 detik, one-time `jti`) yang dikirim via auto-submit `POST` form (tanpa query string).

## Cara Pasang

Tambahkan repository VCS ke `composer.json` aplikasi:

```json
{
    "repositories": [
        {
            "type": "vcs",
            "url": "https://github.com/syahrizal-as/sso-one-time.git"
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
    // Opsional: whitelist issuer eksplisit; default memakai array_keys(config('sso.targets', []))
    'known_apps' => null,
    'targets' => [
        'app1' => 'https://app1.example.com/sso/login',
        'app2' => 'https://app2.example.com/sso/login',
    ],
];
```

## Cara Verifikasi di App

`SsoToken::verify()` memverifikasi tanda tangan HMAC, audience (`aud`), issuer (`iss`), masa berlaku (`iat`/`exp`), dan format `jti`. Untuk memastikan token benar-benar **one-time** (anti-replay), wajib panggil `SsoToken::assertNotReplayed()` sebelum melakukan login:

```php
use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Syahrizaldev\SsoOneTime\Exceptions\InvalidSsoToken;
use Syahrizaldev\SsoOneTime\SsoToken;

public function login(Request $request)
{
    abort_unless(config('sso.enabled'), 404);

    try {
        $claims = SsoToken::verify(
            (string) $request->input('token', ''),
            (string) config('sso.secret'),
            (string) config('sso.app_id'),
        );

        // Wajib: cegah replay token dalam window TTL
        $remainingTtl = max(1, (int) $claims['exp'] - time());
        SsoToken::assertNotReplayed((string) $claims['jti'], $remainingTtl);

        $user = User::whereRaw('LOWER(email) = ?', [$claims['email']])->firstOrFail();

        Auth::login($user, false);
        $request->session()->regenerate();

        return redirect('/dashboard');
    } catch (InvalidSsoToken) {
        abort(403);
    }
}
```

## Keamanan & Risiko Shared Secret

- Seluruh aplikasi dalam grup berbagi `SSO_SHARED_SECRET` simetris (minimal 32 byte acak, disimpan di `.env` dengan permission `600`, tidak pernah di Git).
- **Risiko:** jika salah satu aplikasi terkompromi dan secret bocor, penyerang dapat menandatangani token untuk aplikasi lain dalam grup yang sama.
- **Mitigasi jangka panjang:** migrasi ke Central IdP / OIDC dengan kunci asimetris (Ed25519 / RS256) sehingga aplikasi target hanya menyimpan public key untuk verifikasi.
