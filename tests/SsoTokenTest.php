<?php

declare(strict_types=1);

namespace Syahrizaldev\SsoOneTime\Tests;

use Closure;
use DateInterval;
use DateTimeInterface;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Syahrizaldev\SsoOneTime\Exceptions\InvalidSsoToken;
use Syahrizaldev\SsoOneTime\SsoToken;

class SsoTokenTest extends TestCase
{
    private string $secret;
    private int $now;
    private array $baseClaims;
    /** @var array<int, string> */
    private array $knownApps;

    protected function setUp(): void
    {
        parent::setUp();

        $this->secret = str_repeat('s', 32);
        $this->now = 1765000000;
        $this->knownApps = ['app1', 'app2'];
        $jti = SsoToken::base64urlEncode(random_bytes(32));

        $this->baseClaims = [
            'v' => 1,
            'iss' => 'app1',
            'aud' => 'app2',
            'email' => '  User@Example.COM  ',
            'iat' => $this->now,
            'exp' => $this->now + 60,
            'jti' => $jti,
        ];
    }

    public function test_valid_token_accepted_and_email_normalized(): void
    {
        $token = SsoToken::issue($this->baseClaims, $this->secret);
        $verified = SsoToken::verify($token, $this->secret, 'app2', $this->now + 10, $this->knownApps);

        $this->assertSame('user@example.com', $verified['email']);
    }

    public function test_tampered_signature_rejected(): void
    {
        $token = SsoToken::issue($this->baseClaims, $this->secret);
        $parts = explode('.', $token);
        $tampered = $parts[0] . '.' . strrev($parts[1]);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($tampered, $this->secret, 'app2', $this->now, $this->knownApps);
    }

    public function test_wrong_secret_rejected(): void
    {
        $token = SsoToken::issue($this->baseClaims, $this->secret);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($token, str_repeat('x', 32), 'app2', $this->now, $this->knownApps);
    }

    public function test_wrong_audience_rejected(): void
    {
        $token = SsoToken::issue($this->baseClaims, $this->secret);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($token, $this->secret, 'app3', $this->now, $this->knownApps);
    }

    public function test_unknown_issuer_rejected(): void
    {
        $badIss = SsoToken::issue(array_merge($this->baseClaims, ['iss' => 'unknown_app']), $this->secret);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($badIss, $this->secret, 'app2', $this->now, $this->knownApps);
    }

    public function test_expired_token_rejected(): void
    {
        $token = SsoToken::issue($this->baseClaims, $this->secret);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($token, $this->secret, 'app2', $this->now + 61, $this->knownApps);
    }

    public function test_future_iat_rejected(): void
    {
        $futureIat = SsoToken::issue(
            array_merge($this->baseClaims, ['iat' => $this->now + 10, 'exp' => $this->now + 70]),
            $this->secret
        );

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($futureIat, $this->secret, 'app2', $this->now, $this->knownApps);
    }

    public function test_duration_over_120s_rejected(): void
    {
        $tooLongTtl = SsoToken::issue(array_merge($this->baseClaims, ['exp' => $this->now + 121]), $this->secret);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($tooLongTtl, $this->secret, 'app2', $this->now, $this->knownApps);
    }

    public function test_malformed_token_rejected(): void
    {
        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify('not-a-valid-token', $this->secret, 'app2', $this->now, $this->knownApps);
    }

    public function test_invalid_base64url_rejected(): void
    {
        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify('!!!.???', $this->secret, 'app2', $this->now, $this->knownApps);
    }

    public function test_invalid_json_rejected(): void
    {
        $badJsonPayload = SsoToken::base64urlEncode('{invalid-json');
        $badJsonSig = SsoToken::base64urlEncode(hash_hmac('sha256', $badJsonPayload, $this->secret, true));

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($badJsonPayload . '.' . $badJsonSig, $this->secret, 'app2', $this->now, $this->knownApps);
    }

    public function test_invalid_version_rejected(): void
    {
        $badVer = SsoToken::issue(array_merge($this->baseClaims, ['v' => 2]), $this->secret);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($badVer, $this->secret, 'app2', $this->now, $this->knownApps);
    }

    public function test_oversized_token_rejected(): void
    {
        $oversized = str_repeat('a', 2049);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($oversized, $this->secret, 'app2', $this->now, $this->knownApps);
    }

    public function test_short_secret_5_bytes_rejected(): void
    {
        $shortSecret = 'short';
        $payloadB64 = SsoToken::base64urlEncode((string) json_encode($this->baseClaims, JSON_UNESCAPED_SLASHES));
        $shortSig = SsoToken::base64urlEncode(hash_hmac('sha256', $payloadB64, $shortSecret, true));

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($payloadB64 . '.' . $shortSig, $shortSecret, 'app2', $this->now, $this->knownApps);
    }

    public function test_short_secret_31_bytes_rejected(): void
    {
        $payloadB64 = SsoToken::base64urlEncode((string) json_encode($this->baseClaims, JSON_UNESCAPED_SLASHES));
        $secret31 = str_repeat('a', 31);
        $sig31 = SsoToken::base64urlEncode(hash_hmac('sha256', $payloadB64, $secret31, true));

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($payloadB64 . '.' . $sig31, $secret31, 'app2', $this->now, $this->knownApps);
    }

    public function test_empty_secret_rejected(): void
    {
        $token = SsoToken::issue($this->baseClaims, $this->secret);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($token, '', 'app2', $this->now, $this->knownApps);
    }

    public function test_exact_32_byte_secret_accepted(): void
    {
        $token = SsoToken::issue($this->baseClaims, $this->secret);
        $verified = SsoToken::verify($token, str_repeat('s', 32), 'app2', $this->now + 5, $this->knownApps);

        $this->assertSame('user@example.com', $verified['email']);
    }

    public function test_assert_not_replayed_blocks_second_use(): void
    {
        $cache = new InMemoryCacheRepository();
        $jti = (string) $this->baseClaims['jti'];

        SsoToken::assertNotReplayed($jti, 60, $cache);

        $this->expectException(InvalidSsoToken::class);
        $this->expectExceptionMessage('replay');
        SsoToken::assertNotReplayed($jti, 60, $cache);
    }

    public function test_assert_not_replayed_fails_closed_when_cache_throws(): void
    {
        $failingCache = new InMemoryCacheRepository(shouldThrow: true);
        $jti = (string) $this->baseClaims['jti'];

        $this->expectException(InvalidSsoToken::class);
        $this->expectExceptionMessage('cache_unavailable');
        SsoToken::assertNotReplayed($jti, 60, $failingCache);
    }
}

final class InMemoryCacheRepository implements CacheRepository
{
    /** @var array<string, mixed> */
    private array $items = [];

    public function __construct(private readonly bool $shouldThrow = false) {}

    public function add($key, $value, $ttl = null): bool
    {
        if ($this->shouldThrow) {
            throw new RuntimeException('Cache down');
        }
        if (array_key_exists($key, $this->items)) {
            return false;
        }
        $this->items[$key] = $value;

        return true;
    }

    public function get($key, $default = null): mixed { return $this->items[$key] ?? $default; }
    public function set($key, $value, $ttl = null): bool { $this->items[$key] = $value; return true; }
    public function delete($key): bool { unset($this->items[$key]); return true; }
    public function clear(): bool { $this->items = []; return true; }
    public function getMultiple($keys, $default = null): iterable { return []; }
    public function setMultiple($values, $ttl = null): bool { return true; }
    public function deleteMultiple($keys): bool { return true; }
    public function has($key): bool { return array_key_exists($key, $this->items); }
    public function pull($key, $default = null) { return $default; }
    public function put($key, $value, $ttl = null): bool { return $this->set($key, $value); }
    public function increment($key, $value = 1) { return 1; }
    public function decrement($key, $value = 1) { return 1; }
    public function forever($key, $value): bool { return $this->set($key, $value); }
    public function forget($key): bool { return $this->delete($key); }
    public function remember($key, $ttl, Closure $callback) { return $callback(); }
    public function sear($key, Closure $callback) { return $callback(); }
    public function rememberForever($key, Closure $callback) { return $callback(); }
    public function getStore() { return null; }
}
