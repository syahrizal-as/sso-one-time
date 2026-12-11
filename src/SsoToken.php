<?php

namespace Syahrizaldev\SsoOneTime;

use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Support\Facades\Cache;
use Syahrizaldev\SsoOneTime\Exceptions\InvalidSsoToken;
use Throwable;

class SsoToken
{
    public const VERSION = 1;
    public const MAX_TOKEN_LENGTH = 2048;
    public const MAX_DURATION_SECONDS = 120;
    public const MAX_FUTURE_SKEW_SECONDS = 5;
    public const MIN_SECRET_BYTES = 32;

    /**
     * @param array<string, mixed> $claims
     */
    public static function issue(array $claims, string $secret): string
    {
        if (strlen($secret) < self::MIN_SECRET_BYTES) {
            throw new InvalidSsoToken('weak_secret');
        }

        if (isset($claims['email']) && is_string($claims['email'])) {
            $claims['email'] = strtolower(trim($claims['email']));
        }
        $claims['v'] = $claims['v'] ?? self::VERSION;

        $json = json_encode($claims, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($json === false) {
            throw new InvalidSsoToken('json_encode_failed');
        }

        $payloadB64 = self::base64urlEncode($json);
        $sig = hash_hmac('sha256', $payloadB64, $secret, true);
        $token = $payloadB64 . '.' . self::base64urlEncode($sig);

        if (strlen($token) > self::MAX_TOKEN_LENGTH) {
            throw new InvalidSsoToken('token_too_long');
        }

        return $token;
    }

    /**
     * @param array<int, string>|null $knownApps
     * @return array<string, mixed>
     */
    public static function verify(
        string $token,
        string $secret,
        string $expectedAudience,
        ?int $now = null,
        ?array $knownApps = null,
    ): array {
        if ($token === '' || strlen($token) > self::MAX_TOKEN_LENGTH) {
            throw new InvalidSsoToken('token_length_invalid');
        }
        if (strlen($secret) < self::MIN_SECRET_BYTES) {
            throw new InvalidSsoToken('weak_secret');
        }
        if ($expectedAudience === '') {
            throw new InvalidSsoToken('invalid_config');
        }

        $parts = explode('.', $token);
        if (count($parts) !== 2 || $parts[0] === '' || $parts[1] === '') {
            throw new InvalidSsoToken('malformed_token');
        }

        [$payloadB64, $sigB64] = $parts;
        $payloadJson = self::base64urlDecode($payloadB64);
        $providedSig = self::base64urlDecode($sigB64);
        if ($payloadJson === null || $providedSig === null) {
            throw new InvalidSsoToken('invalid_base64url');
        }

        $expectedSig = hash_hmac('sha256', $payloadB64, $secret, true);
        if (! hash_equals($expectedSig, $providedSig)) {
            throw new InvalidSsoToken('invalid_signature');
        }

        $claims = json_decode($payloadJson, true);
        if (! is_array($claims)) {
            throw new InvalidSsoToken('invalid_json');
        }

        if (($claims['v'] ?? null) !== self::VERSION) {
            throw new InvalidSsoToken('invalid_version');
        }

        $aud = $claims['aud'] ?? null;
        if (! is_string($aud) || $aud !== $expectedAudience) {
            throw new InvalidSsoToken('invalid_audience');
        }

        $iss = $claims['iss'] ?? null;
        $allowedIssuers = $knownApps ?? self::configuredKnownApps();
        if (! is_string($iss) || $iss === '') {
            throw new InvalidSsoToken('unknown_issuer');
        }
        if ($allowedIssuers !== null && ! in_array($iss, $allowedIssuers, true)) {
            throw new InvalidSsoToken('unknown_issuer');
        }

        $emailRaw = $claims['email'] ?? null;
        if (! is_string($emailRaw)) {
            throw new InvalidSsoToken('invalid_email');
        }
        $email = strtolower(trim($emailRaw));
        if ($email === '' || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            throw new InvalidSsoToken('invalid_email');
        }
        $claims['email'] = $email;

        $iat = $claims['iat'] ?? null;
        $exp = $claims['exp'] ?? null;
        if (! is_int($iat) || ! is_int($exp)) {
            throw new InvalidSsoToken('invalid_timestamps');
        }

        $current = $now ?? time();
        if ($iat > ($current + self::MAX_FUTURE_SKEW_SECONDS)) {
            throw new InvalidSsoToken('iat_in_future');
        }
        if ($exp < $current || $exp <= $iat) {
            throw new InvalidSsoToken('token_expired');
        }
        if (($exp - $iat) > self::MAX_DURATION_SECONDS) {
            throw new InvalidSsoToken('duration_too_long');
        }

        $jti = $claims['jti'] ?? null;
        if (! is_string($jti) || strlen($jti) < 16) {
            throw new InvalidSsoToken('invalid_jti');
        }

        return $claims;
    }

    /**
     * Enforce single-use jti consumption using a cache store.
     */
    public static function assertNotReplayed(
        string $jti,
        int $ttlSeconds = self::MAX_DURATION_SECONDS,
        ?CacheRepository $cache = null,
    ): void {
        if ($jti === '' || strlen($jti) < 16) {
            throw new InvalidSsoToken('invalid_jti');
        }

        $key = 'sso:used:' . hash('sha256', $jti);
        $ttl = max(1, $ttlSeconds);

        try {
            $store = $cache ?? Cache::store();
            $claimed = $store->add($key, true, $ttl);
        } catch (Throwable) {
            throw new InvalidSsoToken('cache_unavailable');
        }

        if (! $claimed) {
            throw new InvalidSsoToken('replay');
        }
    }

    /**
     * @return array<int, string>|null
     */
    private static function configuredKnownApps(): ?array
    {
        if (! function_exists('app') || ! function_exists('config')) {
            return null;
        }

        try {
            if (! app()->bound('config')) {
                return null;
            }
            $known = config('sso.known_apps');
            if (is_array($known) && $known !== []) {
                return array_values(array_filter($known, 'is_string'));
            }
            $targets = config('sso.targets');
            if (is_array($targets) && $targets !== []) {
                return array_values(array_filter(array_keys($targets), 'is_string'));
            }
        } catch (Throwable) {
            return null;
        }

        return null;
    }

    public static function base64urlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    public static function base64urlDecode(string $data): ?string
    {
        if (! preg_match('/^[A-Za-z0-9\-_]+$/', $data)) {
            return null;
        }
        $remainder = strlen($data) % 4;
        if ($remainder === 1) {
            return null;
        }
        if ($remainder > 0) {
            $data .= str_repeat('=', 4 - $remainder);
        }
        $decoded = base64_decode(strtr($data, '-_', '+/'), true);

        return $decoded === false ? null : $decoded;
    }
}
