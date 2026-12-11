<?php

declare(strict_types=1);

namespace Syahrizaldev\SsoOneTime\Tests;

use PHPUnit\Framework\TestCase;
use Syahrizaldev\SsoOneTime\Exceptions\InvalidSsoToken;
use Syahrizaldev\SsoOneTime\SsoToken;

class SsoTokenTest extends TestCase
{
    private string $secret;
    private int $now;
    private array $baseClaims;

    protected function setUp(): void
    {
        parent::setUp();

        $this->secret = str_repeat('s', 32);
        $this->now = 1765000000;
        $jti = SsoToken::base64urlEncode(random_bytes(32));

        $this->baseClaims = [
            'v' => 1,
            'iss' => 'ejm',
            'aud' => 'ebm',
            'email' => '  User@Example.COM  ',
            'iat' => $this->now,
            'exp' => $this->now + 60,
            'jti' => $jti,
        ];
    }

    public function test_valid_token_accepted_and_email_normalized(): void
    {
        $token = SsoToken::issue($this->baseClaims, $this->secret);
        $verified = SsoToken::verify($token, $this->secret, 'ebm', $this->now + 10);

        $this->assertSame('user@example.com', $verified['email']);
    }

    public function test_tampered_signature_rejected(): void
    {
        $token = SsoToken::issue($this->baseClaims, $this->secret);
        $parts = explode('.', $token);
        $tampered = $parts[0] . '.' . strrev($parts[1]);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($tampered, $this->secret, 'ebm', $this->now);
    }

    public function test_wrong_secret_rejected(): void
    {
        $token = SsoToken::issue($this->baseClaims, $this->secret);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($token, str_repeat('x', 32), 'ebm', $this->now);
    }

    public function test_wrong_audience_rejected(): void
    {
        $token = SsoToken::issue($this->baseClaims, $this->secret);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($token, $this->secret, 'esm', $this->now);
    }

    public function test_unknown_issuer_rejected(): void
    {
        $badIss = SsoToken::issue(array_merge($this->baseClaims, ['iss' => 'unknown_app']), $this->secret);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($badIss, $this->secret, 'ebm', $this->now);
    }

    public function test_expired_token_rejected(): void
    {
        $token = SsoToken::issue($this->baseClaims, $this->secret);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($token, $this->secret, 'ebm', $this->now + 61);
    }

    public function test_future_iat_rejected(): void
    {
        $futureIat = SsoToken::issue(
            array_merge($this->baseClaims, ['iat' => $this->now + 10, 'exp' => $this->now + 70]),
            $this->secret
        );

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($futureIat, $this->secret, 'ebm', $this->now);
    }

    public function test_duration_over_120s_rejected(): void
    {
        $tooLongTtl = SsoToken::issue(array_merge($this->baseClaims, ['exp' => $this->now + 121]), $this->secret);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($tooLongTtl, $this->secret, 'ebm', $this->now);
    }

    public function test_malformed_token_rejected(): void
    {
        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify('not-a-valid-token', $this->secret, 'ebm', $this->now);
    }

    public function test_invalid_base64url_rejected(): void
    {
        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify('!!!.???', $this->secret, 'ebm', $this->now);
    }

    public function test_invalid_json_rejected(): void
    {
        $badJsonPayload = SsoToken::base64urlEncode('{invalid-json');
        $badJsonSig = SsoToken::base64urlEncode(hash_hmac('sha256', $badJsonPayload, $this->secret, true));

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($badJsonPayload . '.' . $badJsonSig, $this->secret, 'ebm', $this->now);
    }

    public function test_invalid_version_rejected(): void
    {
        $badVer = SsoToken::issue(array_merge($this->baseClaims, ['v' => 2]), $this->secret);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($badVer, $this->secret, 'ebm', $this->now);
    }

    public function test_oversized_token_rejected(): void
    {
        $oversized = str_repeat('a', 2049);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($oversized, $this->secret, 'ebm', $this->now);
    }

    public function test_short_secret_5_bytes_rejected(): void
    {
        $shortSecret = 'short';
        $payloadB64 = SsoToken::base64urlEncode((string) json_encode($this->baseClaims, JSON_UNESCAPED_SLASHES));
        $shortSig = SsoToken::base64urlEncode(hash_hmac('sha256', $payloadB64, $shortSecret, true));

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($payloadB64 . '.' . $shortSig, $shortSecret, 'ebm', $this->now);
    }

    public function test_short_secret_31_bytes_rejected(): void
    {
        $payloadB64 = SsoToken::base64urlEncode((string) json_encode($this->baseClaims, JSON_UNESCAPED_SLASHES));
        $secret31 = str_repeat('a', 31);
        $sig31 = SsoToken::base64urlEncode(hash_hmac('sha256', $payloadB64, $secret31, true));

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($payloadB64 . '.' . $sig31, $secret31, 'ebm', $this->now);
    }

    public function test_empty_secret_rejected(): void
    {
        $token = SsoToken::issue($this->baseClaims, $this->secret);

        $this->expectException(InvalidSsoToken::class);
        SsoToken::verify($token, '', 'ebm', $this->now);
    }

    public function test_exact_32_byte_secret_accepted(): void
    {
        $token = SsoToken::issue($this->baseClaims, $this->secret);
        $verified = SsoToken::verify($token, str_repeat('s', 32), 'ebm', $this->now + 5);

        $this->assertSame('user@example.com', $verified['email']);
    }
}
