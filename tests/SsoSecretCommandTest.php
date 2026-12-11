<?php

declare(strict_types=1);

namespace Syahrizaldev\SsoOneTime\Tests;

use PHPUnit\Framework\TestCase;
use Syahrizaldev\SsoOneTime\Console\SsoSecretCommand;
use Syahrizaldev\SsoOneTime\SsoToken;

class SsoSecretCommandTest extends TestCase
{
    public function test_generate_secret_meets_minimum_length_and_is_hex(): void
    {
        $secret = SsoSecretCommand::generateSecret();

        $this->assertGreaterThanOrEqual(SsoToken::MIN_SECRET_BYTES, strlen($secret));
        $this->assertSame(64, strlen($secret));
        $this->assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $secret);
    }

    public function test_upsert_env_secret_replaces_existing_line(): void
    {
        $env = "APP_NAME=Motoreko\nSSO_SHARED_SECRET=old-secret\nSSO_ENABLED=true\n";
        $updated = SsoSecretCommand::upsertEnvSecret($env, 'new-secret-value');

        $this->assertSame("APP_NAME=Motoreko\nSSO_SHARED_SECRET=new-secret-value\nSSO_ENABLED=true\n", $updated);
    }

    public function test_upsert_env_secret_appends_when_missing(): void
    {
        $env = "APP_NAME=Motoreko\nSSO_ENABLED=true";
        $updated = SsoSecretCommand::upsertEnvSecret($env, 'new-secret-value');

        $this->assertSame("APP_NAME=Motoreko\nSSO_ENABLED=true\nSSO_SHARED_SECRET=new-secret-value\n", $updated);
    }
}
