<?php

namespace Syahrizaldev\SsoOneTime\Console;

use Illuminate\Console\Command;
use Syahrizaldev\SsoOneTime\SsoToken;

class SsoSecretCommand extends Command
{
    /**
     * @var string
     */
    protected $signature = 'sso:secret
        {--show : Display the generated secret instead of modifying .env}
        {--force : Force the operation to run when in production}';

    /**
     * @var string
     */
    protected $description = 'Generate a random SSO_SHARED_SECRET and write it to .env';

    public function handle(): int
    {
        $secret = self::generateSecret();

        if ($this->option('show')) {
            $this->line($secret);

            return self::SUCCESS;
        }

        $envPath = $this->laravel->basePath('.env');
        if (! is_file($envPath)) {
            $this->error('.env file not found. Create .env first or run with --show.');

            return self::FAILURE;
        }

        if (
            $this->laravel->environment('production')
            && ! $this->option('force')
            && ! $this->confirm('Application is in production. Overwrite SSO_SHARED_SECRET in .env?')
        ) {
            return self::FAILURE;
        }

        $current = file_get_contents($envPath);
        if ($current === false) {
            $this->error('Unable to read .env file.');

            return self::FAILURE;
        }

        $updated = self::upsertEnvSecret($current, $secret);
        if (file_put_contents($envPath, $updated) === false) {
            $this->error('Unable to write .env file.');

            return self::FAILURE;
        }

        $this->info('SSO_SHARED_SECRET set successfully.');
        $this->line('Share this same secret across all participating SSO apps:');
        $this->line($secret);

        return self::SUCCESS;
    }

    public static function generateSecret(): string
    {
        // 32 random bytes -> 64 hex chars (>= SsoToken::MIN_SECRET_BYTES)
        return bin2hex(random_bytes(SsoToken::MIN_SECRET_BYTES));
    }

    public static function upsertEnvSecret(string $envContents, string $secret): string
    {
        if (preg_match('/^SSO_SHARED_SECRET=.*$/m', $envContents) === 1) {
            return (string) preg_replace('/^SSO_SHARED_SECRET=.*$/m', 'SSO_SHARED_SECRET=' . $secret, $envContents, 1);
        }

        $separator = ($envContents === '' || str_ends_with($envContents, "\n")) ? '' : "\n";

        return $envContents . $separator . 'SSO_SHARED_SECRET=' . $secret . "\n";
    }
}
