<?php

namespace Syahrizaldev\SsoOneTime;

use Illuminate\Support\ServiceProvider;
use Syahrizaldev\SsoOneTime\Console\SsoSecretCommand;

class SsoServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/sso.php', 'sso');
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->commands([
                SsoSecretCommand::class,
            ]);

            $this->publishes([
                __DIR__ . '/../config/sso.php' => config_path('sso.php'),
            ], 'sso-config');
        }
    }
}
