<?php

return [
    'enabled' => (bool) env('SSO_ENABLED', false),
    'app_id' => env('SSO_APP_ID'),
    'secret' => env('SSO_SHARED_SECRET'),
    // Optional explicit issuer whitelist; defaults to array_keys(config('sso.targets', []))
    'known_apps' => null,
    'targets' => [
        'app1' => 'https://app1.example.com/sso/login',
        'app2' => 'https://app2.example.com/sso/login',
    ],
];
