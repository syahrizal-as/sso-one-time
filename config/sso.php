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
