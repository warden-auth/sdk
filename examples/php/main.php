<?php
// Warden PHP example.
// 1. Fill in the block below from the Warden dashboard
//    (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
// 2. Run:  php main.php

declare(strict_types=1);

require_once __DIR__ . '/Warden.php';

use Warden\Client;
use Warden\WardenException;

// ---- Application credentials (replace with the values from your dashboard) ----
const APP_ID = 'YOUR_APP_ID';
const PUBLIC_KEY = 'YOUR_PUBLIC_KEY';
const VERSION = '1.0';
const API_URL = 'https://wardenauth.dev/api/v1';
// -------------------------------------------------------------------------------

function ask(string $prompt): string
{
    echo $prompt;
    return trim((string) fgets(STDIN));
}

function fmt(?int $ts): string
{
    return $ts ? date('Y-m-d H:i', $ts) : 'never';
}

try {
    $app = new Client(APP_ID, PUBLIC_KEY, VERSION, API_URL);

    echo "Connecting...\n";
    $app->init();
    echo "Connected.\n\n";

    echo "[1] Login\n";
    echo "[2] Register\n";
    echo "[3] Upgrade (add a key to an account)\n";
    echo "[4] License key only\n";
    switch (ask("\nChoose an option: ")) {
        case '1':
            $user = $app->login(ask('Username: '), ask('Password: '));
            break;
        case '2':
            $user = $app->register(ask('Username: '), ask('Password: '), ask('License key: '));
            break;
        case '3':
            $app->upgrade(ask('Username: '), ask('License key: '));
            echo "Upgraded. Log in to use the new subscription.\n";
            exit(0);
        case '4':
            $user = $app->license(ask('License key: '));
            break;
        default:
            echo "Unknown option.\n";
            exit(0);
    }

    echo "\nLogged in as {$user->username}\n";
    echo "  IP address:   {$user->ip}\n";
    echo '  Created:      ' . fmt($user->createDate) . "\n";
    echo '  Last login:   ' . fmt($user->lastLogin) . "\n";
    echo "  Subscriptions:\n";
    foreach ($user->subscriptions as $sub) {
        echo "    - {$sub->name} (level {$sub->level}), expires " . fmt($sub->expiry) . "\n";
    }

    // Your application code goes here. For example, read a server-side variable:
    //   $motd = $app->var('motd');

    echo "\nSession valid: " . ($app->check() ? 'true' : 'false') . "\n";
} catch (WardenException $e) {
    echo "\nError: {$e->getMessage()}\n";
}

ask("\nPress Enter to exit...");
