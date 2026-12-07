<?php
declare(strict_types=1);

require_once __DIR__ . '/../../../sdk/php/Warden.php';

use Warden\Client;
use Warden\WardenException;

function step(int $n, bool $ok, string $what): void
{
    if (!$ok) {
        echo "step $n failed: $what\n";
        exit(1);
    }
}

// `php smoke.php gmp` forces a signature backend; with no argument the SDK picks one.
$backend = $argv[1] ?? (function_exists('sodium_crypto_sign_verify_detached') ? 'sodium' : (extension_loaded('gmp') ? 'gmp' : 'bcmath'));
if (!($backend === 'sodium' ? function_exists('sodium_crypto_sign_verify_detached') : extension_loaded($backend))) {
    echo "backend $backend is not available in this PHP build\n";
    exit(1);
}
Warden\Ed25519::$backend = $backend;
[$appId, $publicKey, $apiUrl] = [getenv('WARDEN_APP_ID'), getenv('WARDEN_PUBLIC_KEY'), getenv('WARDEN_API_URL')];
// Each backend run gets its own key and "machines" so the runs don't collide.
$key = getenv('WARDEN_KEY') . '-' . $backend;

try {
    (new Client($appId, str_repeat('11', 32), '1.0', $apiUrl))->init();
    step(1, false, 'wrong public key accepted');
} catch (WardenException $e) {
    step(1, str_contains(strtolower($e->getMessage()), 'signature'), $e->getMessage());
}

$app = new Client($appId, $publicKey, '1.0', $apiUrl);
$app->hwid = "smoke-hwid-$backend-a";
$app->init();
step(2, $app->sessionId !== null, 'no session');
step(3, $app->license($key)->username === $key, 'username');
step(4, $app->var('motd') === 'hello world', 'motd');
$app->setVar('smoke', '42');
step(5, $app->getVar('smoke') === '42', 'getvar');
step(6, $app->check(), 'check');

step(9, bin2hex($app->file(getenv('WARDEN_FILE_ID'))) === getenv('WARDEN_FILE_HEX'), 'file contents');
step(10, str_contains((string) $app->webhook('site', 'nuget/index.json'), 'PackageBaseAddress'), 'webhook');
$tag = getenv('WARDEN_CHAT_TAG') . "-$backend";
$app->chatSend('general', $tag);
step(11, count(array_filter($app->chatGet('general'), fn ($m) => $m->message === $tag)) > 0, 'chat');
$app->log("smoke log $tag");
step(12, true, 'log');
step(13, in_array($key, $app->fetchOnline(), true), 'fetchOnline');
step(14, $app->fetchStats()->numKeys >= 1, 'fetchStats');
step(15, $app->checkBlacklist() === false, 'checkBlacklist');
step(16, $app->tamper('hook', 'smoke')['action'] === 'continue', 'tamper');

$other = new Client($appId, $publicKey, '1.0', $apiUrl);
$other->hwid = "smoke-hwid-$backend-b";
$other->init();
try {
    $other->license($key);
    step(7, false, 'second machine accepted');
} catch (WardenException $e) {
    step(7, str_contains($e->getMessage(), 'another machine') || str_contains(strtolower($e->getMessage()), 'mismatch'), $e->getMessage());
}

$app->logout();
step(8, $app->sessionId === null, 'logout');
echo "SMOKE OK ($backend)\n";
