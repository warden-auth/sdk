<?php
// sdk/PROTOCOL.md §3-4 against tests/sdk/run_conformance.py's mock server. `php conformance.php gmp` forces a backend.
declare(strict_types=1);

require_once __DIR__ . '/../../../sdk/php/Warden.php';

use Warden\Client;
use Warden\WardenException;

$backend = $argv[1] ?? null;
if ($backend !== null) {
    if (!($backend === 'sodium' ? function_exists('sodium_crypto_sign_verify_detached') : extension_loaded($backend))) {
        echo "backend $backend is not available in this PHP build\n";
        exit(1);
    }
    Warden\Ed25519::$backend = $backend;
}

$failures = [];
foreach (file(getenv('WARDEN_CONF_CASES'), FILE_IGNORE_NEW_LINES) as $line) {
    if (trim($line) === '' || str_starts_with($line, '#')) {
        continue;
    }
    [$name, $expect] = preg_split('/\s+/', trim($line));
    $app = new Client($name, getenv('WARDEN_CONF_PUBLIC_KEY'), '1.0', getenv('WARDEN_CONF_URL'));
    $app->hwid = 'conformance-hwid';
    $ok = true;
    $message = '';
    try {
        $app->init();
    } catch (WardenException $e) {
        $ok = false;
        $message = $e->getMessage();
    } catch (Throwable $e) {
        $ok = false;
        $message = $e->getMessage();
        $failures[] = "$name: threw " . get_class($e) . " instead of WardenException: $message";
    }

    if ($expect === 'ok') {
        if (!$ok || $app->sessionId !== 'conformance-session') $failures[] = "$name: expected success, got \"$message\"";
    } elseif ($ok) {
        $failures[] = "$name: accepted, expected rejection ($expect)";
    } elseif ($expect !== 'error' && stripos($message, $expect) === false) {
        $failures[] = "$name: message \"$message\" should mention \"$expect\"";
    } elseif ($app->sessionId !== null) {
        $failures[] = "$name: rejected response still set a session";
    }
}

echo $failures ? implode("\n", $failures) . "\n" : 'CONFORMANCE OK (' . ($backend ?? 'auto') . ")\n";
exit($failures ? 1 : 0);
