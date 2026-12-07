<?php
// Warden PHP SDK: a single file with no dependencies (PHP 8.1+).
//
//   require_once __DIR__ . '/Warden.php';
//   $app = new Warden\Client('YOUR_APP_ID', 'YOUR_PUBLIC_KEY', '1.0', 'https://wardenauth.dev/api/v1');
//   $app->init();
//   $user = $app->license($key);
//
// Every response is verified against your application's Ed25519 public key, and the nonce
// and timestamp are checked, so a fake or tampered auth server is rejected. Signatures use
// ext-sodium when it's loaded, otherwise a built-in RFC 8032 verifier (GMP or bcmath).
// HTTPS needs ext-openssl (or ext-curl).

declare(strict_types=1);

namespace Warden;

const SDK_VERSION = '1.2.0';

class WardenException extends \Exception
{
    /** @param array<string, mixed> $response The server's reply when it rejected the request. */
    public function __construct(string $message, public readonly array $response = [])
    {
        parent::__construct($message);
    }
}

final class Subscription
{
    public function __construct(
        public readonly string $name,
        public readonly int $level,
        public readonly int $expiry,
        public readonly int $timeLeft,
    ) {}
}

final class User
{
    /** @param Subscription[] $subscriptions */
    public function __construct(
        public readonly string $username,
        public readonly string $ip,
        public readonly string $hwid,
        public readonly int $createDate,
        public readonly ?int $lastLogin,
        public readonly array $subscriptions,
    ) {}
}

final class AppInfo
{
    public function __construct(
        public readonly int $numUsers = 0,
        public readonly int $numOnlineUsers = 0,
        public readonly int $numKeys = 0,
        public readonly ?string $version = null,
    ) {}
}

final class ChatMessage
{
    public function __construct(public readonly string $author, public readonly string $message, public readonly int $timestamp) {}
}

final class Client
{
    private const MAX_CLOCK_SKEW = 300; // seconds

    private string $publicKey;
    /** Hashed machine id sent with auth calls. May be overridden before init(). */
    public string $hwid;
    /** @var array<string, string> Extra HTTP headers sent with every request. */
    public array $headers = [];
    /** Keep this between page loads (e.g. in $_SESSION) to reuse a session. */
    public ?string $sessionId = null;
    public ?User $user = null;
    public AppInfo $appInfo;

    public function __construct(
        private string $appId,
        string $publicKeyHex,
        private string $version = '1.0',
        private string $apiUrl = 'https://wardenauth.dev/api/v1',
    ) {
        $key = ctype_xdigit($publicKeyHex) && strlen($publicKeyHex) === 64 ? hex2bin($publicKeyHex) : false;
        if ($key === false) {
            throw new WardenException('Invalid public key. Copy it from the Warden dashboard.');
        }
        $this->publicKey = $key;
        $this->apiUrl = rtrim($apiUrl, '/');
        $this->hwid = self::hardwareId();
        $this->appInfo = new AppInfo();
    }

    // --- transport -----------------------------------------------------------------

    /** @param array<string, ?string> $params */
    private function request(string $type, array $params = []): array
    {
        $nonce = bin2hex(random_bytes(16));
        $payload = ['type' => $type, 'app_id' => $this->appId, 'nonce' => $nonce];
        if ($this->sessionId !== null && $type !== 'init') {
            $payload['sessionid'] = $this->sessionId;
        }
        foreach ($params as $k => $v) {
            if ($v !== null) {
                $payload[$k] = $v;
            }
        }
        $body = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);

        [$status, $headers, $raw] = $this->post($body);

        $signature = $headers['x-warden-signature'] ?? null;
        $timestamp = $headers['x-warden-timestamp'] ?? null;
        if ($signature === null || $timestamp === null) {
            $decoded = json_decode($raw, true);
            $message = is_array($decoded) && is_string($decoded['message'] ?? null) ? $decoded['message'] : "Unexpected response (HTTP $status)";
            throw new WardenException($message);
        }

        $sig = ctype_xdigit($signature) && strlen($signature) === 128 ? hex2bin($signature) : false;
        if ($sig === false || !Ed25519::verify($sig, $timestamp . '.' . $raw, $this->publicKey)) {
            throw new WardenException('Response signature is invalid. The server may be spoofed.');
        }
        if (abs(time() - (int) $timestamp) > self::MAX_CLOCK_SKEW) {
            throw new WardenException('Response timestamp is outside the allowed window. Check your system clock.');
        }

        $data = json_decode($raw, true);
        if (!is_array($data)) {
            throw new WardenException('Malformed response.');
        }
        if (($data['nonce'] ?? null) !== $nonce) {
            throw new WardenException('Response nonce mismatch (possible replay).');
        }
        if (($data['success'] ?? false) !== true) {
            throw new WardenException(is_string($data['message'] ?? null) ? $data['message'] : 'Request failed', $data);
        }
        return $data;
    }

    /** @return array{int, array<string, string>, string} status, lower-cased headers, body */
    private function post(string $body): array
    {
        $headerLines = ['Content-Type: application/json'];
        foreach ($this->headers as $k => $v) {
            $headerLines[] = "$k: $v";
        }

        if (function_exists('curl_init')) {
            $headers = [];
            $ch = curl_init($this->apiUrl);
            curl_setopt_array($ch, [
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => $body,
                CURLOPT_HTTPHEADER => $headerLines,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT => 15,
                CURLOPT_HEADERFUNCTION => function ($ch, string $line) use (&$headers): int {
                    $parts = explode(':', $line, 2);
                    if (count($parts) === 2) {
                        $headers[strtolower(trim($parts[0]))] = trim($parts[1]);
                    }
                    return strlen($line);
                },
            ]);
            $raw = curl_exec($ch);
            if ($raw === false) {
                throw new WardenException('Could not reach the Warden server: ' . curl_error($ch));
            }
            return [(int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE), $headers, (string) $raw];
        }

        if (str_starts_with($this->apiUrl, 'https:') && !extension_loaded('openssl')) {
            throw new WardenException('HTTPS needs the openssl (or curl) extension. Enable extension=openssl in php.ini.');
        }
        $context = stream_context_create(['http' => [
            'method' => 'POST',
            'header' => implode("\r\n", $headerLines),
            'content' => $body,
            'timeout' => 15,
            'ignore_errors' => true, // read signed error responses too
        ]]);
        $raw = @file_get_contents($this->apiUrl, false, $context);
        $lines = function_exists('http_get_last_response_headers') ? (http_get_last_response_headers() ?? []) : ($http_response_header ?? []);
        if ($raw === false || !$lines) {
            $error = error_get_last()['message'] ?? 'no response';
            throw new WardenException("Could not reach the Warden server: $error");
        }
        $status = preg_match('#^HTTP/\S+\s+(\d+)#', $lines[0], $m) ? (int) $m[1] : 0;
        $headers = [];
        foreach (array_slice($lines, 1) as $line) {
            $parts = explode(':', $line, 2);
            if (count($parts) === 2) {
                $headers[strtolower(trim($parts[0]))] = trim($parts[1]);
            }
        }
        return [$status, $headers, $raw];
    }

    private function setUser(array $data): User
    {
        $info = is_array($data['info'] ?? null) ? $data['info'] : [];
        $subs = [];
        foreach ($info['subscriptions'] ?? [] as $s) {
            $subs[] = new Subscription((string) ($s['subscription'] ?? ''), (int) ($s['level'] ?? 0), (int) ($s['expiry'] ?? 0), (int) ($s['timeleft'] ?? 0));
        }
        return $this->user = new User(
            (string) ($info['username'] ?? ''),
            (string) ($info['ip'] ?? ''),
            (string) ($info['hwid'] ?? ''),
            (int) ($info['createdate'] ?? 0),
            isset($info['lastlogin']) ? (int) $info['lastlogin'] : null,
            $subs,
        );
    }

    private static function toAppInfo(mixed $d): AppInfo
    {
        $d = is_array($d) ? $d : [];
        return new AppInfo((int) ($d['numUsers'] ?? 0), (int) ($d['numOnlineUsers'] ?? 0), (int) ($d['numKeys'] ?? 0), isset($d['version']) ? (string) $d['version'] : null);
    }

    // --- API -------------------------------------------------------------------------

    /** Starts a session. Must be called before anything else. */
    public function init(?string $hash = null): void
    {
        $data = $this->request('init', ['ver' => $this->version, 'hash' => $hash ?? self::fileHash(), 'hwid' => $this->hwid]);
        $this->sessionId = (string) $data['sessionid'];
        $this->appInfo = self::toAppInfo($data['appinfo'] ?? null);
    }

    public function login(string $username, string $password): User
    {
        return $this->setUser($this->request('login', ['username' => $username, 'pass' => $password, 'hwid' => $this->hwid]));
    }

    /** Creates an account by redeeming a license key. */
    public function register(string $username, string $password, string $key, ?string $email = null): User
    {
        return $this->setUser($this->request('register', ['username' => $username, 'pass' => $password, 'key' => $key, 'email' => $email, 'hwid' => $this->hwid]));
    }

    /** Logs in with just a license key. */
    public function license(string $key): User
    {
        return $this->setUser($this->request('license', ['key' => $key, 'hwid' => $this->hwid]));
    }

    public function upgrade(string $username, string $key): void
    {
        $this->request('upgrade', ['username' => $username, 'key' => $key, 'hwid' => $this->hwid]);
    }

    /** Whether the session is still authenticated. */
    public function check(): bool
    {
        try {
            $this->request('check');
            return true;
        } catch (WardenException) {
            return false;
        }
    }

    /** Whether this machine's IP or HWID is blacklisted. */
    public function checkBlacklist(): bool
    {
        try {
            $this->request('checkblacklist', ['hwid' => $this->hwid]);
            return true;
        } catch (WardenException) {
            return false;
        }
    }

    /** Fetches a global variable. */
    public function var(string $name): ?string
    {
        return $this->request('var', ['varid' => $name])['value'] ?? null;
    }

    public function getVar(string $name): ?string
    {
        return $this->request('getvar', ['var' => $name])['response'] ?? null;
    }

    public function setVar(string $name, string $value): void
    {
        $this->request('setvar', ['var' => $name, 'data' => $value]);
    }

    /**
     * A file's details without downloading it: name, size, sha256, version, and release and
     * notes (the dashboard release label and notes, or null).
     *
     * @return array{name: ?string, size: int, sha256: ?string, version: ?string, release: ?string, notes: ?string}
     */
    public function fileInfo(string $fileId): array
    {
        $d = $this->request('file', ['fileid' => $fileId, 'meta' => '1']);
        return [
            'name' => $d['name'] ?? null,
            'size' => (int) ($d['size'] ?? 0),
            'sha256' => $d['sha256'] ?? null,
            'version' => $d['version'] ?? null,
            'release' => $d['release'] ?? null,
            'notes' => $d['notes'] ?? null,
        ];
    }

    /** Downloads a file into memory. */
    public function file(string $fileId): string
    {
        $data = $this->request('file', ['fileid' => $fileId]);
        if (isset($data['contents'])) {
            return base64_decode((string) $data['contents'], true) ?: '';
        }
        $contents = @file_get_contents((string) $data['url']);
        if ($contents === false) {
            throw new WardenException('Could not download file.');
        }
        return $contents;
    }

    public function webhook(string $webId, string $params = '', ?string $body = null, string $contentType = 'application/json'): ?string
    {
        return $this->request('webhook', ['webid' => $webId, 'params' => $params, 'body' => $body, 'conttype' => $contentType])['response'] ?? null;
    }

    public function log(string $message): void
    {
        $this->request('log', ['message' => $message, 'pcuser' => (string) (getenv('USERNAME') ?: getenv('USER') ?: get_current_user())]);
    }

    public function ban(string $reason = ''): void
    {
        $this->request('ban', ['reason' => $reason]);
    }

    /**
     * Report tampering your program detected. $kind is "debugger", "tool", "hook" or "modified";
     * $detail names what was found (e.g. "x64dbg.exe"). Follow the returned action: "continue",
     * "refuse" (stop, and show message) or "banned", following the app's tamper setting.
     *
     * @return array{action: string, message: string}
     */
    public function tamper(string $kind, string $detail = ''): array
    {
        $data = $this->request('tamper', ['kind' => $kind, 'detail' => $detail, 'hwid' => $this->hwid]);
        return ['action' => (string) (($data['action'] ?? '') ?: 'continue'), 'message' => (string) ($data['message'] ?? '')];
    }

    /** @return string[] */
    public function fetchOnline(): array
    {
        return array_map(fn ($u) => (string) ($u['credential'] ?? ''), $this->request('fetchonline')['users'] ?? []);
    }

    public function fetchStats(): AppInfo
    {
        return $this->appInfo = self::toAppInfo($this->request('fetchstats')['appinfo'] ?? null);
    }

    /** @return ChatMessage[] */
    public function chatGet(string $channel): array
    {
        return array_map(
            fn ($m) => new ChatMessage((string) ($m['author'] ?? ''), (string) ($m['message'] ?? ''), (int) ($m['timestamp'] ?? 0)),
            $this->request('chatget', ['channel' => $channel])['messages'] ?? [],
        );
    }

    public function chatSend(string $channel, string $message): void
    {
        $this->request('chatsend', ['channel' => $channel, 'message' => $message]);
    }

    public function logout(): void
    {
        $this->request('logout');
        $this->sessionId = null;
        $this->user = null;
    }

    /** SHA-256 of the entry script, for the dashboard's hash check. */
    public static function fileHash(): string
    {
        $script = $_SERVER['SCRIPT_FILENAME'] ?? null;
        return is_string($script) && is_file($script) ? (string) hash_file('sha256', $script) : '';
    }

    /** A hashed, stable identifier for this machine. */
    public static function hardwareId(): string
    {
        $raw = '';
        if (PHP_OS_FAMILY === 'Windows') {
            $out = (string) @shell_exec('reg query HKLM\SOFTWARE\Microsoft\Cryptography /v MachineGuid 2>NUL');
            if (preg_match('/MachineGuid\s+REG_SZ\s+(\S+)/', $out, $m)) {
                $raw = $m[1];
            }
        } elseif (PHP_OS_FAMILY === 'Darwin') {
            $out = (string) @shell_exec('ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null');
            if (preg_match('/"IOPlatformUUID" = "([^"]+)"/', $out, $m)) {
                $raw = $m[1];
            }
        } else {
            foreach (['/etc/machine-id', '/var/lib/dbus/machine-id'] as $f) {
                if (is_readable($f)) {
                    $raw = trim((string) file_get_contents($f));
                    break;
                }
            }
        }
        if ($raw === '') {
            $raw = (string) gethostname();
        }
        return hash('sha256', 'warden:' . $raw);
    }
}

/**
 * Ed25519 signature verification (RFC 8032 §5.1.7). Uses ext-sodium when loaded; otherwise
 * a small pure-PHP implementation on GMP or bcmath (one of which ships with most PHP builds).
 */
final class Ed25519
{
    private static string $p;
    private static string $l;
    private static string $d;
    private static string $sqrtM1;
    /** @var string[]|null */
    private static ?array $base = null;
    private static bool $gmp = false;
    /** 'sodium', 'gmp' or 'bcmath' to force a backend (used by the tests); null picks the fastest available. */
    public static ?string $backend = null;

    public static function verify(string $signature, string $message, string $publicKey): bool
    {
        if (strlen($signature) !== 64 || strlen($publicKey) !== 32) {
            return false;
        }
        $backend = self::$backend
            ?? (function_exists('sodium_crypto_sign_verify_detached') ? 'sodium' : (extension_loaded('gmp') ? 'gmp' : 'bcmath'));
        if ($backend === 'sodium' && function_exists('sodium_crypto_sign_verify_detached')) {
            return sodium_crypto_sign_verify_detached($signature, $message, $publicKey);
        }
        if (!extension_loaded($backend === 'sodium' ? 'none' : $backend)) {
            throw new WardenException('Signature checks need ext-sodium, ext-gmp or ext-bcmath. Enable one in php.ini.');
        }
        self::$gmp = $backend === 'gmp';
        self::setup();
        $a = self::decode($publicKey);
        $r = self::decode(substr($signature, 0, 32));
        $s = self::le(substr($signature, 32));
        if ($a === null || $r === null || self::cmp($s, self::$l) >= 0) {
            return false;
        }
        $h = self::mod(self::le(hash('sha512', substr($signature, 0, 32) . $publicKey . $message, true)), self::$l);
        $left = self::mul($s, self::$base);
        $right = self::add($r, self::mul($h, $a));
        return self::cmp(self::fp(self::sub(self::m($left[0], $right[2]), self::m($right[0], $left[2]))), '0') === 0
            && self::cmp(self::fp(self::sub(self::m($left[1], $right[2]), self::m($right[1], $left[2]))), '0') === 0;
    }

    // --- big-integer helpers (decimal strings) ------------------------------------

    private static function addi(string $a, string $b): string { return self::$gmp ? gmp_strval(gmp_add($a, $b)) : bcadd($a, $b, 0); }
    private static function sub(string $a, string $b): string { return self::$gmp ? gmp_strval(gmp_sub($a, $b)) : bcsub($a, $b, 0); }
    private static function muli(string $a, string $b): string { return self::$gmp ? gmp_strval(gmp_mul($a, $b)) : bcmul($a, $b, 0); }
    private static function cmp(string $a, string $b): int { return self::$gmp ? gmp_cmp($a, $b) <=> 0 : bccomp($a, $b, 0); }

    private static function mod(string $a, string $m): string
    {
        if (self::$gmp) {
            return gmp_strval(gmp_mod($a, $m)); // gmp_mod is always non-negative
        }
        $r = bcmod($a, $m, 0);
        return $r[0] === '-' ? bcadd($r, $m, 0) : $r;
    }

    private static function fp(string $a): string { return self::mod($a, self::$p); }
    private static function m(string $a, string $b): string { return self::fp(self::muli($a, $b)); }

    private static function powmod(string $b, string $e): string
    {
        return self::$gmp ? gmp_strval(gmp_powm($b, $e, self::$p)) : bcpowmod(self::fp($b), $e, self::$p, 0);
    }

    private static function inv(string $a): string { return self::powmod($a, self::sub(self::$p, '2')); }

    private static function le(string $bytes): string
    {
        $hex = bin2hex(strrev($bytes));
        if (self::$gmp) {
            return gmp_strval(gmp_init($hex, 16));
        }
        $n = '0';
        foreach (str_split($hex, 7) as $chunk) {
            $n = bcadd(bcmul($n, bcpow('16', (string) strlen($chunk), 0), 0), (string) hexdec($chunk), 0);
        }
        return $n;
    }

    private static function isOdd(string $a): bool { return ((int) substr($a, -1)) % 2 === 1; }

    private static function setup(): void
    {
        // Constants are decimal strings, so they're shared by the GMP and bcmath code paths.
        if (self::$base !== null) {
            return;
        }
        self::$p = self::sub(self::$gmp ? gmp_strval(gmp_pow(2, 255)) : bcpow('2', '255', 0), '19');
        self::$l = self::addi(self::$gmp ? gmp_strval(gmp_pow(2, 252)) : bcpow('2', '252', 0), '27742317777372353535851937790883648493');
        self::$d = self::m(self::fp('-121665'), self::inv('121666'));
        self::$sqrtM1 = self::powmod('2', self::$gmp ? gmp_strval(gmp_div_q(gmp_sub(self::$p, 1), 4)) : bcdiv(bcsub(self::$p, '1', 0), '4', 0));
        // Base point: y = 4/5, x positive (even).
        $y = self::m('4', self::inv('5'));
        $x = self::recoverX($y, false);
        self::$base = [$x, $y, '1', self::m($x, $y)];
    }

    private static function recoverX(string $y, bool $sign): ?string
    {
        $y2 = self::m($y, $y);
        $x2 = self::m(self::sub($y2, '1'), self::inv(self::addi(self::m(self::$d, $y2), '1')));
        if (self::cmp($x2, '0') === 0) {
            return $sign ? null : '0';
        }
        $exp = self::$gmp ? gmp_strval(gmp_div_q(gmp_add(self::$p, 3), 8)) : bcdiv(bcadd(self::$p, '3', 0), '8', 0);
        $x = self::powmod($x2, $exp);
        if (self::cmp(self::fp(self::sub(self::m($x, $x), $x2)), '0') !== 0) {
            $x = self::m($x, self::$sqrtM1);
        }
        if (self::cmp(self::fp(self::sub(self::m($x, $x), $x2)), '0') !== 0) {
            return null;
        }
        if (self::isOdd($x) !== $sign) {
            $x = self::sub(self::$p, $x);
        }
        return $x;
    }

    /** @return string[]|null */
    private static function decode(string $bytes): ?array
    {
        $sign = (ord($bytes[31]) & 0x80) !== 0;
        $bytes[31] = chr(ord($bytes[31]) & 0x7f);
        $y = self::le($bytes);
        if (self::cmp($y, self::$p) >= 0) {
            return null;
        }
        $x = self::recoverX($y, $sign);
        return $x === null ? null : [$x, $y, '1', self::m($x, $y)];
    }

    /** Extended-coordinates point addition. @param string[] $p1 @param string[] $p2 @return string[] */
    private static function add(array $p1, array $p2): array
    {
        [$x1, $y1, $z1, $t1] = $p1;
        [$x2, $y2, $z2, $t2] = $p2;
        $a = self::m(self::sub($y1, $x1), self::sub($y2, $x2));
        $b = self::m(self::addi($y1, $x1), self::addi($y2, $x2));
        $c = self::m(self::m('2', self::m($t1, $t2)), self::$d);
        $d = self::m('2', self::m($z1, $z2));
        $e = self::sub($b, $a);
        $f = self::sub($d, $c);
        $g = self::addi($d, $c);
        $h = self::addi($b, $a);
        return [self::m($e, $f), self::m($g, $h), self::m($f, $g), self::m($e, $h)];
    }

    /** @param string[] $point @return string[] */
    private static function mul(string $scalar, array $point): array
    {
        $bits = self::$gmp ? gmp_strval(gmp_init($scalar), 2) : self::toBinary($scalar);
        $r = ['0', '1', '1', '0'];
        for ($i = strlen($bits) - 1; $i >= 0; $i--) {
            if ($bits[$i] === '1') {
                $r = self::add($r, $point);
            }
            $point = self::add($point, $point);
        }
        return $r;
    }

    private static function toBinary(string $n): string
    {
        $bits = '';
        while (bccomp($n, '0', 0) > 0) {
            $bits = bcmod($n, '2', 0) . $bits;
            $n = bcdiv($n, '2', 0);
        }
        return $bits === '' ? '0' : $bits;
    }
}
