<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

$authLogFile = __DIR__ . '/../data/intranet-auth.json';
$usersFile = __DIR__ . '/data/users.php';
$suricataEve = '/var/log/suricata/eve.json';
$suricataFast = '/var/log/suricata/fast.log';

$targets = [
    ['id' => 'dc01', 'name' => 'WIN-SERVEUR - AD DS', 'kind' => 'Serveur', 'address' => '172.25.0.122', 'check' => 'ping', 'critical' => true],
    ['id' => 'dns', 'name' => 'DNS interne', 'kind' => 'Service', 'address' => '172.25.0.122', 'check' => 'tcp', 'port' => 53, 'critical' => true],
    ['id' => 'dhcp', 'name' => 'DHCP Windows', 'kind' => 'Service', 'address' => '172.25.0.122', 'check' => 'ping', 'critical' => true],
    ['id' => 'freepbx', 'name' => 'TEL-SERVEUR - FreePBX', 'kind' => 'Application', 'address' => '192.168.30.10', 'check' => 'tcp', 'port' => 80, 'critical' => true],
];

function jsonResponse(array $payload, int $code = 200): never
{
    http_response_code($code);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function readJsonFile(string $file): array
{
    if (!is_file($file)) {
        return [];
    }
    $raw = file_get_contents($file);
    $decoded = json_decode($raw ?: '[]', true);
    return is_array($decoded) ? $decoded : [];
}

function writeJsonFile(string $file, array $data): void
{
    $dir = dirname($file);
    if (!is_dir($dir)) {
        mkdir($dir, 0750, true);
    }
    file_put_contents($file, json_encode(array_slice($data, -1000), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX);
}

function readLocalAccounts(string $file): array
{
    if (!is_readable($file)) {
        return [];
    }
    $users = require $file;
    return array_filter($users, static fn($user) => is_array($user));
}

function localAuthenticate(string $password, array $account): bool
{
    $passwordHash = (string)($account['passwordHash'] ?? '');
    return $password !== ''
        && $passwordHash !== ''
        && password_verify($password, $passwordHash);
}

function publicUsers(array $accounts): array
{
    $public = [];
    foreach ($accounts as $username => $user) {
        $public[$username] = [
            'displayName' => (string)($user['displayName'] ?? $username),
            'role' => (string)($user['role'] ?? 'Utilisateur'),
            'canAccessDirection' => (bool)($user['canAccessDirection'] ?? false),
            'isAdmin' => (bool)($user['isAdmin'] ?? false),
            'mail' => (string)($user['mail'] ?? ''),
            'telephoneNumber' => (string)($user['telephoneNumber'] ?? ''),
            'title' => (string)($user['title'] ?? ''),
            'department' => (string)($user['department'] ?? ''),
            'source' => (string)($user['source'] ?? 'local'),
        ];
    }
    return $public;
}

function appendAuthLog(string $file, string $username, string $result, string $reason): int
{
    $logs = readJsonFile($file);
    $logs[] = [
        'id' => 'srv-' . bin2hex(random_bytes(8)),
        'time' => gmdate('c'),
        'username' => $username !== '' ? $username : 'inconnu',
        'result' => $result === 'SUCCESS' ? 'SUCCESS' : 'FAILED',
        'reason' => $reason,
        'sourceIp' => $_SERVER['REMOTE_ADDR'] ?? '-',
        'userAgent' => substr((string)($_SERVER['HTTP_USER_AGENT'] ?? '-'), 0, 180),
    ];
    writeJsonFile($file, $logs);
    return count($logs);
}

function tailLines(string $file, int $lines = 1000, int $chunkSize = 8192): array
{
    if (!is_readable($file)) {
        return [];
    }
    $handle = fopen($file, 'rb');
    if (!$handle) {
        return [];
    }
    fseek($handle, 0, SEEK_END);
    $position = ftell($handle);
    $buffer = '';
    while ($position > 0 && substr_count($buffer, "\n") <= $lines) {
        $readSize = min($chunkSize, $position);
        $position -= $readSize;
        fseek($handle, $position);
        $buffer = fread($handle, $readSize) . $buffer;
    }
    fclose($handle);
    $rows = array_filter(explode("\n", trim($buffer)), static fn($line) => $line !== '');
    return array_slice($rows, -$lines);
}

function analyzeAuth(array $logs): array
{
    $windowStart = time() - 300;
    $groups = [];
    $failures = 0;
    $successes = 0;
    foreach ($logs as $entry) {
        if (($entry['result'] ?? '') === 'FAILED') {
            $failures++;
            $time = strtotime((string)($entry['time'] ?? '')) ?: 0;
            if ($time >= $windowStart) {
                foreach (['user:' . ($entry['username'] ?? 'inconnu'), 'ip:' . ($entry['sourceIp'] ?? 'inconnue')] as $key) {
                    $groups[$key][] = $entry;
                }
            }
        } elseif (($entry['result'] ?? '') === 'SUCCESS') {
            $successes++;
        }
    }

    $alerts = [];
    foreach ($groups as $key => $entries) {
        if (count($entries) < 3) {
            continue;
        }
        $isIp = str_starts_with($key, 'ip:');
        $alerts[] = [
            'id' => 'auth-' . sha1($key),
            'severity' => count($entries) >= 5 ? 'high' : 'medium',
            'title' => $isIp ? 'Echecs répétés depuis une même IP' : 'Echecs répétés sur un même compte',
            'target' => substr($key, 3 + ($isIp ? 0 : 2)),
            'count' => count($entries),
            'lastSeen' => end($entries)['time'] ?? gmdate('c'),
            'sourceIp' => $entries[0]['sourceIp'] ?? '-',
        ];
    }

    return ['successes' => $successes, 'failures' => $failures, 'alerts' => $alerts];
}

function suricataStatus(string $eveFile, string $fastFile): array
{
    $alerts = [];
    $stats = null;
    $eventCounts = [];
    foreach (tailLines($eveFile, 5000) as $line) {
        $event = json_decode($line, true);
        if (!is_array($event)) {
            continue;
        }
        $type = (string)($event['event_type'] ?? 'unknown');
        $eventCounts[$type] = ($eventCounts[$type] ?? 0) + 1;
        if ($type === 'stats') {
            $stats = [
                'uptime' => $event['stats']['uptime'] ?? null,
                'packets' => $event['stats']['decoder']['pkts'] ?? null,
                'drops' => $event['stats']['capture']['kernel_drops'] ?? null,
                'alerts' => $event['stats']['detect']['alert'] ?? null,
                'rulesLoaded' => $event['stats']['detect']['engines'][0]['rules_loaded'] ?? null,
            ];
        }
        if ($type === 'alert') {
            $alert = $event['alert'] ?? [];
            $alerts[] = [
                'time' => $event['timestamp'] ?? gmdate('c'),
                'severity' => ((int)($alert['severity'] ?? 3)) <= 2 ? 'high' : 'medium',
                'signature' => $alert['signature'] ?? 'Alerte Suricata',
                'category' => $alert['category'] ?? '-',
                'src' => ($event['src_ip'] ?? '-') . (isset($event['src_port']) ? ':' . $event['src_port'] : ''),
                'dest' => ($event['dest_ip'] ?? '-') . (isset($event['dest_port']) ? ':' . $event['dest_port'] : ''),
                'detail' => 'Signature ID ' . ($alert['signature_id'] ?? '-') . ' / catégorie ' . ($alert['category'] ?? '-'),
            ];
        }
    }

    return [
        'readable' => is_readable($eveFile),
        'eveFile' => $eveFile,
        'fastReadable' => is_readable($fastFile),
        'latestAlerts' => array_slice(array_reverse($alerts), 0, 20),
        'eventCounts' => $eventCounts,
        'stats' => $stats,
    ];
}

function tcpCheck(string $host, int $port, float $timeout = 1.0): array
{
    $start = microtime(true);
    $errno = 0;
    $errstr = '';
    $socket = @fsockopen($host, $port, $errno, $errstr, $timeout);
    $latency = (int)round((microtime(true) - $start) * 1000);
    if ($socket) {
        fclose($socket);
        return ['state' => 'UP', 'latencyMs' => $latency, 'detail' => "TCP $port ouvert"];
    }
    return ['state' => 'DOWN', 'latencyMs' => $latency, 'detail' => $errstr ?: "TCP $port fermé ou filtré"];
}

function httpCheck(string $url): array
{
    $start = microtime(true);
    $context = stream_context_create([
        'http' => ['timeout' => 2, 'ignore_errors' => true],
        'ssl' => ['verify_peer' => false, 'verify_peer_name' => false],
    ]);
    @file_get_contents($url, false, $context);
    $latency = (int)round((microtime(true) - $start) * 1000);
    $status = 0;
    foreach (($http_response_header ?? []) as $header) {
        if (preg_match('/^HTTP\/\S+\s+(\d+)/', $header, $matches)) {
            $status = (int)$matches[1];
            break;
        }
    }
    return [
        'state' => ($status >= 200 && $status < 500) ? 'UP' : 'DOWN',
        'latencyMs' => $latency,
        'detail' => $status ? "HTTP $status" : 'Pas de réponse HTTP',
    ];
}

function pingCheck(string $host): array
{
    $safeHost = escapeshellarg($host);
    $output = [];
    $code = 1;
    @exec("ping -c 1 -W 1 $safeHost 2>/dev/null", $output, $code);
    $text = implode(' ', $output);
    $latency = null;
    if (preg_match('/time=([0-9.]+)\s*ms/', $text, $matches)) {
        $latency = (int)round((float)$matches[1]);
    }
    return [
        'state' => $code === 0 ? 'UP' : 'DOWN',
        'latencyMs' => $latency,
        'detail' => $code === 0 ? 'Ping OK' : 'Ping sans réponse',
    ];
}

function monitorTargets(array $targets): array
{
    $results = [];
    foreach ($targets as $target) {
        if (($target['id'] ?? '') === 'phone-scope') {
            $results[] = array_merge($target, [
                'state' => 'WARN',
                'latencyMs' => null,
                'detail' => 'Scope DHCP: utiliser DNS/réservations pour les téléphones',
                'checkedAt' => gmdate('c'),
            ]);
            continue;
        }
        $check = $target['check'];
        if ($check === 'http') {
            $result = httpCheck($target['url']);
        } elseif ($check === 'tcp') {
            $result = tcpCheck($target['address'], (int)$target['port']);
        } else {
            $result = pingCheck($target['address']);
        }
        $results[] = array_merge($target, $result, ['checkedAt' => gmdate('c')]);
    }
    return $results;
}

function vlanNameForIp(string $ip): string
{
    if (!preg_match('/^192\.168\.(\d+)\./', $ip, $matches)) {
        return 'Hors plan';
    }
    return match ((int)$matches[1]) {
        10 => 'VLAN 10 - Direction',
        20 => 'VLAN 20 - Clients',
        30 => 'VLAN 30 - Téléphonie',
        40 => 'VLAN 40 - Serveurs',
        50 => 'VLAN 50 - Wi-Fi',
        60 => 'VLAN 60 - Périphériques',
        default => 'VLAN ' . $matches[1],
    };
}

function discoverHostsFromNeighbors(): array
{
    $hosts = [];
    $output = [];
    @exec('ip neigh show 2>/dev/null', $output);
    foreach ($output as $line) {
        if (!preg_match('/^([0-9.]+)\s+/', $line, $matches)) {
            continue;
        }
        $ip = $matches[1];
        $hosts[$ip] = [
            'ip' => $ip,
            'vlan' => vlanNameForIp($ip),
            'source' => 'ip neigh',
            'state' => str_contains($line, 'REACHABLE') || str_contains($line, 'STALE') ? 'observé' : 'inconnu',
        ];
    }
    return $hosts;
}

function discoverHostsFromSuricata(string $eveFile): array
{
    $hosts = [];
    foreach (tailLines($eveFile, 1500) as $line) {
        $event = json_decode($line, true);
        if (!is_array($event)) {
            continue;
        }
        foreach (['src_ip', 'dest_ip'] as $field) {
            $ip = (string)($event[$field] ?? '');
            if (!preg_match('/^192\.168\.\d+\.\d+$/', $ip)) {
                continue;
            }
            $hosts[$ip] = [
                'ip' => $ip,
                'vlan' => vlanNameForIp($ip),
                'source' => 'Suricata',
                'state' => 'flux récent',
            ];
        }
    }
    return $hosts;
}

$action = $_GET['action'] ?? 'status';

if ($action === 'users') {
    $accounts = readLocalAccounts($usersFile);
    jsonResponse([
        'ok' => true,
        'source' => 'local',
        'users' => publicUsers($accounts),
    ]);
}

if ($action === 'login') {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        jsonResponse(['ok' => false, 'error' => 'POST required'], 405);
    }
    $payload = json_decode(file_get_contents('php://input') ?: '{}', true);
    if (!is_array($payload)) {
        jsonResponse(['ok' => false, 'error' => 'Invalid JSON'], 400);
    }
    $username = strtolower(trim((string)($payload['username'] ?? '')));
    $password = (string)($payload['password'] ?? '');
    $accounts = readLocalAccounts($usersFile);
    $accountName = strtolower(strtok($username, '@') ?: $username);
    $localAccount = $accounts[$accountName] ?? null;

    if (!is_array($localAccount)) {
        appendAuthLog($authLogFile, $accountName, 'FAILED', 'Compte non autorisé sur intranet');
        jsonResponse(['ok' => false, 'error' => 'Compte non autorisé'], 403);
    }

    if (!localAuthenticate($password, $localAccount)) {
        appendAuthLog($authLogFile, $accountName, 'FAILED', 'Identifiant ou mot de passe incorrect');
        jsonResponse(['ok' => false, 'error' => 'Identifiant ou mot de passe incorrect'], 401);
    }

    $account = $localAccount;
    appendAuthLog($authLogFile, $accountName, 'SUCCESS', 'Authentification locale acceptée');
    jsonResponse([
        'ok' => true,
        'session' => [
            'username' => $accountName,
            'displayName' => (string)($account['displayName'] ?? $accountName),
            'role' => (string)($account['role'] ?? 'Utilisateur'),
            'canAccessDirection' => (bool)($account['canAccessDirection'] ?? false),
            'isAdmin' => (bool)($account['isAdmin'] ?? false),
            'mail' => (string)($account['mail'] ?? ''),
            'telephoneNumber' => (string)($account['telephoneNumber'] ?? ''),
            'title' => (string)($account['title'] ?? ''),
            'department' => (string)($account['department'] ?? ''),
            'source' => 'local',
            'startedAt' => gmdate('c'),
        ],
    ]);
}

if ($action === 'log') {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        jsonResponse(['ok' => false, 'error' => 'POST required'], 405);
    }
    $payload = json_decode(file_get_contents('php://input') ?: '{}', true);
    if (!is_array($payload)) {
        jsonResponse(['ok' => false, 'error' => 'Invalid JSON'], 400);
    }
    $count = appendAuthLog(
        $authLogFile,
        trim((string)($payload['username'] ?? 'inconnu')),
        ($payload['result'] ?? '') === 'SUCCESS' ? 'SUCCESS' : 'FAILED',
        trim((string)($payload['reason'] ?? '-'))
    );
    jsonResponse(['ok' => true, 'count' => $count]);
}

if ($action !== 'status') {
    jsonResponse(['ok' => false, 'error' => 'Unknown action'], 404);
}

$authLogs = readJsonFile($authLogFile);
$auth = analyzeAuth($authLogs);
$monitors = monitorTargets($targets);
$discoveredHosts = array_values(array_replace(discoverHostsFromSuricata($suricataEve), discoverHostsFromNeighbors()));
usort($discoveredHosts, static fn($a, $b) => ip2long($a['ip']) <=> ip2long($b['ip']));
$serviceAlerts = array_map(static function (array $target): array {
    return array_merge($target, [
        'severity' => 'high',
        'title' => 'Service critique indisponible',
    ]);
}, array_values(array_filter($monitors, static fn($target) => $target['critical'] && $target['state'] !== 'UP')));

jsonResponse([
    'ok' => true,
    'generatedAt' => gmdate('c'),
    'auth' => [
        'logs' => array_slice(array_reverse($authLogs), 0, 100),
        'successes' => $auth['successes'],
        'failures' => $auth['failures'],
        'alerts' => $auth['alerts'],
    ],
    'suricata' => suricataStatus($suricataEve, $suricataFast),
    'evebox' => [
        'state' => httpCheck('https://127.0.0.1:5636/')['state'],
        'url' => 'https://dnd.com:5636/',
    ],
    'kuma' => [
        'state' => httpCheck('http://127.0.0.1:3001/')['state'],
        'url' => 'http://dnd.com:3001/',
    ],
    'monitors' => $monitors,
    'discovery' => [
        'hosts' => $discoveredHosts,
        'strategy' => 'Kuma doit surveiller les noms DNS ou réservations DHCP; le SOC observe les IP dynamiques via voisinage et Suricata.',
    ],
    'serviceAlerts' => $serviceAlerts,
]);
