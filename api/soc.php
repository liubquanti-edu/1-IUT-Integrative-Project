<?php
declare(strict_types=1);

session_name('dnd_soc_session');
session_start([
    'cookie_httponly' => true,
    'cookie_samesite' => 'Strict',
    'use_strict_mode' => true,
]);

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

$authLogFile = __DIR__ . '/../data/intranet-auth.json';
$failedLoginLogFile = '/var/log/dnd-site/failed-login.log';
$blockedIpFile = '/var/lib/dnd-site/blocked-ips.map';
$banAlertFile = '/var/lib/dnd-site/ban-alerts.log';
$usersFile = __DIR__ . '/../data/users.json';
$ldapConfig = [
    'enabled' => true,
    'uri' => null,
    'host' => '192.168.40.10',
    'port' => 389,
    'domain' => 'dnd.com',
    'baseDn' => 'DC=dnd,DC=com',
    'timeout' => 3,
    'bindDn' => null,
    'bindPassword' => null,
    'adminGroups' => ['Domain Admins', 'Administrateurs', 'Admins du domaine'],
    'directionGroups' => ['Direction', 'Responsable', 'Responsables', 'Domain Admins', 'Administrateurs', 'Admins du domaine'],
];
$ldapSecretFile = '/etc/dnd-intranet/ldap.php';
if (is_readable($ldapSecretFile)) {
    $secretConfig = require $ldapSecretFile;
    if (is_array($secretConfig)) {
        $ldapConfig = array_replace($ldapConfig, $secretConfig);
    }
}
$suricataEve = '/var/log/suricata/eve.json';
$suricataFast = '/var/log/suricata/fast.log';
$systemStatusFile = '/var/lib/dnd-soc/system-status.json';

$targets = [
    ['id' => 'dc01', 'name' => 'WIN-SERVEUR - AD DS', 'kind' => 'Serveur', 'address' => '192.168.40.10', 'check' => 'ping', 'critical' => true],
    ['id' => 'dns', 'name' => 'DNS interne', 'kind' => 'Service', 'address' => '192.168.40.10', 'check' => 'tcp', 'port' => 53, 'critical' => true],
    ['id' => 'dhcp', 'name' => 'DHCP Windows', 'kind' => 'Service', 'address' => '192.168.40.10', 'check' => 'ping', 'critical' => true],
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
    $users = readJsonFile($file);
    return array_filter($users, static fn($user) => is_array($user));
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

function requireAdminSession(): void
{
    if (empty($_SESSION['isAdmin'])) {
        jsonResponse(['ok' => false, 'error' => 'Session administrateur requise'], 403);
    }
}

function scriptCatalogue(): array
{
    $items = [
        [
            'id' => 'security-tools',
            'title' => 'Outils de cybersécurité regroupés',
            'path' => '/usr/local/sbin/dnd-security-tools',
            'purpose' => 'Un seul script contient les contrôles login, Suricata, intégrité, ports et collecte SOC.',
            'flow' => ['Choix du contrôle', 'Analyse locale', 'JSON ou alerte systemd'],
            'demo' => '/usr/local/sbin/dnd-security-tools suricata',
        ],
        [
            'id' => 'physical-event',
            'title' => 'Journaliser un événement physique',
            'path' => '/usr/local/sbin/security-event',
            'purpose' => 'Reçoit un type d’événement, un périphérique et un détail, puis écrit une trace horodatée.',
            'flow' => ['Événement USB ou réseau', 'Message normalisé', 'Journal systemd + fichier local'],
            'demo' => 'journalctl -t physical-security -n 20',
        ],
        [
            'id' => 'ethernet-monitor',
            'title' => 'Surveiller le câble Ethernet',
            'path' => '/usr/local/sbin/physical-link-monitor',
            'purpose' => 'Compare toutes les deux secondes l’état actuel de chaque lien réseau avec son état précédent.',
            'flow' => ['Lecture de /sys/class/net', 'Détection du changement', 'Appel de security-event'],
            'demo' => 'systemctl status physical-link-monitor',
        ],
        [
            'id' => 'usb-scan',
            'title' => 'Analyser une clé USB',
            'path' => '/usr/local/sbin/usb-antivirus-scan',
            'purpose' => 'Attend que la clé soit montée, puis transmet son dossier au moteur antivirus commun.',
            'flow' => ['Branchement USB', 'Attente du montage', 'Analyse ClamAV'],
            'demo' => 'journalctl -t usb-antivirus -n 20',
        ],
        [
            'id' => 'antivirus-engine',
            'title' => 'Lancer une analyse ClamAV',
            'path' => '/usr/local/sbin/run-antivirus-scan',
            'purpose' => 'Exécute clamdscan et traduit simplement son code retour : propre, menace ou erreur.',
            'flow' => ['Dossier à analyser', 'clamdscan', 'Résultat dans le journal'],
            'demo' => 'systemctl status clamav-daemon clamav-freshclam',
        ],
        [
            'id' => 'weekly-scan',
            'title' => 'Analyse antivirus hebdomadaire',
            'path' => '/usr/local/sbin/antivirus-weekly-scan',
            'purpose' => 'Appelle le moteur commun pour analyser /home, /tmp et /var/tmp.',
            'flow' => ['Minuteur du dimanche', 'Trois dossiers', 'Journal antivirus-weekly'],
            'demo' => 'systemctl list-timers antivirus-weekly.timer',
        ],
        [
            'id' => 'soc-collector',
            'title' => 'Collecteur du mini-SOC',
            'path' => '/usr/local/sbin/dnd-soc-collector',
            'purpose' => 'Rassemble chaque minute les états de services et les événements antivirus et physiques.',
            'flow' => ['Journaux systemd', 'JSON simplifié', 'Affichage dans le mini-SOC'],
            'demo' => 'systemctl status dnd-soc-collector.timer',
        ],
        [
            'id' => 'login-monitor',
            'title' => 'Détecter les échecs de connexion',
            'path' => '/usr/local/sbin/intranet-login-monitor',
            'purpose' => 'Compte les échecs par IP et bloque une IP dès cinq échecs.',
            'flow' => ['Lecture du log texte', 'Comptage avec awk', 'Fichier des IP bloquées'],
            'demo' => 'cat /var/lib/dnd-site/blocked-ips.map',
        ],
        [
            'id' => 'suricata-control',
            'title' => 'Piloter Suricata',
            'path' => '/usr/local/sbin/suricata-control',
            'purpose' => 'Teste la configuration puis démarre, redémarre ou affiche Suricata.',
            'flow' => ['Commande simple', 'Test de configuration', 'Action systemd'],
            'demo' => '/usr/local/sbin/suricata-control status',
        ],
        [
            'id' => 'kuma-control',
            'title' => 'Piloter Uptime Kuma',
            'path' => '/usr/local/sbin/uptime-kuma-control',
            'purpose' => 'Démarre, redémarre ou affiche le conteneur Uptime Kuma.',
            'flow' => ['Commande simple', 'Docker Compose', 'État du conteneur'],
            'demo' => '/usr/local/sbin/uptime-kuma-control status',
        ],
        [
            'id' => 'integrity',
            'title' => 'Contrôler l’intégrité',
            'path' => '/usr/local/sbin/security-integrity-check',
            'purpose' => 'Compare les empreintes SHA-256 des configurations avec une référence.',
            'flow' => ['Empreintes de référence', 'Nouvelle mesure', 'OK ou alerte'],
            'demo' => 'systemctl start security-integrity-check.service',
        ],
        [
            'id' => 'ports',
            'title' => 'Auditer les ports TCP',
            'path' => '/usr/local/sbin/tcp-port-audit',
            'purpose' => 'Compare les ports en écoute à la liste des ports autorisés.',
            'flow' => ['Ports observés', 'Liste autorisée', 'Ports inattendus'],
            'demo' => 'systemctl start tcp-port-audit.service',
        ],
        [
            'id' => 'usb-rule',
            'title' => 'Déclencheur USB udev',
            'path' => '/etc/udev/rules.d/99-usb-antivirus.rules',
            'purpose' => 'Déclenche la journalisation et demande à systemd de lancer l’analyse lorsqu’un support USB apparaît.',
            'flow' => ['Événement noyau', 'Règle udev', 'Service usb-antivirus'],
            'demo' => 'udevadm verify /etc/udev/rules.d/99-usb-antivirus.rules',
        ],
    ];

    foreach ($items as &$item) {
        $item['source'] = is_readable($item['path'])
            ? (string)file_get_contents($item['path'])
            : 'Fichier non lisible.';
    }
    unset($item);

    $items[] = [
        'id' => 'suricata',
        'title' => 'Suricata : détection réseau',
        'path' => '/var/log/suricata/eve.json',
        'purpose' => 'Suricata inspecte le trafic réseau. Il écrit les événements JSON que l’API SOC transforme en alertes lisibles.',
        'flow' => ['Paquets réseau', 'Règles de détection', 'eve.json', 'Mini-SOC / EveBox'],
        'demo' => 'systemctl status suricata && journalctl -u suricata -n 20',
        'source' => "# Suricata est un service, pas un script maison.\n"
            . "# Flux expliqué :\n"
            . "interface réseau -> règles Suricata -> /var/log/suricata/eve.json -> mini-SOC\n\n"
            . "systemctl status suricata\n"
            . "tail -f /var/log/suricata/fast.log\n",
    ];

    return $items;
}

function ldapGroupNames(array $memberOf): array
{
    $groups = [];
    foreach ($memberOf as $dn) {
        if (preg_match('/CN=([^,]+)/i', (string)$dn, $matches)) {
            $groups[] = $matches[1];
        }
    }
    return $groups;
}

function hasAnyGroup(array $groups, array $expected): bool
{
    $normalized = array_map(static fn($group) => mb_strtolower($group), $groups);
    foreach ($expected as $group) {
        if (in_array(mb_strtolower($group), $normalized, true)) {
            return true;
        }
    }
    return false;
}

function ldapValue(array $entry, string $key, string $fallback = ''): string
{
    return (string)($entry[$key][0] ?? $fallback);
}

function ldapConnect(array $config)
{
    $connection = !empty($config['uri'])
        ? ldap_connect((string)$config['uri'])
        : ldap_connect('ldap://' . $config['host'], (int)$config['port']);
    if (!$connection) {
        return false;
    }
    ldap_set_option($connection, LDAP_OPT_PROTOCOL_VERSION, 3);
    ldap_set_option($connection, LDAP_OPT_REFERRALS, 0);
    ldap_set_option($connection, LDAP_OPT_NETWORK_TIMEOUT, (int)$config['timeout']);
    return $connection;
}

function ldapAccountFromEntry(string $username, array $entry, array $config, array $localAccount = []): array
{
    $memberOf = [];
    for ($i = 0; $i < (int)($entry['memberof']['count'] ?? 0); $i += 1) {
        $memberOf[] = (string)$entry['memberof'][$i];
    }
    $groups = ldapGroupNames($memberOf);
    $isAdmin = hasAnyGroup($groups, $config['adminGroups']) || (bool)($localAccount['isAdmin'] ?? false);
    $canAccessDirection = $isAdmin || hasAnyGroup($groups, $config['directionGroups']) || (bool)($localAccount['canAccessDirection'] ?? false);
    $role = $isAdmin ? 'Administrateur' : ($canAccessDirection ? 'Responsable' : (string)($localAccount['role'] ?? 'Employé'));

    return [
        'username' => $username,
        'displayName' => ldapValue($entry, 'displayname', (string)($localAccount['displayName'] ?? $username)),
        'role' => $role,
        'canAccessDirection' => $canAccessDirection,
        'isAdmin' => $isAdmin,
        'mail' => ldapValue($entry, 'mail'),
        'telephoneNumber' => ldapValue($entry, 'telephonenumber'),
        'title' => ldapValue($entry, 'title'),
        'department' => ldapValue($entry, 'department'),
        'groups' => $groups,
        'source' => 'ldap',
    ];
}

function ldapSearchAccount($connection, string $username, array $config, array $localAccount = []): ?array
{
    $filter = sprintf('(sAMAccountName=%s)', ldap_escape($username, '', LDAP_ESCAPE_FILTER));
    $attributes = ['displayName', 'cn', 'mail', 'telephoneNumber', 'title', 'department', 'memberOf', 'userPrincipalName', 'sAMAccountName'];
    $search = @ldap_search($connection, (string)$config['baseDn'], $filter, $attributes, 0, 1);
    $entries = $search ? ldap_get_entries($connection, $search) : ['count' => 0];
    if (($entries['count'] ?? 0) < 1 || !isset($entries[0]) || !is_array($entries[0])) {
        return null;
    }
    return ldapAccountFromEntry($username, $entries[0], $config, $localAccount);
}

function ldapFetchAccounts(array $localAccounts, array $config): array
{
    if (!($config['enabled'] ?? false)) {
        return $localAccounts;
    }
    if (!extension_loaded('ldap')) {
        return $localAccounts;
    }
    if (empty($config['bindDn']) || empty($config['bindPassword'])) {
        return $localAccounts;
    }

    $connection = ldapConnect($config);
    if (!$connection || !@ldap_bind($connection, (string)$config['bindDn'], (string)$config['bindPassword'])) {
        return $localAccounts;
    }

    $accounts = $localAccounts;
    foreach ($localAccounts as $username => $localAccount) {
        $ldapAccount = ldapSearchAccount($connection, (string)$username, $config, is_array($localAccount) ? $localAccount : []);
        if ($ldapAccount) {
            $accounts[$username] = array_replace(is_array($localAccount) ? $localAccount : [], $ldapAccount);
        }
    }
    @ldap_unbind($connection);
    return $accounts;
}

function ldapAuthenticate(string $username, string $password, array $config, array $localAccount = []): array
{
    if (!($config['enabled'] ?? false)) {
        return ['ok' => false, 'error' => 'LDAP désactivé'];
    }
    if (!extension_loaded('ldap')) {
        return ['ok' => false, 'error' => 'Extension PHP LDAP absente'];
    }
    if ($username === '' || $password === '') {
        return ['ok' => false, 'error' => 'Identifiants incomplets'];
    }

    $connection = ldapConnect($config);
    if (!$connection) {
        return ['ok' => false, 'error' => 'Connexion LDAP impossible'];
    }

    $userPrincipal = str_contains($username, '@') ? $username : $username . '@' . $config['domain'];
    if (!@ldap_bind($connection, $userPrincipal, $password)) {
        return ['ok' => false, 'error' => 'Identifiant ou mot de passe incorrect'];
    }

    $accountName = strtolower(strtok($username, '@') ?: $username);
    $account = ldapSearchAccount($connection, $accountName, $config, $localAccount);
    @ldap_unbind($connection);

    return [
        'ok' => true,
        'account' => $account ?: ldapAccountFromEntry($accountName, [], $config, $localAccount),
    ];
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

function appendFailedLogin(string $file, string $username): void
{
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
    $safeUsername = preg_replace('/\s+/', '_', trim($username)) ?: 'unknown';
    $line = gmdate('c') . ' ' . $ip . ' ' . $safeUsername . PHP_EOL;
    file_put_contents($file, $line, FILE_APPEND | LOCK_EX);
}

function readBans(string $blockedFile, string $alertFile): array
{
    $banTimes = [];
    foreach (tailLines($alertFile, 1000) as $line) {
        $parts = preg_split('/\s+/', trim($line), 4);
        if (count($parts) === 4 && $parts[2] === 'BAN') {
            $banTimes[$parts[1]] = $parts[0];
        }
    }

    $bans = [];
    foreach (tailLines($blockedFile, 1000) as $line) {
        $parts = preg_split('/\s+/', trim($line));
        $ip = (string)($parts[0] ?? '');
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            continue;
        }
        $bans[] = [
            'ip' => $ip,
            'status' => 'BAN',
            'reason' => '5 échecs de connexion en 1 minute',
            'time' => $banTimes[$ip] ?? gmdate('c', (int)(filemtime($blockedFile) ?: time())),
        ];
    }
    return $bans;
}

function unbanIp(string $blockedFile, string $alertFile, string $ip): bool
{
    if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
        return false;
    }

    $remaining = [];
    $removed = false;
    foreach (tailLines($blockedFile, 1000) as $line) {
        $parts = preg_split('/\s+/', trim($line));
        if (($parts[0] ?? '') === $ip) {
            $removed = true;
            continue;
        }
        if (trim($line) !== '') {
            $remaining[] = trim($line);
        }
    }

    if ($removed) {
        file_put_contents($blockedFile, $remaining ? implode(PHP_EOL, $remaining) . PHP_EOL : '', LOCK_EX);
        file_put_contents($alertFile, gmdate('c') . " $ip UNBAN Déblocage manuel SOC" . PHP_EOL, FILE_APPEND | LOCK_EX);
    }
    return $removed;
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
    $windowStart = time() - 60;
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
        if (count($entries) < 5) {
            continue;
        }
        $isIp = str_starts_with($key, 'ip:');
        $alerts[] = [
            'id' => 'auth-' . sha1($key),
            'severity' => 'high',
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

if ($action === 'session') {
    jsonResponse([
        'ok' => true,
        'authenticated' => !empty($_SESSION['username']),
        'username' => (string)($_SESSION['username'] ?? ''),
        'isAdmin' => (bool)($_SESSION['isAdmin'] ?? false),
    ]);
}

if ($action === 'users') {
    $accounts = ldapFetchAccounts(readLocalAccounts($usersFile), $ldapConfig);
    jsonResponse([
        'ok' => true,
        'source' => 'local-authorized-accounts',
        'ldap' => [
            'enabled' => (bool)$ldapConfig['enabled'],
            'uri' => $ldapConfig['uri'] ?: 'ldap://' . $ldapConfig['host'] . ':' . $ldapConfig['port'],
            'domain' => $ldapConfig['domain'],
            'baseDn' => $ldapConfig['baseDn'],
        ],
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
        appendFailedLogin($failedLoginLogFile, $accountName);
        appendAuthLog($authLogFile, $accountName, 'FAILED', 'Compte non autorisé sur intranet');
        jsonResponse(['ok' => false, 'error' => 'Compte non autorisé'], 403);
    }

    $ldapResult = ldapAuthenticate($accountName, $password, $ldapConfig, $localAccount);
    if (!$ldapResult['ok']) {
        appendFailedLogin($failedLoginLogFile, $accountName);
        appendAuthLog($authLogFile, $accountName, 'FAILED', (string)$ldapResult['error']);
        jsonResponse(['ok' => false, 'error' => 'Identifiant ou mot de passe incorrect'], 401);
    }

    $account = $ldapResult['account'];
    session_regenerate_id(true);
    $_SESSION['username'] = $accountName;
    $_SESSION['isAdmin'] = (bool)($account['isAdmin'] ?? false);
    appendAuthLog($authLogFile, $accountName, 'SUCCESS', 'Authentification LDAP/AD acceptée');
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
            'source' => (string)($account['source'] ?? 'ldap'),
            'startedAt' => gmdate('c'),
        ],
    ]);
}

if ($action === 'logout') {
    $_SESSION = [];
    session_destroy();
    jsonResponse(['ok' => true]);
}

if ($action === 'scripts') {
    requireAdminSession();
    jsonResponse(['ok' => true, 'scripts' => scriptCatalogue()]);
}

if ($action === 'preview-access') {
    requireAdminSession();
    jsonResponse([
        'ok' => true,
        'username' => 'admin',
        'password' => 'admin',
    ]);
}

if ($action === 'unban') {
    requireAdminSession();
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        jsonResponse(['ok' => false, 'error' => 'POST required'], 405);
    }
    $payload = json_decode(file_get_contents('php://input') ?: '{}', true);
    $ip = trim((string)($payload['ip'] ?? ''));
    if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
        jsonResponse(['ok' => false, 'error' => 'Adresse IP invalide'], 400);
    }
    jsonResponse([
        'ok' => true,
        'removed' => unbanIp($blockedIpFile, $banAlertFile, $ip),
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
        'bans' => readBans($blockedIpFile, $banAlertFile),
    ],
    'suricata' => suricataStatus($suricataEve, $suricataFast),
    'hostSecurity' => readJsonFile($systemStatusFile),
    'evebox' => [
        'state' => httpCheck('https://127.0.0.1:5636/')['state'],
        'url' => '/evebox/',
    ],
    'kuma' => [
        'state' => httpCheck('http://127.0.0.1:3001/')['state'],
        'url' => '/dashboard',
    ],
    'monitors' => $monitors,
    'discovery' => [
        'hosts' => $discoveredHosts,
        'strategy' => 'Kuma doit surveiller les noms DNS ou réservations DHCP; le SOC observe les IP dynamiques via voisinage et Suricata.',
    ],
    'serviceAlerts' => $serviceAlerts,
]);
