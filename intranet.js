const STORAGE_LOGS = "dnd.auth.logs";
const STORAGE_NETWORK = "dnd.network.alerts";
const STORAGE_SERVICE_STATE = "dnd.service.state";
const STORAGE_SESSION = "dnd.session";
const STORAGE_REMEMBER = "dnd.rememberedUser";
const SOC_API = "api/soc.php";
const ALERT_WINDOW_MS = 5 * 60 * 1000;
const ALERT_THRESHOLD = 3;
const ONLINE_WINDOW_MS = 30 * 60 * 1000;

const MONITORED_TARGETS = [
    { id: "dc01", name: "WIN-SERVEUR - AD DS", kind: "Serveur", check: "Ping + TCP 389", address: "172.25.0.122", critical: true },
    { id: "dns", name: "DNS interne", kind: "Service", check: "TCP 53", address: "172.25.0.122:53", critical: true },
    { id: "dhcp", name: "DHCP Windows", kind: "Service", check: "UDP 67/68", address: "172.25.0.122", critical: true },
    { id: "freepbx", name: "TEL-SERVEUR - FreePBX", kind: "Application", check: "HTTP 80", address: "192.168.30.10", critical: true },
];

const VLAN_SCOPES = [
    { id: "vlan10", name: "Direction", vlan: 10, subnet: "192.168.10.0/24", role: "Postes direction", strategy: "Réservations DHCP pour postes critiques" },
    { id: "vlan20", name: "Clients", vlan: 20, subnet: "192.168.20.0/24", role: "PC clients", strategy: "Découverte SOC + noms DNS DHCP" },
    { id: "vlan30", name: "Téléphonie", vlan: 30, subnet: "192.168.30.0/24", role: "FreePBX et téléphones IP", strategy: "Surveiller FreePBX et réservations des téléphones" },
    { id: "vlan40", name: "Serveurs", vlan: 40, subnet: "192.168.40.0/24", role: "AD, DNS, web, IDS", strategy: "IP fixes ou réservations strictes" },
    { id: "vlan50", name: "Wi-Fi", vlan: 50, subnet: "192.168.50.0/24", role: "AP Wi-Fi et clients sans fil", strategy: "AP en réservation; clients observés par SOC" },
    { id: "vlan60", name: "Périphériques", vlan: 60, subnet: "192.168.60.0/24", role: "Imprimantes et objets réseau", strategy: "Réservations DHCP recommandées" }
];

const loginView = document.querySelector("#loginView");
const appView = document.querySelector("#appView");
const loginForm = document.querySelector("#loginForm");
const loginError = document.querySelector("#loginError");
const usernameInput = document.querySelector("#username");
const passwordInput = document.querySelector("#password");
const rememberUser = document.querySelector("#rememberUser");
const logoutButton = document.querySelector("#logoutButton");
const navItems = document.querySelectorAll(".nav-item");
const panels = document.querySelectorAll(".tab-panel");

let currentSession = null;
let serverSocData = null;
let users = {};
let serverScripts = [];

async function fetchServerSoc() {
    try {
        const response = await fetch(`${SOC_API}?action=status`, { cache: "no-store" });
        if (!response.ok) throw new Error(`SOC API ${response.status}`);
        serverSocData = await response.json();
        return serverSocData;
    } catch (error) {
        console.warn("SOC API indisponible", error);
        return null;
    }
}

async function fetchUsers() {
    try {
        const response = await fetch(`${SOC_API}?action=users`, { cache: "no-store" });
        if (!response.ok) throw new Error(`Users API ${response.status}`);
        const payload = await response.json();
        users = payload.users || {};
        return users;
    } catch (error) {
        console.warn("Liste utilisateurs indisponible", error);
        users = {};
        return users;
    }
}

async function fetchScripts() {
    if (!currentSession?.isAdmin) return [];
    try {
        const response = await fetch(`${SOC_API}?action=scripts`, { cache: "no-store" });
        if (!response.ok) throw new Error(`Scripts API ${response.status}`);
        const payload = await response.json();
        serverScripts = payload.scripts || [];
        return serverScripts;
    } catch (error) {
        console.warn("Scripts indisponibles", error);
        serverScripts = [];
        return [];
    }
}

async function renderPreviewAccess() {
    const target = document.querySelector("#previewCredentials");
    if (!target || !currentSession?.isAdmin) return;
    try {
        const response = await fetch(`${SOC_API}?action=preview-access`, { cache: "no-store" });
        if (!response.ok) throw new Error("Accès refusé");
        const access = await response.json();
        target.innerHTML = `<code>${escapeHtml(access.username)}</code> / <code>${escapeHtml(access.password)}</code>`;
    } catch {
        target.textContent = "Identifiants indisponibles";
    }
}

function postServerLog(entry) {
    fetch(`${SOC_API}?action=log`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(entry)
    }).catch((error) => console.warn("Journalisation serveur indisponible", error));
}

function readJson(key, fallback = []) {
    try {
        return JSON.parse(localStorage.getItem(key) || JSON.stringify(fallback));
    } catch {
        return fallback;
    }
}

function readLogs() {
    try {
        return JSON.parse(localStorage.getItem(STORAGE_LOGS) || "[]");
    } catch {
        return [];
    }
}

function readNetworkAlerts() {
    return readJson(STORAGE_NETWORK, []);
}

function writeNetworkAlerts(alerts) {
    localStorage.setItem(STORAGE_NETWORK, JSON.stringify(alerts.slice(-100)));
}

function readServiceState() {
    return readJson(STORAGE_SERVICE_STATE, {});
}

function writeServiceState(state) {
    localStorage.setItem(STORAGE_SERVICE_STATE, JSON.stringify(state));
}

function writeLogs(logs) {
    localStorage.setItem(STORAGE_LOGS, JSON.stringify(logs.slice(-250)));
}

function makeId() {
    return `evt-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

function sourceIpFor(username, failed = false) {
    if (failed && username.includes("admin")) return "192.168.50.77";
    if (failed) return "192.168.20.43";
    if (username === "admin") return "192.168.40.20";
    if (username === "albert.wesker") return "192.168.20.101";
    if (username === "chris.redfield") return "192.168.20.102";
    if (username === "leon.kennedy") return "192.168.50.103";
    return "192.168.20.100";
}

function addLocalLog({ username, result, reason, sourceIp }) {
    const logs = readLogs();
    logs.push({
        id: makeId(),
        time: new Date().toISOString(),
        username: username || "inconnu",
        result,
        reason,
        sourceIp: sourceIp || sourceIpFor(username || "inconnu", result === "FAILED")
    });
    writeLogs(logs);
    updatePreLoginStats();
    return logs;
}

function addLog(entry) {
    const logs = addLocalLog(entry);
    postServerLog(entry);
    return logs;
}

function seedLogs() {
    const filtered = readLogs().filter((entry) => users[entry.username]);
    if (filtered.length !== readLogs().length) writeLogs(filtered);
}

function seedNetworkAlerts() {
    if (readNetworkAlerts().length > 0) writeNetworkAlerts([]);
}

function getTargetState(target) {
    const state = readServiceState();
    if (state[target.id]) return state[target.id];
    if (target.id === "printer") return "WARN";
    return "UP";
}

function analyzeLogs(logs = readLogs()) {
    const now = Date.now();
    const recentFailures = logs.filter((entry) => (
        entry.result === "FAILED" && now - new Date(entry.time).getTime() <= ALERT_WINDOW_MS
    ));

    const groups = new Map();
    for (const entry of recentFailures) {
        const userKey = `user:${entry.username}`;
        const ipKey = `ip:${entry.sourceIp}`;
        groups.set(userKey, [...(groups.get(userKey) || []), entry]);
        groups.set(ipKey, [...(groups.get(ipKey) || []), entry]);
    }

    return [...groups.entries()]
        .filter(([, entries]) => entries.length >= ALERT_THRESHOLD)
        .map(([key, entries]) => {
            const isIp = key.startsWith("ip:");
            return {
                id: `alert-${key}`,
                severity: entries.length >= 5 ? "high" : "medium",
                title: isIp ? "Echecs répétés depuis une même IP" : "Echecs répétés sur un même compte",
                target: key.replace("user:", "").replace("ip:", ""),
                count: entries.length,
                entries,
                lastSeen: entries[entries.length - 1].time
            };
        });
}

function updatePreLoginStats() {
    const logs = readLogs();
    const alerts = analyzeLogs(logs);
    document.querySelector("#preLoginEvents").textContent = String(logs.length);
    document.querySelector("#preLoginAlerts").textContent = String(alerts.length);
}

function formatDate(iso) {
    return new Intl.DateTimeFormat("fr-FR", {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        day: "2-digit",
        month: "2-digit"
    }).format(new Date(iso));
}

function escapeHtml(value) {
    return String(value ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");
}

function explainSystemEvent(message) {
    const text = String(message || "");
    const device = text.match(/device=([^\s]+)/)?.[1] || "périphérique";
    if (text.includes("usb-connected")) return `Clé ou périphérique USB branché (${device}).`;
    if (text.includes("usb-disconnected")) return `Périphérique USB débranché (${device}).`;
    if (text.includes("ethernet-connected")) return `Câble réseau connecté sur ${device}.`;
    if (text.includes("ethernet-disconnected")) return `Câble réseau déconnecté sur ${device}.`;
    if (text.includes("MENACE DÉTECTÉE")) return "ClamAV a détecté un fichier suspect. Une vérification manuelle est nécessaire.";
    if (text.includes("aucune menace")) return "Analyse terminée : aucun fichier malveillant détecté.";
    return text;
}

function vlanForIp(ip) {
    const match = String(ip || "").match(/^192\.168\.(\d+)\./);
    if (!match) return "Hors plan";
    const vlan = Number(match[1]);
    const scope = VLAN_SCOPES.find((item) => item.vlan === vlan);
    return scope ? `VLAN ${scope.vlan} - ${scope.name}` : `VLAN ${vlan}`;
}

function renderDashboard() {
    const monitors = serverSocData?.monitors || [];
    const services = monitors.filter((target) => ["Service", "Application", "Serveur"].includes(target.kind));
    const servicesUp = services.filter((target) => target.state === "UP").length;
    const networkAlerts = serverSocData?.suricata?.latestAlerts || [];
    const authAlerts = serverSocData?.auth?.alerts || [];
    const serviceAlerts = serverSocData?.serviceAlerts || [];
    const hostSecurity = serverSocData?.hostSecurity || {};
    const physicalEvents = hostSecurity?.physical?.events || [];
    const antivirusEvents = hostSecurity?.antivirus?.events || [];
    const threats = hostSecurity?.antivirus?.threats || 0;
    const systemServices = hostSecurity?.services || {};
    const sensors = [
        systemServices.suricata,
        systemServices.clamav,
        systemServices.freshclam,
        systemServices.physicalMonitor
    ];
    const allHealthy = sensors.every((state) => state === "active") &&
        serviceAlerts.length === 0 && threats === 0;

    document.querySelector("#dashSuricata").textContent = String(networkAlerts.length);
    document.querySelector("#dashThreats").textContent = String(threats);
    document.querySelector("#dashPhysical").textContent = String(physicalEvents.length);
    document.querySelector("#dashServices").textContent = services.length ? `${servicesUp}/${services.length}` : "-";

    const health = document.querySelector("#socHealth");
    health.className = `soc-health ${allHealthy ? "healthy" : "warning"}`;
    health.innerHTML = `
        <span class="health-dot"></span>
        <div>
            <strong>${allHealthy ? "Protection active — aucune menace antivirus" : "Un élément demande une vérification"}</strong>
            <small>Suricata ${systemServices.suricata || "inconnu"} · ClamAV ${systemServices.clamav || "inconnu"} · surveillance physique ${systemServices.physicalMonitor || "inconnue"}</small>
        </div>
    `;

    const chartData = [
        { label: "Réseau", value: networkAlerts.length, color: "#285f9f" },
        { label: "Authentification", value: authAlerts.length, color: "#c7354a" },
        { label: "Physique", value: physicalEvents.length, color: "#b7791f" },
        { label: "Antivirus", value: antivirusEvents.length, color: "#168a55" }
    ];
    const total = chartData.reduce((sum, item) => sum + item.value, 0);
    let cursor = 0;
    const stops = chartData.map((item) => {
        const start = total ? cursor / total * 360 : 0;
        cursor += item.value;
        const end = total ? cursor / total * 360 : 0;
        return `${item.color} ${start}deg ${end}deg`;
    });
    document.querySelector("#eventDonut").style.background =
        total ? `conic-gradient(${stops.join(",")})` : "conic-gradient(#d9e1ea 0deg 360deg)";
    document.querySelector("#donutTotal").textContent = String(total);
    document.querySelector("#eventLegend").innerHTML = chartData.map((item) => `
        <span><i style="background:${item.color}"></i>${item.label}<b>${item.value}</b></span>
    `).join("");

    const max = Math.max(1, ...chartData.map((item) => item.value));
    document.querySelector("#activityChart").innerHTML = chartData.map((item) => `
        <div class="bar-row">
            <span>${item.label}</span>
            <div><i style="width:${Math.max(4, item.value / max * 100)}%;background:${item.color}"></i></div>
            <b>${item.value}</b>
        </div>
    `).join("");

    const explained = [
        ...networkAlerts.slice(0, 2).map((alert) => ({
            type: "Réseau",
            level: alert.severity,
            title: alert.signature,
            detail: `${alert.src} → ${alert.dest}. Suricata a reconnu une signature réseau.`
        })),
        ...serviceAlerts.slice(0, 2).map((alert) => ({
            type: "Service",
            level: "high",
            title: alert.name || alert.title,
            detail: "Le contrôle de disponibilité ne reçoit pas la réponse attendue."
        })),
        ...physicalEvents.slice(0, 2).map((event) => ({
            type: "Physique",
            level: event.priority <= 3 ? "high" : "medium",
            title: "Changement matériel détecté",
            detail: explainSystemEvent(event.message)
        }))
    ].slice(0, 5);
    document.querySelector("#dashboardAlerts").innerHTML = explained.length
        ? explained.map((item) => `
            <article class="${item.level === "high" ? "high" : "medium"}">
                <span>${item.type}</span><div><strong>${escapeHtml(item.title)}</strong><p>${escapeHtml(item.detail)}</p></div>
            </article>
        `).join("")
        : `<article class="clear"><span>OK</span><div><strong>Aucune alerte prioritaire</strong><p>Les capteurs et services ne signalent rien d’urgent.</p></div></article>`;
}

function renderLogs() {
    const rows = document.querySelector("#logRows");
    const logs = serverSocData?.auth?.logs || readLogs().slice().reverse();
    rows.innerHTML = logs.map((entry) => `
        <tr>
            <td>${formatDate(entry.time)}</td>
            <td>${entry.username}</td>
            <td>${entry.sourceIp}</td>
            <td class="${entry.result === "SUCCESS" ? "status-success" : "status-failed"}">${entry.result}</td>
            <td>${entry.reason}</td>
        </tr>
    `).join("");
}

function onlineUsers() {
    const now = Date.now();
    const latest = new Map();
    for (const entry of readLogs()) {
        if (entry.result !== "SUCCESS" || entry.reason === "Déconnexion utilisateur") continue;
        latest.set(entry.username, entry);
    }
    if (currentSession) {
        latest.set(currentSession.username, {
            username: currentSession.username,
            time: new Date().toISOString(),
            sourceIp: sourceIpFor(currentSession.username, false)
        });
    }
    return [...latest.values()].map((entry) => ({
        ...entry,
        online: now - new Date(entry.time).getTime() <= ONLINE_WINDOW_MS
    }));
}

function renderPresence() {
    const presenceGrid = document.querySelector("#presenceGrid");
    if (!presenceGrid) return;
    const visibleUsers = Object.entries(users).map(([username, account]) => {
        const presence = onlineUsers().find((entry) => entry.username === username);
        return {
            username,
            displayName: account.displayName,
            role: account.role,
            online: Boolean(presence?.online),
            sourceIp: presence?.sourceIp || "-",
            lastSeen: presence ? formatDate(presence.time) : "jamais"
        };
    });
    presenceGrid.innerHTML = visibleUsers.map((user) => `
        <article>
            <span class="dot ${user.online ? "ok" : "off"}"></span>
            <strong>${user.displayName}</strong>
            <em>${user.role} - ${user.online ? "en ligne" : "hors ligne"} - ${user.sourceIp} - ${user.lastSeen}</em>
        </article>
    `).join("");
}

function renderDirectory() {
    const directoryList = document.querySelector("#directoryList");
    if (!directoryList) return;
    const visibleUsers = Object.entries(users);
    if (visibleUsers.length === 0) {
        directoryList.innerHTML = "<article><strong>Comptes indisponibles</strong><span>Le fichier local des utilisateurs n'a pas pu être chargé.</span></article>";
        return;
    }
    directoryList.innerHTML = visibleUsers.map(([username, account]) => {
        const details = [
            account.department || account.title || account.role,
            account.mail || `${username}@dnd.com`,
            account.telephoneNumber,
            account.source === "local" ? "Compte local" : account.source
        ].filter(Boolean).join(" - ");
        return `<article><strong>${account.displayName}</strong><span>${details}</span></article>`;
    }).join("");
}

function renderMonitoring() {
    const serviceGrid = document.querySelector("#serviceGrid");
    if (!serviceGrid) return;
    const targets = serverSocData?.monitors || MONITORED_TARGETS.map((target) => ({
        ...target,
        state: getTargetState(target),
        detail: target.check,
        latencyMs: null
    }));
    serviceGrid.innerHTML = targets.map((target) => {
        const state = target.state;
        const dot = state === "UP" ? "ok" : state === "WARN" ? "warn" : "down";
        const label = state === "UP" ? "ONLINE" : state === "WARN" ? "DEGRADE" : "OFFLINE";
        const latency = target.latencyMs === null || target.latencyMs === undefined ? "" : ` - ${target.latencyMs} ms`;
        return `
            <article class="monitor-card ${dot}">
                <span class="dot ${dot}"></span>
                <strong>${target.name}</strong>
                <em>${target.kind} - ${target.address}</em>
                <small>${target.detail || target.check} - ${label}${latency}</small>
            </article>
        `;
    }).join("");
}

function renderNetwork() {
    const vlanGrid = document.querySelector("#vlanGrid");
    const dhcpRows = document.querySelector("#dhcpRows");
    if (!vlanGrid || !dhcpRows) return;

    const hosts = serverSocData?.discovery?.hosts || [];
    vlanGrid.innerHTML = VLAN_SCOPES.map((scope) => {
        const count = hosts.filter((host) => vlanForIp(host.ip).startsWith(`VLAN ${scope.vlan}`)).length;
        return `
            <article>
                <span>VLAN ${scope.vlan}</span>
                <strong>${scope.name}</strong>
                <em>${scope.subnet}</em>
                <small>${scope.role}</small>
                <p>${scope.strategy}</p>
                <b>${count} hôte${count > 1 ? "s" : ""} observé${count > 1 ? "s" : ""}</b>
            </article>
        `;
    }).join("");

    if (hosts.length === 0) {
        dhcpRows.innerHTML = `
            <tr>
                <td colspan="4">Aucun hôte dynamique observé depuis la table ARP locale pour le moment.</td>
            </tr>
        `;
        return;
    }

    dhcpRows.innerHTML = hosts.map((host) => `
        <tr>
            <td>${host.ip}</td>
            <td>${vlanForIp(host.ip)}</td>
            <td>${host.source || "voisinage"}</td>
            <td>${host.state || "-"}</td>
        </tr>
    `).join("");
}

function renderSoc() {
    const localLogs = readLogs();
    const localAlerts = analyzeLogs(localLogs);
    const serverAuth = serverSocData?.auth;
    const bans = serverAuth?.bans || [];
    const alerts = (serverAuth?.alerts || localAlerts).filter((alert) => (
        !bans.some((ban) => ban.ip === (alert.sourceIp || alert.entries?.[0]?.sourceIp))
    ));
    const networkAlerts = serverSocData?.suricata?.latestAlerts || readNetworkAlerts();
    const serviceAlerts = serverSocData?.serviceAlerts || MONITORED_TARGETS
        .filter((target) => target.critical && getTargetState(target) !== "UP")
        .map((target) => ({
            severity: "high",
            title: "Service critique indisponible",
            name: target.name,
            address: target.address,
            check: target.check,
            detail: `${target.name} (${target.address}) ne répond pas au contrôle ${target.check}.`
        }));
    const monitors = serverSocData?.monitors || MONITORED_TARGETS.map((target) => ({ ...target, state: getTargetState(target) }));
    const failures = serverAuth?.failures ?? localLogs.filter((entry) => entry.result === "FAILED").length;
    const successes = serverAuth?.successes ?? localLogs.filter((entry) => entry.result === "SUCCESS").length;
    const onlineTargets = monitors.filter((target) => target.state === "UP");
    const serviceTargets = monitors.filter((target) => ["Service", "Application"].includes(target.kind));
    const onlineServices = serviceTargets.filter((target) => target.state === "UP");
    const activeUsers = onlineUsers().filter((entry) => entry.online);
    const suricataStats = serverSocData?.suricata?.stats;
    const hostSecurity = serverSocData?.hostSecurity || {};
    const systemServices = hostSecurity?.services || {};
    const antivirusEvents = hostSecurity?.antivirus?.events || [];
    const physicalEvents = hostSecurity?.physical?.events || [];
    const securityChecks = hostSecurity?.checks || {};

    document.querySelector("#socSuccess").textContent = String(successes);
    document.querySelector("#socFailures").textContent = String(failures);
    document.querySelector("#socAlerts").textContent = String(bans.length + alerts.length + networkAlerts.length + serviceAlerts.length);
    document.querySelector("#socNetworkAlerts").textContent = String(networkAlerts.length);
    document.querySelector("#socOnlineHosts").textContent = `${onlineTargets.length}/${monitors.length}`;
    document.querySelector("#socOnlineServices").textContent = `${onlineServices.length}/${serviceTargets.length}`;
    document.querySelector("#socOnlineUsers").textContent = String(activeUsers.length);
    document.querySelector("#socLastRun").textContent = new Intl.DateTimeFormat("fr-FR", {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit"
    }).format(new Date());

    const sensors = [
        ["Suricata", systemServices.suricata, "Analyse le trafic réseau"],
        ["ClamAV", systemServices.clamav, "Analyse les fichiers"],
        ["Mises à jour AV", systemServices.freshclam, "Actualise les signatures"],
        ["Capteurs physiques", systemServices.physicalMonitor, "Observe USB et Ethernet"],
        ["Échecs intranet", "active", "BAN après 5 échecs en 1 minute"],
        ["Intégrité", securityChecks.integrity?.state === "OK" ? "active" : "inactive", "Contrôle les configurations"],
        ["Ports TCP", (securityChecks.ports?.unexpected || []).length === 0 ? "active" : "inactive", "Repère les ports inconnus"],
        ["EveBox", serverSocData?.evebox?.state === "UP" ? "active" : "inactive", "Présente les alertes IDS"],
        ["Uptime Kuma", serverSocData?.kuma?.state === "UP" ? "active" : "inactive", "Contrôle la disponibilité"]
    ];
    document.querySelector("#sensorStrip").innerHTML = sensors.map(([name, state, detail]) => `
        <article class="${state === "active" ? "up" : "down"}">
            <span class="dot ${state === "active" ? "ok" : "down"}"></span>
            <div><strong>${name}</strong><small>${detail}</small></div>
        </article>
    `).join("");

    const renderTimeline = (events, emptyText) => events.length
        ? events.slice(0, 10).map((event) => `
            <div class="timeline-event ${event.priority <= 3 ? "danger" : ""}">
                <time>${formatDate(event.time)}</time>
                <p>${escapeHtml(explainSystemEvent(event.message))}</p>
            </div>
        `).join("")
        : `<p class="empty-state">${emptyText}</p>`;
    document.querySelector("#antivirusEvents").innerHTML = renderTimeline(
        antivirusEvents,
        `Aucune analyse récente. Signatures : ${escapeHtml(hostSecurity?.antivirus?.signatureDate || "date inconnue")}.`
    );
    document.querySelector("#physicalEvents").innerHTML = renderTimeline(
        physicalEvents,
        "Aucun branchement ou débranchement récent."
    );

    const alertList = document.querySelector("#alertList");

    if (bans.length === 0 && alerts.length === 0 && networkAlerts.length === 0 && serviceAlerts.length === 0) {
        alertList.innerHTML = `
            <article>
                <h3>Aucune alerte active</h3>
                <p>Suricata, l'authentification intranet et les contrôles d'uptime ne remontent pas d'alerte active.</p>
                <p>Suricata: ${suricataStats?.alerts ?? 0} alertes depuis le démarrage - EveBox: ${serverSocData?.evebox?.state || "inconnu"} - Kuma: ${serverSocData?.kuma?.state || "inconnu"}.</p>
            </article>
        `;
        return;
    }

    const banHtml = bans.map((ban) => `
        <article class="high">
            <h3>BAN - ${escapeHtml(ban.ip)}</h3>
            <p><strong>Raison :</strong> ${escapeHtml(ban.reason)} - <strong>Date :</strong> ${formatDate(ban.time)}</p>
            <button type="button" class="danger-action unban-button" data-ip="${escapeHtml(ban.ip)}">Déban</button>
        </article>
    `).join("");
    const authHtml = alerts.map((alert) => `
        <article class="${alert.severity}">
            <h3>AUTH - ${alert.title}</h3>
            <p><strong>Cible:</strong> ${alert.target} - <strong>Nombre:</strong> ${alert.count} échecs récents - <strong>Dernier événement:</strong> ${formatDate(alert.lastSeen)}</p>
            <p>Action recommandée: vérifier l'utilisateur, contrôler la source ${alert.sourceIp || alert.entries?.[0]?.sourceIp || "-"}, puis verrouiller le compte si l'activité est anormale.</p>
        </article>
    `).join("");
    const networkHtml = networkAlerts.map((alert) => `
        <article class="${alert.severity === "high" ? "high" : "medium"}">
            <h3>IDS - ${alert.signature}</h3>
            <p><strong>Flux:</strong> ${alert.src} vers ${alert.dest} - <strong>Heure:</strong> ${formatDate(alert.time)}</p>
            <p>${alert.detail}</p>
        </article>
    `).join("");
    const serviceHtml = serviceAlerts.map((alert) => `
        <article class="${alert.severity}">
            <h3>UPTIME - ${alert.title || "Service indisponible"}</h3>
            <p>${alert.detail || alert.body || `${alert.name} (${alert.address}) ne répond pas.`}</p>
            <p>Action recommandée: vérifier le ping, le port applicatif et les journaux du service.</p>
        </article>
    `).join("");
    const collectorHtml = `
        <article>
            <h3>Collecteurs connectés</h3>
            <p>Suricata: ${serverSocData?.suricata?.readable ? "eve.json lisible" : "indisponible"} - EveBox: ${serverSocData?.evebox?.state || "inconnu"} - Kuma: ${serverSocData?.kuma?.state || "inconnu"}.</p>
            <p>Suricata totalise ${suricataStats?.alerts ?? 0} alertes détectées, ${suricataStats?.packets ?? 0} paquets décodés et ${suricataStats?.rulesLoaded ?? 0} règles chargées.</p>
        </article>
    `;
    alertList.innerHTML = collectorHtml + banHtml + authHtml + networkHtml + serviceHtml;
}

async function unbanIp(ip) {
    const response = await fetch(`${SOC_API}?action=unban`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip })
    });
    if (!response.ok) {
        throw new Error("Déblocage impossible");
    }
    await refreshAppData();
}

function showScript(scriptId) {
    const script = serverScripts.find((item) => item.id === scriptId) || serverScripts[0];
    const target = document.querySelector("#scriptExplainer");
    if (!script || !target) {
        if (target) target.innerHTML = "<p>Les scripts ne sont pas disponibles pour cette session.</p>";
        return;
    }
    document.querySelectorAll(".script-nav button").forEach((button) => {
        button.classList.toggle("active", button.dataset.script === script.id);
    });
    target.innerHTML = `
        <div class="script-summary">
            <div>
                <span class="script-path">${escapeHtml(script.path)}</span>
                <h3>${escapeHtml(script.title)}</h3>
                <p>${escapeHtml(script.purpose)}</p>
            </div>
            <div class="demo-command">
                <span>Commande de démonstration</span>
                <code>${escapeHtml(script.demo)}</code>
            </div>
        </div>
        <div class="script-flow">
            ${script.flow.map((step, index) => `
                <div><b>${index + 1}</b><span>${escapeHtml(step)}</span></div>
            `).join("")}
        </div>
        <details open>
            <summary>Voir le code source</summary>
            <pre><code>${escapeHtml(script.source)}</code></pre>
        </details>
    `;
}

function renderScripts() {
    const nav = document.querySelector("#scriptNav");
    if (!nav) return;
    if (!serverScripts.length) {
        nav.innerHTML = "<p>Connectez-vous avec le compte administrateur pour lire les scripts.</p>";
        return;
    }
    nav.innerHTML = serverScripts.map((script, index) => `
        <button type="button" class="${index === 0 ? "active" : ""}" data-script="${script.id}">
            <span>${String(index + 1).padStart(2, "0")}</span>${escapeHtml(script.title)}
        </button>
    `).join("");
    nav.querySelectorAll("button").forEach((button) => {
        button.addEventListener("click", () => showScript(button.dataset.script));
    });
    showScript(serverScripts[0].id);
}

async function refreshAppData() {
    await fetchServerSoc();
    await fetchUsers();
    if (currentSession?.isAdmin && serverScripts.length === 0) await fetchScripts();
    renderDashboard();
    renderLogs();
    renderPresence();
    renderDirectory();
    renderMonitoring();
    renderNetwork();
    renderSoc();
    renderScripts();
}

function openTab(tabId) {
    const targetPanel = document.querySelector(`#${tabId}`);
    if (targetPanel?.dataset.adminOnly === "true" && !currentSession?.isAdmin) {
        tabId = "dashboard";
    }
    navItems.forEach((item) => item.classList.toggle("active", item.dataset.tab === tabId));
    panels.forEach((panel) => panel.classList.toggle("active", panel.id === tabId));
    if (tabId === "soc" && currentSession?.isAdmin) {
        renderPreviewAccess();
        document.querySelectorAll("iframe[data-preview-src]").forEach((frame) => {
            if (frame.getAttribute("src") === "about:blank") frame.src = frame.dataset.previewSrc;
        });
    }
    refreshAppData();
}

function applyRolePermissions() {
    const adminOnly = document.querySelectorAll("[data-admin-only='true']");
    adminOnly.forEach((element) => {
        element.hidden = !currentSession?.isAdmin;
    });
}

function showApp(session) {
    currentSession = session;
    loginView.hidden = true;
    appView.hidden = false;
    document.querySelector("#welcomeTitle").textContent = `Bienvenue, ${session.displayName}`;
    document.querySelector("#sessionRole").textContent = session.role;
    const accountDetails = [session.mail, session.department || session.title, session.telephoneNumber]
        .filter(Boolean)
        .join(" - ");
    document.querySelector("#sessionMeta").textContent = accountDetails || "Compte local";
    users[session.username] = {
        ...(users[session.username] || {}),
        displayName: session.displayName,
        role: session.role,
        canAccessDirection: session.canAccessDirection,
        isAdmin: session.isAdmin
    };
    applyRolePermissions();
    openTab("dashboard");
}

function showLogin() {
    currentSession = null;
    appView.hidden = true;
    loginView.hidden = false;
    passwordInput.value = "";
    loginError.textContent = "";
    updatePreLoginStats();
}

async function handleLogin(event) {
    event.preventDefault();
    const username = usernameInput.value.trim().toLowerCase();
    const password = passwordInput.value;

    if (rememberUser.checked) {
        localStorage.setItem(STORAGE_REMEMBER, username);
    } else {
        localStorage.removeItem(STORAGE_REMEMBER);
    }

    try {
        const response = await fetch(`${SOC_API}?action=login`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, password })
        });
        const payload = await response.json().catch(() => ({}));

        if (!response.ok || !payload.ok) {
            addLocalLog({
                username,
                result: "FAILED",
                reason: users[username] ? "Mot de passe incorrect" : "Compte inconnu",
                sourceIp: sourceIpFor(username, true)
            });
            renderSoc();
            loginError.textContent = "Identifiant ou mot de passe incorrect.";
            return;
        }

        const session = payload.session;
        addLocalLog({
            username,
            result: "SUCCESS",
            reason: "Authentification locale acceptée",
            sourceIp: sourceIpFor(username, false)
        });
        sessionStorage.setItem(STORAGE_SESSION, JSON.stringify(session));
        showApp(session);
    } catch (error) {
        console.warn("Login API indisponible", error);
        loginError.textContent = "Service d'authentification indisponible.";
    }
}

function logout() {
    if (currentSession) {
        addLog({
            username: currentSession.username,
            result: "SUCCESS",
            reason: "Déconnexion utilisateur",
            sourceIp: sourceIpFor(currentSession.username, false)
        });
    }
    fetch(`${SOC_API}?action=logout`, { method: "POST" }).catch(() => {});
    serverScripts = [];
    sessionStorage.removeItem(STORAGE_SESSION);
    showLogin();
}

function simulateAttack() {
    const target = "admin";
    const sourceIp = "192.168.50.77";
    for (let i = 0; i < 3; i += 1) {
        addLog({
            username: target,
            result: "FAILED",
            reason: `Mot de passe incorrect - tentative ${i + 1}`,
            sourceIp
        });
    }
    refreshAppData();
    openTab("soc");
}

function simulateSuricataAlert() {
    const alerts = readNetworkAlerts();
    alerts.push({
        id: makeId(),
        time: new Date().toISOString(),
        severity: "high",
        signature: "ET SCAN Possible Nmap User-Agent Observed",
        src: "192.168.50.77",
        dest: "192.168.40.20",
        detail: "Scan suspect vers le serveur Linux depuis le VLAN Wi-Fi"
    });
    writeNetworkAlerts(alerts);
    refreshAppData();
    openTab("soc");
}

function togglePrinterState() {
    const state = readServiceState();
    state.printer = state.printer === "DOWN" ? "WARN" : "DOWN";
    writeServiceState(state);
    refreshAppData();
}

function toggleFreepbxState() {
    const state = readServiceState();
    state.freepbx = state.freepbx === "DOWN" ? "UP" : "DOWN";
    writeServiceState(state);
    refreshAppData();
}

function clearLogs() {
    writeLogs([]);
    refreshAppData();
    updatePreLoginStats();
}

function verifyDirectionAccess() {
    const output = document.querySelector("#accessResult");
    if (!currentSession) return;
    if (currentSession.canAccessDirection) {
        output.textContent = "Accès autorisé: le compte appartient au groupe Direction ou Administration.";
        output.style.color = "var(--green)";
        return;
    }
    output.textContent = "Accès refusé: le compte Employé ne possède pas le droit sur le partage Direction.";
    output.style.color = "var(--red)";
    addLog({
        username: currentSession.username,
        result: "FAILED",
        reason: "Accès refusé au dossier Direction",
        sourceIp: sourceIpFor(currentSession.username, false)
    });
    refreshAppData();
}

loginForm.addEventListener("submit", handleLogin);
logoutButton.addEventListener("click", logout);
navItems.forEach((item) => item.addEventListener("click", () => openTab(item.dataset.tab)));
document.querySelector("#simulateAttack")?.addEventListener("click", simulateAttack);
document.querySelector("#simulateSuricata")?.addEventListener("click", simulateSuricataAlert);
document.querySelector("#runAnalysis").addEventListener("click", refreshAppData);
document.querySelector("#clearLogs").addEventListener("click", clearLogs);
document.querySelector("#directionButton").addEventListener("click", verifyDirectionAccess);
document.querySelector("#refreshMonitoring").addEventListener("click", refreshAppData);
document.querySelector("#togglePrinterState")?.addEventListener("click", togglePrinterState);
document.querySelector("#toggleFreepbxState")?.addEventListener("click", toggleFreepbxState);
document.querySelector("#alertList").addEventListener("click", (event) => {
    const button = event.target.closest(".unban-button");
    if (button) unbanIp(button.dataset.ip).catch((error) => window.alert(error.message));
});

async function initialize() {
    await fetchUsers();
    seedLogs();
    seedNetworkAlerts();
    updatePreLoginStats();
    renderDirectory();

    const remembered = localStorage.getItem(STORAGE_REMEMBER);
    if (remembered) {
        usernameInput.value = remembered;
        rememberUser.checked = true;
    }

    try {
        const savedSession = JSON.parse(sessionStorage.getItem(STORAGE_SESSION) || "null");
        if (savedSession && users[savedSession.username]) {
            const response = await fetch(`${SOC_API}?action=session`, { cache: "no-store" });
            const serverSession = await response.json();
            if (serverSession.authenticated && serverSession.username === savedSession.username) {
                savedSession.isAdmin = serverSession.isAdmin;
                showApp(savedSession);
                applyRolePermissions();
            } else {
                sessionStorage.removeItem(STORAGE_SESSION);
            }
        }
    } catch {
        sessionStorage.removeItem(STORAGE_SESSION);
    }
}

initialize();

setInterval(() => {
    if (!appView.hidden && currentSession) refreshAppData();
}, 60000);
