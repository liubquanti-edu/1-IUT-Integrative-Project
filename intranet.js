const USERS = {
    "admin.reseau": {
        password: "DndAdmin204!",
        displayName: "Administrateur réseau",
        role: "Administrateur",
        canAccessDirection: true,
        isAdmin: true
    },
    "responsable.dale": {
        password: "Direction204!",
        displayName: "Responsable Dale",
        role: "Direction",
        canAccessDirection: true,
        isAdmin: false
    },
    "albert.wesker": {
        password: "Employe204!",
        displayName: "Albert Wesker",
        role: "Employé",
        canAccessDirection: false,
        isAdmin: false
    }
};

const STORAGE_LOGS = "dnd.auth.logs";
const STORAGE_NETWORK = "dnd.network.alerts";
const STORAGE_SERVICE_STATE = "dnd.service.state";
const STORAGE_SESSION = "dnd.session";
const STORAGE_REMEMBER = "dnd.rememberedUser";
const ALERT_WINDOW_MS = 5 * 60 * 1000;
const ALERT_THRESHOLD = 3;
const ONLINE_WINDOW_MS = 30 * 60 * 1000;

const MONITORED_TARGETS = [
    { id: "dc01", name: "WIN-SERVEUR - AD DS", kind: "Serveur", check: "Ping + TCP 389", address: "192.168.40.100", critical: true },
    { id: "dns", name: "DNS interne", kind: "Service", check: "TCP 53", address: "192.168.40.100:53", critical: true },
    { id: "dhcp", name: "DHCP Windows", kind: "Service", check: "UDP 67/68", address: "192.168.40.100", critical: true },
    { id: "linux", name: "LIN-SERVEUR", kind: "Serveur", check: "Ping + SSH 22", address: "192.168.40.20", critical: true },
    { id: "evebox", name: "EveBox", kind: "Application", check: "HTTP 5636", address: "192.168.40.20:5636", critical: true },
    { id: "freepbx", name: "TEL-SERVEUR - FreePBX", kind: "Application", check: "HTTP 80 + SIP 5060", address: "192.168.30.10", critical: true },
    { id: "printer", name: "Imprimante bureau", kind: "Périphérique", check: "Ping", address: "192.168.60.10", critical: false },
    { id: "camera1", name: "Caméra entrée", kind: "Périphérique", check: "Ping", address: "192.168.60.20", critical: false },
    { id: "pc-albert", name: "PC Albert", kind: "Poste", check: "Ping", address: "192.168.20.112", critical: false }
];

const loginView = document.querySelector("#loginView");
const appView = document.querySelector("#appView");
const loginForm = document.querySelector("#loginForm");
const loginError = document.querySelector("#loginError");
const usernameInput = document.querySelector("#username");
const passwordInput = document.querySelector("#password");
const rememberUser = document.querySelector("#rememberUser");
const showDemoAccounts = document.querySelector("#showDemoAccounts");
const demoAccounts = document.querySelector("#demoAccounts");
const logoutButton = document.querySelector("#logoutButton");
const navItems = document.querySelectorAll(".nav-item");
const panels = document.querySelectorAll(".tab-panel");

let currentSession = null;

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
    if (username === "responsable.dale") return "192.168.10.101";
    if (username === "admin.reseau") return "192.168.40.20";
    return "192.168.20.112";
}

function addLog({ username, result, reason, sourceIp }) {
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

function seedLogs() {
    if (readLogs().length > 0) return;
    const now = Date.now();
    const seed = [
        ["SUCCESS", "responsable.dale", "Authentification domaine acceptée", "192.168.10.101", 34],
        ["FAILED", "albert.wesker", "Mot de passe incorrect", "192.168.20.43", 23],
        ["SUCCESS", "albert.wesker", "Authentification domaine acceptée", "192.168.20.112", 16],
        ["FAILED", "admin.reseau", "Mot de passe incorrect", "192.168.50.77", 8]
    ].map(([result, username, reason, sourceIp, minutesAgo]) => ({
        id: makeId(),
        time: new Date(now - minutesAgo * 60 * 1000).toISOString(),
        username,
        result,
        reason,
        sourceIp
    }));
    writeLogs(seed);
}

function seedNetworkAlerts() {
    if (readNetworkAlerts().length > 0) return;
    writeNetworkAlerts([
        {
            id: makeId(),
            time: new Date(Date.now() - 14 * 60 * 1000).toISOString(),
            severity: "medium",
            signature: "SURICATA STREAM excessive retransmissions",
            src: "192.168.20.112",
            dest: "192.168.40.20",
            detail: "Trafic inhabituel vers le serveur Linux"
        },
        {
            id: makeId(),
            time: new Date(Date.now() - 8 * 60 * 1000).toISOString(),
            severity: "low",
            signature: "ET INFO DNS Query to external service",
            src: "192.168.40.20",
            dest: "8.8.8.8",
            detail: "Requête DNS externe observée"
        }
    ]);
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

function renderLogs() {
    const rows = document.querySelector("#logRows");
    const logs = readLogs().slice().reverse();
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
    const users = Object.entries(USERS).map(([username, account]) => {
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
    presenceGrid.innerHTML = users.map((user) => `
        <article>
            <span class="dot ${user.online ? "ok" : "off"}"></span>
            <strong>${user.displayName}</strong>
            <em>${user.role} - ${user.online ? "en ligne" : "hors ligne"} - ${user.sourceIp} - ${user.lastSeen}</em>
        </article>
    `).join("");
}

function renderMonitoring() {
    const serviceGrid = document.querySelector("#serviceGrid");
    if (!serviceGrid) return;
    serviceGrid.innerHTML = MONITORED_TARGETS.map((target) => {
        const state = getTargetState(target);
        const dot = state === "UP" ? "ok" : state === "WARN" ? "warn" : "down";
        const label = state === "UP" ? "ONLINE" : state === "WARN" ? "DEGRADE" : "OFFLINE";
        return `
            <article class="monitor-card ${dot}">
                <span class="dot ${dot}"></span>
                <strong>${target.name}</strong>
                <em>${target.kind} - ${target.address}</em>
                <small>${target.check} - ${label}</small>
            </article>
        `;
    }).join("");
}

function renderSoc() {
    const logs = readLogs();
    const alerts = analyzeLogs(logs);
    const networkAlerts = readNetworkAlerts();
    const failures = logs.filter((entry) => entry.result === "FAILED").length;
    const successes = logs.filter((entry) => entry.result === "SUCCESS").length;
    const onlineTargets = MONITORED_TARGETS.filter((target) => getTargetState(target) === "UP");
    const serviceTargets = MONITORED_TARGETS.filter((target) => ["Service", "Application"].includes(target.kind));
    const onlineServices = serviceTargets.filter((target) => getTargetState(target) === "UP");
    const activeUsers = onlineUsers().filter((entry) => entry.online);

    document.querySelector("#socSuccess").textContent = String(successes);
    document.querySelector("#socFailures").textContent = String(failures);
    document.querySelector("#socAlerts").textContent = String(alerts.length + networkAlerts.length);
    document.querySelector("#socNetworkAlerts").textContent = String(networkAlerts.length);
    document.querySelector("#socOnlineHosts").textContent = `${onlineTargets.length}/${MONITORED_TARGETS.length}`;
    document.querySelector("#socOnlineServices").textContent = `${onlineServices.length}/${serviceTargets.length}`;
    document.querySelector("#socOnlineUsers").textContent = String(activeUsers.length);
    document.querySelector("#socLastRun").textContent = new Intl.DateTimeFormat("fr-FR", {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit"
    }).format(new Date());

    const alertList = document.querySelector("#alertList");
    const serviceAlerts = MONITORED_TARGETS
        .filter((target) => target.critical && getTargetState(target) !== "UP")
        .map((target) => ({
            severity: "high",
            title: "Service critique indisponible",
            body: `${target.name} (${target.address}) ne répond pas au contrôle ${target.check}.`
        }));

    if (alerts.length === 0 && networkAlerts.length === 0 && serviceAlerts.length === 0) {
        alertList.innerHTML = `
            <article>
                <h3>Aucune alerte active</h3>
                <p>Aucun seuil de login, service critique ou événement réseau n'est actuellement en alerte.</p>
            </article>
        `;
        return;
    }

    const authHtml = alerts.map((alert) => `
        <article class="${alert.severity}">
            <h3>AUTH - ${alert.title}</h3>
            <p><strong>Cible:</strong> ${alert.target} - <strong>Nombre:</strong> ${alert.count} échecs récents - <strong>Dernier événement:</strong> ${formatDate(alert.lastSeen)}</p>
            <p>Action recommandée: vérifier l'utilisateur, contrôler la source ${alert.entries[0].sourceIp}, puis verrouiller le compte si l'activité est anormale.</p>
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
            <h3>UPTIME - ${alert.title}</h3>
            <p>${alert.body}</p>
            <p>Action recommandée: vérifier le ping, le port applicatif et les journaux du service.</p>
        </article>
    `).join("");
    alertList.innerHTML = authHtml + networkHtml + serviceHtml;
}

function refreshAppData() {
    renderLogs();
    renderPresence();
    renderMonitoring();
    renderSoc();
}

function openTab(tabId) {
    const targetPanel = document.querySelector(`#${tabId}`);
    if (targetPanel?.dataset.adminOnly === "true" && !currentSession?.isAdmin) {
        tabId = "dashboard";
    }
    navItems.forEach((item) => item.classList.toggle("active", item.dataset.tab === tabId));
    panels.forEach((panel) => panel.classList.toggle("active", panel.id === tabId));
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

function handleLogin(event) {
    event.preventDefault();
    const username = usernameInput.value.trim().toLowerCase();
    const password = passwordInput.value;
    const account = USERS[username];

    if (rememberUser.checked) {
        localStorage.setItem(STORAGE_REMEMBER, username);
    } else {
        localStorage.removeItem(STORAGE_REMEMBER);
    }

    if (!account || account.password !== password) {
        addLog({
            username,
            result: "FAILED",
            reason: account ? "Mot de passe incorrect" : "Compte inconnu",
            sourceIp: sourceIpFor(username, true)
        });
        renderSoc();
        loginError.textContent = "Identifiant ou mot de passe incorrect.";
        return;
    }

    const session = {
        username,
        displayName: account.displayName,
        role: account.role,
        canAccessDirection: account.canAccessDirection,
        isAdmin: account.isAdmin,
        startedAt: new Date().toISOString()
    };

    addLog({
        username,
        result: "SUCCESS",
        reason: "Authentification domaine acceptée",
        sourceIp: sourceIpFor(username, false)
    });
    sessionStorage.setItem(STORAGE_SESSION, JSON.stringify(session));
    showApp(session);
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
    sessionStorage.removeItem(STORAGE_SESSION);
    showLogin();
}

function simulateAttack() {
    const target = "admin.reseau";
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

seedLogs();
seedNetworkAlerts();
updatePreLoginStats();

const remembered = localStorage.getItem(STORAGE_REMEMBER);
if (remembered) {
    usernameInput.value = remembered;
    rememberUser.checked = true;
}

try {
    const savedSession = JSON.parse(sessionStorage.getItem(STORAGE_SESSION) || "null");
    if (savedSession && USERS[savedSession.username]) {
        savedSession.isAdmin = USERS[savedSession.username].isAdmin;
        showApp(savedSession);
        applyRolePermissions();
    }
} catch {
    sessionStorage.removeItem(STORAGE_SESSION);
}

loginForm.addEventListener("submit", handleLogin);
showDemoAccounts.addEventListener("click", () => {
    demoAccounts.hidden = !demoAccounts.hidden;
});
logoutButton.addEventListener("click", logout);
navItems.forEach((item) => item.addEventListener("click", () => openTab(item.dataset.tab)));
document.querySelector("#simulateAttack").addEventListener("click", simulateAttack);
document.querySelector("#simulateSuricata").addEventListener("click", simulateSuricataAlert);
document.querySelector("#runAnalysis").addEventListener("click", refreshAppData);
document.querySelector("#clearLogs").addEventListener("click", clearLogs);
document.querySelector("#directionButton").addEventListener("click", verifyDirectionAccess);
document.querySelector("#refreshMonitoring").addEventListener("click", refreshAppData);
document.querySelector("#togglePrinterState").addEventListener("click", togglePrinterState);
document.querySelector("#toggleFreepbxState").addEventListener("click", toggleFreepbxState);
