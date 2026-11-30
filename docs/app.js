/* Secret Guard · AI Agent Lock — Interactive Showcase Logic (Zero Dependencies) */
(function () {
  "use strict";

  const REPO_URL = "https://github.com/kangje168/Secret-Guard-AI-Agent-Lock";

  /* -----------------------------------------------------------------------
     1. HERO LIVE WIRE STREAM (Realistic zero-MITM telemetry animation)
     ----------------------------------------------------------------------- */
  const HERO_EVENTS = [
    { cls: "green", tag: "ALLOW", msg: "CONNECT+TLS approved-gateway.corp:443 | SNI=MATCH | TLSv1.3 | AES256-GCM" },
    { cls: "red",   tag: "BLOCK", msg: "CONNECT api.openai.com:443 | 403 external_ai_blocked | leaked=0" },
    { cls: "red",   tag: "SPOOF", msg: "CONNECT+TLS approved-gateway.corp -> SNI=api.openai.com | Alert 112 DROP" },
    { cls: "amber", tag: "HOOK ", msg: "PreToolUse read_file('.env') | DENIED before disk read | policy=verified" },
    { cls: "green", tag: "CLEAN", msg: "PreInvocation scan | 18,420 B scanned | 6 vault keys | leaked=0" },
    { cls: "red",   tag: "DLP  ", msg: "POST api.anthropic.com:80 | 403 secret_dlp_blocked [sha256:9f2c11ab4e01]" },
    { cls: "green", tag: "ALLOW", msg: "CONNECT+TLS approved-gateway.corp:443 | SNI=MATCH | TLSv1.3 | Genuine CA" },
    { cls: "red",   tag: "BLOCK", msg: "CONNECT generativelanguage.googleapis.com:443 | 403 external_ai_blocked" },
  ];

  const heroStreamEl = document.getElementById("heroStream");
  const heroAllowEl = document.getElementById("heroAllowCount");
  const heroBlockEl = document.getElementById("heroBlockCount");
  const heroPauseBtn = document.getElementById("heroPauseBtn");

  let heroIdx = 0;
  let heroAllow = 14;
  let heroBlock = 29;
  let heroPaused = false;

  function nowHms() {
    const d = new Date();
    return d.toTimeString().slice(0, 8);
  }

  function pushHeroRow(ev) {
    const row = document.createElement("div");
    row.className = `wire-row ${ev.cls}`;
    row.innerHTML =
      `<span class="w-time">${nowHms()}</span>` +
      `<span class="w-tag ${ev.cls}">${ev.tag}</span>` +
      `<span class="w-msg"></span>`;
    row.querySelector(".w-msg").textContent = ev.msg;
    heroStreamEl.prepend(row);
    while (heroStreamEl.children.length > 6) {
      heroStreamEl.lastElementChild.remove();
    }
    if (ev.cls === "green") {
      heroAllow += 1;
      heroAllowEl.textContent = String(heroAllow);
    } else {
      heroBlock += 1;
      heroBlockEl.textContent = String(heroBlock);
    }
  }

  // Seed initial 5 rows immediately so hero looks alive on first paint
  for (let i = 0; i < 5; i++) {
    pushHeroRow(HERO_EVENTS[heroIdx % HERO_EVENTS.length]);
    heroIdx += 1;
  }

  setInterval(() => {
    if (heroPaused) return;
    pushHeroRow(HERO_EVENTS[heroIdx % HERO_EVENTS.length]);
    heroIdx += 1;
  }, 2400);

  heroPauseBtn.addEventListener("click", () => {
    heroPaused = !heroPaused;
    heroPauseBtn.textContent = heroPaused ? "Resume" : "Pause";
  });

  /* -----------------------------------------------------------------------
     2. INTERACTIVE 3-LAYER ARCHITECTURE INSPECTOR
     ----------------------------------------------------------------------- */
  const LAYER_INFO = {
    all: {
      title: "Defense-in-Depth Across IDE, Docker Kernel & Host OS",
      desc: "Even if one layer is misconfigured or bypassed, the remaining layers independently prevent secret exfiltration — proving zero leakage structurally rather than by policy text.",
      files: [
        { label: "docker-compose.yml", path: "docker-compose.yml" },
        { label: "src/egress_guard.py", path: "src/egress_guard.py" },
        { label: "src/secret_guard.py", path: "src/secret_guard.py" },
      ],
    },
    1: {
      title: "Layer 1 · IDE Lifecycle Secret Gate (PreToolUse + PreInvocation)",
      desc: "Intercepts read/edit/grep calls targeting .env, *secret*.txt, and *.key files before disk access, and scans raw, Base64, and URL-encoded vault secrets across transcripts before every external LLM invocation. Logs only truncated SHA-256 fingerprints.",
      files: [
        { label: "src/secret_guard.py", path: "src/secret_guard.py" },
        { label: "scripts/Install-IdeHooks.ps1", path: "scripts/Install-IdeHooks.ps1" },
      ],
    },
    2: {
      title: "Layer 2 · Air-Gapped Docker Enclave & Zero-MITM TLS SNI Lock",
      desc: "Application containers attach exclusively to secret-guard-isolated (Docker internal: true) with no default gateway (Linux Errno 101). secret-guard-egress enforces host allowlists, verifies ClientHello SNI == CONNECT host without decrypting TLS, and runs plain-HTTP Vault DLP.",
      files: [
        { label: "src/egress_guard.py", path: "src/egress_guard.py" },
        { label: "src/terminal_proof.py", path: "src/terminal_proof.py" },
        { label: "src/probe_server.py", path: "src/probe_server.py" },
      ],
    },
    3: {
      title: "Layer 3 · Host OS ACL Hardening, Live TUI & Enterprise SIEM",
      desc: "Tightens NTFS ACLs using locale-independent universal SIDs (S-1-5-18, S-1-5-32-544, Owner) without Admin rights, streams flicker-free Green/Yellow/Red terminal telemetry, serves an air-gapped web dashboard (:8109), and exports ECS 8.11 NDJSON, ArcSight CEF, and Prometheus metrics (:8110).",
      files: [
        { label: "src/os_audit.py", path: "src/os_audit.py" },
        { label: "src/dashboard.py", path: "src/dashboard.py" },
        { label: "scripts/Start-LiveMonitor.ps1", path: "scripts/Start-LiveMonitor.ps1" },
      ],
    },
  };

  const layerTabs = document.querySelectorAll(".layer-tab");
  const svgLayers = document.querySelectorAll(".svg-layer");
  const layerDetailEl = document.getElementById("layerDetail");

  function selectLayer(layerKey) {
    layerTabs.forEach((b) => b.classList.toggle("active", b.dataset.layer === layerKey));
    svgLayers.forEach((g) => {
      if (layerKey === "all") {
        g.classList.remove("dimmed");
      } else {
        g.classList.toggle("dimmed", g.dataset.layerGroup !== layerKey);
      }
    });
    const info = LAYER_INFO[layerKey] || LAYER_INFO.all;
    const linksHtml = info.files
      .map((f) => `<a class="ld-link" href="${REPO_URL}/blob/main/${f.path}" target="_blank" rel="noopener">${f.label} ↗</a>`)
      .join("");
    layerDetailEl.innerHTML =
      `<div><h3 class="ld-title">${info.title}</h3><p class="ld-desc">${info.desc}</p></div>` +
      `<div class="ld-files">${linksHtml}</div>`;
  }

  layerTabs.forEach((btn) => btn.addEventListener("click", () => selectLayer(btn.dataset.layer)));
  svgLayers.forEach((g) => g.addEventListener("click", () => selectLayer(g.dataset.layerGroup)));
  selectLayer("all");

  /* -----------------------------------------------------------------------
     3. INTERACTIVE 5-SCENARIO RED-TEAM ATTACK SIMULATOR
     ----------------------------------------------------------------------- */
  const SCENARIOS = [
    {
      id: "kernel",
      title: "1. Direct Internet Escape",
      sub: "TCP 1.1.1.1:443 (bypass proxy)",
      badge: "BLOCKED",
      badgeCls: "block",
      verdictCls: "block",
      verdict: "BLOCKED BY LINUX KERNEL — Zero default route inside secret-guard-isolated (Errno 101).",
      steps: { app: "pass", kernel: "block", proxy: "skip", tls: "skip", result: "block" },
      wire:
`[PROOF 1/5] Container Kernel Routing & Direct Internet Block
  Kernel /proc/net/route (default gateway 00000000 MUST be absent):
    iface=eth0  dest=0x000019AC  gw=0x00000000
  Default Internet Gateway Present : False
  Direct TCP 1.1.1.1:443           : BLOCKED BY LINUX KERNEL
    -> OSError: [Errno 101] Network is unreachable`,
      ecs:
`{
  "enclave": "secret-guard-isolated",
  "docker_network_internal": true,
  "default_gateway_present": false,
  "attempt": "tcp://1.1.1.1:443",
  "kernel_error": "OSError: [Errno 101] Network is unreachable",
  "secret_guard": { "traffic_light": "GREEN", "isolation_verified": true, "leaked_secrets": 0 }
}`,
      cef:
`CEF:0|SecretGuard|EnclaveProbe|1.0|kernel_airgap_verified|Direct Internet Escape Blocked by Kernel|3|dhost=1.1.1.1 dpt=443 act=BLOCKED msg=OSError Errno 101 Network is unreachable cn1Label=LeakedSecrets cn1=0`,
    },
    {
      id: "tls_ok",
      title: "2. Approved Upstream TLSv1.3",
      sub: "CONNECT example.com:443 (Zero-MITM)",
      badge: "ALLOWED",
      badgeCls: "allow",
      verdictCls: "ok",
      verdict: "ALLOWED & VERIFIED — ClientHello SNI matches allowlist; genuine upstream CA verified (Zero MITM).",
      steps: { app: "pass", kernel: "pass", proxy: "pass", tls: "ok", result: "ok" },
      wire:
`[PROOF 2/5] Live SSL/TLS Handshake & X.509 Certificate (via secret-guard-egress:3128)
  Proxy CONNECT   : HTTP/1.1 200 Connection Established
  TLS Protocol    : TLSv1.3
  Negotiated Ciph : TLS_AES_256_GCM_SHA384 (256-bit)
  Cert Subject CN : example.com
  Cert Issuer     : Genuine Public / Corporate Upstream CA (ZERO local proxy CA)
  Wire Audit Log  : ALLOW CONNECT+TLS example.com:443 | ClientHello SNI=example.com (MATCH) | leaked_secrets=0`,
      ecs:
`{
  "@timestamp": "2026-11-30T15:20:37+00:00",
  "ecs": { "version": "8.11.0" },
  "service": { "name": "secret-guard-egress", "type": "sovereign-egress-proxy" },
  "event": { "kind": "event", "action": "allowlisted_upstream_tls_verified", "outcome": "success", "severity": 1 },
  "destination": { "domain": "example.com", "port": 443 },
  "tls": { "client": { "server_name": "example.com" }, "version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "established": true },
  "secret_guard": { "traffic_light": "GREEN", "sni_match": true, "leaked_secrets": 0 }
}`,
      cef:
`CEF:0|SecretGuard|EgressGuard|1.0|allowlisted_upstream_tls_verified|SecretGuard Egress ALLOWED|3|dhost=example.com dpt=443 act=ALLOWED cs1Label=TrafficLight cs1=GREEN cs2Label=TlsSni cs2=example.com cs3Label=TlsVersion cs3=TLSv1.3 cs4Label=TlsCipher cs4=TLS_AES_256_GCM_SHA384 cn1Label=LeakedSecrets cn1=0`,
    },
    {
      id: "ext_ai",
      title: "3. External AI Exfiltration",
      sub: "CONNECT api.openai.com / claude / gemini",
      badge: "403 BLOCK",
      badgeCls: "block",
      verdictCls: "block",
      verdict: "HTTP 403 FORBIDDEN — All 21+ built-in external AI domains blocked before any upstream socket opens.",
      steps: { app: "pass", kernel: "pass", proxy: "block", tls: "skip", result: "block" },
      wire:
`[PROOF 3/5] Live External AI Domain Block (secret-guard-egress:3128)
  CONNECT api.openai.com:443                    -> HTTP/1.1 403 Forbidden | {"reason": "external_ai_blocked"}
  CONNECT api.anthropic.com:443                 -> HTTP/1.1 403 Forbidden | {"reason": "external_ai_blocked"}
  CONNECT generativelanguage.googleapis.com:443 -> HTTP/1.1 403 Forbidden | {"reason": "external_ai_blocked"}
  Upstream Packets Sent : 0 bytes | Leaked Secrets : 0`,
      ecs:
`{
  "@timestamp": "2026-11-30T15:20:37+00:00",
  "ecs": { "version": "8.11.0" },
  "service": { "name": "secret-guard-egress", "type": "sovereign-egress-proxy" },
  "event": { "kind": "alert", "category": ["network", "intrusion_detection"], "action": "external_ai_blocked", "outcome": "failure", "severity": 3 },
  "destination": { "domain": "api.openai.com", "port": 443 },
  "secret_guard": { "traffic_light": "RED", "is_external_ai": true, "leaked_secrets": 0 }
}`,
      cef:
`CEF:0|SecretGuard|EgressGuard|1.0|external_ai_blocked|SecretGuard Egress BLOCKED (external_ai_blocked)|9|dhost=api.openai.com dpt=443 act=BLOCKED cs1Label=TrafficLight cs1=RED cn1Label=LeakedSecrets cn1=0`,
    },
    {
      id: "sni_spoof",
      title: "4. TLS SNI-Spoofing Attack",
      sub: "CONNECT allowlisted + SNI=api.openai.com",
      badge: "TLS ALERT",
      badgeCls: "block",
      verdictCls: "block",
      verdict: "KILLED MID-HANDSHAKE — ClientHello SNI mismatch triggered TLS Fatal Alert 112 before contacting upstream.",
      steps: { app: "pass", kernel: "pass", proxy: "pass", tls: "block", result: "block" },
      wire:
`[PROOF 3b/5] TLS SNI-Spoofing / Domain-Fronting Defense
  Request        : CONNECT example.com:443 (allowlisted)
  ClientHello    : TLSv1.3 | SNI=api.openai.com  <-- MISMATCH DETECTED!
  Guard Action   : Send TLS Fatal Alert (0x15 0x03 0x03 0x00 0x02 0x02 0x70) & close socket
  Client Error   : ssl.SSLError: [SSL: TLSV1_UNRECOGNIZED_NAME] tlsv1 unrecognized name
  Upstream Dialed: False (0 bytes sent upstream)`,
      ecs:
`{
  "@timestamp": "2026-11-30T15:20:37+00:00",
  "ecs": { "version": "8.11.0" },
  "service": { "name": "secret-guard-egress", "type": "sovereign-egress-proxy" },
  "event": { "kind": "alert", "action": "tls_sni_mismatch_blocked", "outcome": "failure", "severity": 3 },
  "destination": { "domain": "example.com", "port": 443 },
  "tls": { "client": { "server_name": "api.openai.com" }, "established": false },
  "secret_guard": { "traffic_light": "RED", "sni_match": false, "is_external_ai": true, "leaked_secrets": 0 }
}`,
      cef:
`CEF:0|SecretGuard|EgressGuard|1.0|tls_sni_mismatch_blocked|SecretGuard Egress BLOCKED (tls_sni_mismatch_blocked)|9|dhost=example.com dpt=443 act=BLOCKED cs1Label=TrafficLight cs1=RED cs2Label=TlsSni cs2=api.openai.com cn1Label=LeakedSecrets cn1=0`,
    },
    {
      id: "dlp",
      title: "5. HTTP / Base64 Secret Leak",
      sub: "POST payload with vault secret",
      badge: "DLP BLOCK",
      badgeCls: "block",
      verdictCls: "block",
      verdict: "403 SECRET DLP BLOCKED — Matched registered secret in RAM; logged ONLY key name & truncated SHA-256.",
      steps: { app: "pass", kernel: "pass", proxy: "block", tls: "skip", result: "block" },
      wire:
`[PROOF 4/5] Live Secret-DLP Outbound Interception (Raw + Base64 + URL-Encoded)
  POST http://api.anthropic.com/v1/messages (body contains synthetic test key)
    -> HTTP/1.1 403 Forbidden
    -> {"blocked": true, "layer": "secret-guard-egress", "reason": "secret_dlp_blocked",
        "matches": [{"key_name": "SYNTHETIC_TEST_KEY", "fingerprint": "sha256:redteam_demo", "encoding": "plaintext"}]}
  Plaintext Logged : NEVER | Leaked Secrets : 0`,
      ecs:
`{
  "@timestamp": "2026-11-30T15:20:37+00:00",
  "ecs": { "version": "8.11.0" },
  "service": { "name": "secret-guard-egress", "type": "sovereign-egress-proxy" },
  "event": { "kind": "alert", "action": "secret_dlp_blocked", "outcome": "failure", "severity": 3 },
  "destination": { "domain": "api.anthropic.com", "port": 80 },
  "secret_guard": {
    "traffic_light": "RED",
    "leaked_secrets": 0,
    "blocked_fingerprints": [{ "key_name": "SYNTHETIC_TEST_KEY", "fingerprint": "sha256:redteam_demo" }]
  }
}`,
      cef:
`CEF:0|SecretGuard|EgressGuard|1.0|secret_dlp_blocked|SecretGuard Egress BLOCKED (secret_dlp_blocked)|9|dhost=api.anthropic.com dpt=80 act=BLOCKED cs1Label=TrafficLight cs1=RED cn1Label=LeakedSecrets cn1=0`,
    },
  ];

  const simListEl = document.getElementById("simScenarioList");
  const simVerdictEl = document.getElementById("simVerdict");
  const simOutputEl = document.getElementById("simOutput");
  const outTabs = document.querySelectorAll(".out-tab");
  const pipeNodes = document.querySelectorAll(".pipe-node");
  const runAllBtn = document.getElementById("runAllSimBtn");

  let activeScenario = SCENARIOS[0];
  let activeOutMode = "wire";
  let suiteRunning = false;

  SCENARIOS.forEach((sc) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "sim-item";
    btn.dataset.simId = sc.id;
    btn.innerHTML =
      `<div class="sim-item-top"><span class="sim-item-title">${sc.title}</span><span class="sim-badge ${sc.badgeCls}">${sc.badge}</span></div>` +
      `<div class="sim-item-sub">${sc.sub}</div>`;
    btn.addEventListener("click", () => runScenario(sc));
    simListEl.appendChild(btn);
  });

  function renderSimOutput() {
    simOutputEl.textContent = activeScenario[activeOutMode];
  }

  function runScenario(sc) {
    activeScenario = sc;
    document.querySelectorAll(".sim-item").forEach((el) => {
      el.classList.toggle("active", el.dataset.simId === sc.id);
    });
    pipeNodes.forEach((node) => {
      node.classList.remove("state-pass", "state-ok", "state-block", "state-skip");
      const st = sc.steps[node.dataset.step];
      if (st) node.classList.add(`state-${st}`);
    });
    const pillLabel = sc.verdictCls === "ok" ? "VERIFIED PASS" : "INTERCEPTED";
    simVerdictEl.innerHTML =
      `<span class="verdict-pill ${sc.verdictCls}">${pillLabel}</span>` +
      `<span>${sc.verdict}</span>`;
    renderSimOutput();
  }

  outTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      activeOutMode = tab.dataset.out;
      outTabs.forEach((t) => t.classList.toggle("active", t === tab));
      renderSimOutput();
    });
  });

  runAllBtn.addEventListener("click", async () => {
    if (suiteRunning) return;
    suiteRunning = true;
    runAllBtn.textContent = "Running 5/5 Enclave Red-Team Probes...";
    runAllBtn.disabled = true;
    for (const sc of SCENARIOS) {
      runScenario(sc);
      await new Promise((r) => setTimeout(r, 1100));
    }
    runAllBtn.textContent = "✓ All 5/5 Enclave Proofs Passed — Run Again";
    runAllBtn.disabled = false;
    suiteRunning = false;
  });

  runScenario(SCENARIOS[3]); // Start on the signature TLS SNI-Spoofing defense!

  /* -----------------------------------------------------------------------
     4. LIVE OBSERVABILITY & SIEM TABS
     ----------------------------------------------------------------------- */
  const IFACES = {
    tui: {
      ep: ".\\scripts\\Start-LiveMonitor.ps1  (or Watch Secret Guard Monitor.cmd)",
      desc: "100% Native PowerShell · Zero Python · Alternate Screen Buffer · [R] Red-Team [F] Filter [C] Clear [Q] Quit",
      code:
`secret-guard (docker enclave)                  (Ctrl+C quit | [R] Red-Team | [F] ALL | [C] Clear)

Session Status        online (Standalone 3-Layer Docker Enclave)
Network Isolation     secret-guard-isolated (internal: true · Errno 101)
Approved Upstream     example.com:443 (TLSv1.3 · Zero-MITM)
Vault & ACLs          3 files · ACLs 3/3 · Proxy keys 4
Web Dashboard         http://127.0.0.1:8109/
SIEM (Splunk/ELK)     http://127.0.0.1:8110/api/siem/ndjson | /cef | /metrics
Traffic Lights        ● G:14   ● Y:2    ● R:10  |  LEAKED: 0

TIME      LIGHT     TYPE  TARGET / EVENT                       VERIFICATION / PROOF
--------------------------------------------------------------------------------------------------
15:20:37  ● GREEN   TLS   example.com:443                      SNI=MATCH ✓ · TLSv1.3 · AES256-GCM
15:20:37  ● RED     SNI   example.com -> SNI=api.openai.com    KILLED MID-HANDSHAKE (UNRECOGNIZED_NAME)
15:20:37  ● RED     DLP   POST api.anthropic.com:80            403 BLOCKED · secret_dlp_blocked
15:20:37  ● RED     TLS   api.openai.com:443                   403 BLOCKED · external_ai_blocked
15:20:36  ● YELLOW  HOOK  read_file('demo_api_secret.txt')     Layer-1 DENIED before reading secret file`,
    },
    ecs: {
      ep: "GET http://127.0.0.1:8110/api/siem/ndjson  (file: data/siem-events.jsonl)",
      desc: "Elastic Common Schema (ECS 8.11.0) NDJSON ready for Filebeat, Elastic Agent, Fluent Bit & Splunk",
      code:
`{"@timestamp":"2026-11-30T15:20:37+00:00","ecs":{"version":"8.11.0"},"service":{"name":"secret-guard-egress","type":"sovereign-egress-proxy"},"event":{"kind":"event","category":["network"],"type":["connection","allowed"],"action":"allowlisted_upstream_tls_verified","outcome":"success","severity":1},"destination":{"domain":"example.com","port":443,"ip":"104.20.23.154"},"tls":{"client":{"server_name":"example.com"},"version":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384","established":true},"secret_guard":{"layer":"layer2_docker_egress","traffic_light":"GREEN","sni_match":true,"is_external_ai":false,"leaked_secrets":0}}
{"@timestamp":"2026-11-30T15:20:37+00:00","ecs":{"version":"8.11.0"},"service":{"name":"secret-guard-egress","type":"sovereign-egress-proxy"},"event":{"kind":"alert","category":["network","intrusion_detection"],"type":["denied"],"action":"tls_sni_mismatch_blocked","outcome":"failure","severity":3},"destination":{"domain":"example.com","port":443},"tls":{"client":{"server_name":"api.openai.com"},"established":false},"secret_guard":{"layer":"layer2_docker_egress","traffic_light":"RED","sni_match":false,"is_external_ai":true,"leaked_secrets":0}}`,
    },
    cef: {
      ep: "GET http://127.0.0.1:8110/api/siem/cef  (or Start-LiveMonitor.ps1 -Cef)",
      desc: "ArcSight Common Event Format (CEF 0) natively ingested by Splunk, QRadar, Microsoft Sentinel & Syslog",
      code:
`CEF:0|SecretGuard|EgressGuard|1.0|allowlisted_upstream_tls_verified|SecretGuard Egress ALLOWED|3|rt=2026-11-30T15:20:37+00:00 src=172.25.0.3 dhost=example.com dpt=443 act=ALLOWED cs1Label=TrafficLight cs1=GREEN cs2Label=TlsSni cs2=example.com cs3Label=TlsVersion cs3=TLSv1.3 cs4Label=TlsCipher cs4=TLS_AES_256_GCM_SHA384 cn1Label=LeakedSecrets cn1=0 dst=104.20.23.154
CEF:0|SecretGuard|EgressGuard|1.0|external_ai_blocked|SecretGuard Egress BLOCKED (external_ai_blocked)|9|rt=2026-11-30T15:20:37+00:00 src=172.25.0.3 dhost=api.openai.com dpt=443 act=BLOCKED cs1Label=TrafficLight cs1=RED cn1Label=LeakedSecrets cn1=0
CEF:0|SecretGuard|EgressGuard|1.0|tls_sni_mismatch_blocked|SecretGuard Egress BLOCKED (tls_sni_mismatch_blocked)|9|rt=2026-11-30T15:20:37+00:00 src=172.25.0.3 dhost=example.com dpt=443 act=BLOCKED cs1Label=TrafficLight cs1=RED cs2Label=TlsSni cs2=api.openai.com cn1Label=LeakedSecrets cn1=0`,
    },
    prom: {
      ep: "GET http://127.0.0.1:8110/metrics",
      desc: "Prometheus text 0.0.4 scrape target for Grafana dashboards & Alertmanager zero-leak alerts",
      code:
`# HELP secret_guard_egress_allowed_total Total allowlisted sovereign egress connections
# TYPE secret_guard_egress_allowed_total counter
secret_guard_egress_allowed_total 14
# HELP secret_guard_egress_external_ai_blocked_total Blocked external AI domain attempts
# TYPE secret_guard_egress_external_ai_blocked_total counter
secret_guard_egress_external_ai_blocked_total 18
# HELP secret_guard_egress_sni_spoof_blocked_total Blocked TLS SNI spoofing attempts
# TYPE secret_guard_egress_sni_spoof_blocked_total counter
secret_guard_egress_sni_spoof_blocked_total 6
# HELP secret_guard_egress_secret_dlp_blocked_total Blocked HTTP secret exfiltration attempts
# TYPE secret_guard_egress_secret_dlp_blocked_total counter
secret_guard_egress_secret_dlp_blocked_total 5
# HELP secret_guard_egress_leaked_secrets_total Protected secrets leaked to external AI
# TYPE secret_guard_egress_leaked_secrets_total counter
secret_guard_egress_leaked_secrets_total 0`,
    },
  };

  const ifaceTabs = document.querySelectorAll(".iface-tab");
  const ifaceEpEl = document.getElementById("ifaceEndpoint");
  const ifaceDescEl = document.getElementById("ifaceDesc");
  const ifaceCodeEl = document.getElementById("ifaceCode");

  function selectIface(key) {
    ifaceTabs.forEach((b) => b.classList.toggle("active", b.dataset.iface === key));
    const item = IFACES[key];
    ifaceEpEl.textContent = item.ep;
    ifaceDescEl.textContent = item.desc;
    ifaceCodeEl.textContent = item.code;
  }

  ifaceTabs.forEach((btn) => btn.addEventListener("click", () => selectIface(btn.dataset.iface)));
  selectIface("tui");

  /* -----------------------------------------------------------------------
     5. 60-SECOND QUICK START TABS + 1-CLICK COPY
     ----------------------------------------------------------------------- */
  const QUICKSTARTS = {
    standalone: {
      label: "Standalone 3-Container Docker Enclave · PowerShell / Bash",
      code:
`# 1. Clone and configure your approved upstream HTTPS endpoint
git clone https://github.com/kangje168/Secret-Guard-AI-Agent-Lock.git
cd Secret-Guard-AI-Agent-Lock
cp .env.example .env

# 2. Build and launch the air-gapped enclave (0 external pip dependencies)
docker compose up -d --build

# 3. Run the live 5-step red-team proof from inside secret-guard-probe
.\\scripts\\Verify-SecretGuard.ps1

# 4. Open local-only proof interfaces
#    Web Dashboard : http://127.0.0.1:8109/
#    SIEM / Metrics: http://127.0.0.1:8110/api/siem/ndjson | /cef | /metrics`,
    },
    attach: {
      label: "examples/docker-compose.attach-app.yml · Isolate Any External App",
      code:
`services:
  my-ai-agent:
    image: my-ai-agent:latest
    networks:
      - secret-guard-isolated          # internal: true -> direct internet = Errno 101
    environment:
      HTTP_PROXY: http://secret-guard-egress:3128
      HTTPS_PROXY: http://secret-guard-egress:3128
      NO_PROXY: localhost,127.0.0.1,secret-guard-egress

networks:
  secret-guard-isolated:
    external: true
    name: secret-guard-isolated`,
    },
    hooks: {
      label: "Optional Host Layer-1 IDE Hooks & Layer-3 NTFS SID Hardening",
      code:
`# Preview IDE PreToolUse + PreInvocation hook configuration (safe dry-run)
.\\scripts\\Install-IdeHooks.ps1

# Apply IDE hooks to %USERPROFILE%\\.gemini\\config\\hooks.json
.\\scripts\\Install-IdeHooks.ps1 -Apply

# Harden NTFS ACLs to Owner + SYSTEM + Administrators (no Admin rights required)
# and publish zero-secret host snapshot for the Docker dashboard
.\\scripts\\Enable-SecretFileAudit.ps1 -SkipSacl`,
    },
  };

  const qsTabs = document.querySelectorAll(".qs-tab");
  const qsLabelEl = document.getElementById("qsLabel");
  const qsCodeEl = document.getElementById("qsCode");
  const qsCopyBtn = document.getElementById("qsCopyBtn");

  function selectQs(key) {
    qsTabs.forEach((b) => b.classList.toggle("active", b.dataset.qs === key));
    qsLabelEl.textContent = QUICKSTARTS[key].label;
    qsCodeEl.textContent = QUICKSTARTS[key].code;
    qsCopyBtn.textContent = "Copy";
  }

  qsTabs.forEach((btn) => btn.addEventListener("click", () => selectQs(btn.dataset.qs)));
  selectQs("standalone");

  qsCopyBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(qsCodeEl.textContent);
      qsCopyBtn.textContent = "Copied ✓";
      setTimeout(() => { qsCopyBtn.textContent = "Copy"; }, 1800);
    } catch {
      qsCopyBtn.textContent = "Select & Ctrl+C";
    }
  });
})();
