"use strict";
// MCP Control Center — sin dependencias. Todo dato del servidor se inserta con textContent.
(() => {
  let csrf = null;
  let status = null;
  let caps = null;
  let cfg = null;
  let pending = { chatgpt: {}, claude: {} };
  let lastProbe = { chatgpt: null, claude: null };
  let logTimer = null;

  const $ = (id) => document.getElementById(id);
  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") node.className = v;
      else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v === true ? "" : v);
    }
    for (const c of children.flat()) {
      if (c === null || c === undefined || c === false) continue;
      node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
  }
  const fmt = (iso) => iso ? new Date(iso).toLocaleString("es-EC") : "—";

  function toast(msg, isErr = false) {
    const t = $("toast");
    t.textContent = msg;
    t.className = "toast" + (isErr ? " err" : "");
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => t.classList.add("hidden"), isErr ? 9000 : 4000);
  }

  async function api(method, path, body) {
    const opts = { method, headers: {}, credentials: "same-origin" };
    if (method !== "GET") {
      opts.headers["Content-Type"] = "application/json";
      if (csrf) opts.headers["X-CSRF-Token"] = csrf;
      opts.body = JSON.stringify(body || {});
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && path !== "/api/login") showLogin();
    if (!res.ok) { const err = new Error(data.error || `HTTP ${res.status}`); err.status = res.status; err.data = data; throw err; }
    return data;
  }

  // --- identidad y tema (la marca viene de branding/brand.json; el panel no la codifica)
  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    $("theme-toggle").textContent = theme === "dark" ? "☀" : "☾";
    $("theme-toggle").title = theme === "dark" ? "Cambiar a tema claro" : "Cambiar a tema oscuro";
  }
  applyTheme(localStorage.getItem("bd-theme") || "dark");
  $("theme-toggle").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    localStorage.setItem("bd-theme", next);
    applyTheme(next);
  });
  async function loadBrand() {
    try {
      const b = await api("GET", "/api/brand");
      document.title = b.product_name || document.title;
      document.querySelectorAll("[data-brand]").forEach((n) => { if (b[n.dataset.brand]) n.textContent = b[n.dataset.brand]; });
    } catch (_) { /* se mantienen los textos por defecto */ }
  }

  // --- acceso
  function showLogin() {
    $("login").classList.remove("hidden");
    document.querySelectorAll(".tab").forEach((s) => s.classList.add("hidden"));
    $("tabs").classList.add("hidden");
  }
  async function login(token) {
    const data = await api("POST", "/api/login", { token });
    csrf = data.csrf;
    $("login").classList.add("hidden");
    $("tabs").classList.remove("hidden");
    showTab("dashboard");
    await refreshAll();
  }
  async function boot() {
    loadBrand();
    const m = location.hash.match(/k=([A-Za-z0-9_-]+)/);
    history.replaceState(null, "", location.pathname);
    if (m) {
      try { await login(m[1]); return; } catch (e) { $("login-error").textContent = e.message; showLogin(); return; }
    }
    const s = await api("GET", "/api/session");
    if (s.authenticated) { csrf = s.csrf; await refreshAll(); } else showLogin();
  }
  $("login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try { await login($("login-token").value.trim()); $("login-token").value = ""; }
    catch (e) { $("login-error").textContent = e.message; }
  });

  // --- pestañas
  function showTab(name) {
    document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
    document.querySelectorAll(".tab").forEach((s) => s.classList.toggle("hidden", s.id !== name));
    if (name === "logs") loadLogs();
    if (name === "databases") loadDatabases();
  }
  $("tabs").addEventListener("click", (ev) => { if (ev.target.dataset.tab) showTab(ev.target.dataset.tab); });

  async function refreshAll() {
    try {
      [status, caps, cfg] = await Promise.all([api("GET", "/api/status"), api("GET", "/api/capabilities"), api("GET", "/api/config")]);
      renderDashboard(); renderCaps(); renderProcesses(); renderCredentials(status.credentials); renderSettings();
    } catch (e) { if (e.status !== 401) toast(e.message, true); }
  }
  setInterval(async () => {
    if (!csrf) return;
    try { status = await api("GET", "/api/status"); renderDashboard(); renderProcesses(); } catch (_) { /* reintenta */ }
  }, 10000);

  // --- dashboard
  const STATE_LABEL = {
    detenido: ["Detenido", "off"], proceso_iniciado: ["Proceso iniciado", "warn"], disponible_local: ["Disponible local", "info"],
    conectado: ["Conectado", "ok"], externo: ["En ejecución (externo)", "info"], proceso_detectado: ["Proceso detectado", "info"],
    sin_proceso: ["Sin proceso", "off"], en_ejecucion: ["En ejecución", "ok"],
  };
  const badge = (state) => { const [t, c] = STATE_LABEL[state] || [state, "off"]; return el("span", { class: `badge ${c}` }, t); };
  const level = (label, ok, unknown) => el("span", { class: "badge " + (unknown ? "off" : ok ? "ok" : "err") }, `${label}: ${unknown ? "s/d" : ok ? "sí" : "no"}`);

  function card(title, state, rows, extra) {
    return el("div", { class: "card" }, el("h3", {}, title, state ? badge(state) : null),
      extra || null, el("dl", { class: "kv" }, rows.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v ?? "—")])));
  }

  function renderDashboard() {
    const s = status; if (!s) return;
    $("mgr-dot").className = "dot ok";
    $("mgr-version").textContent = `Activo · v${s.manager.version}`;
    $("foot-version").textContent = `Control Center v${s.manager.version}`;
    const c = s.chatgpt, cl = s.claude;
    const conn = s.connector || {};
    $("connector-chip").textContent = conn.name || "";
    $("connector-chip").classList.toggle("hidden", !conn.name);
    const enabled = (client) => Object.values((cfg && cfg.config.profiles[client].capabilities) || {}).filter(Boolean).length;
    $("hero").replaceChildren(
      el("div", { class: "hero-mark" }, el("img", { src: "/brand/emblem.png", alt: "", width: 40, height: 40 })),
      el("div", {}, el("div", { class: "hero-eyebrow" }, "Conector MCP activo"), el("h2", {}, conn.name || "—"),
        el("p", {}, `${conn.description || ""} · server.py ${s.server_version || "?"}`)),
      el("div", { class: "hero-stats" },
        el("div", { class: "stat" }, el("b", {}, String((s.connectors || []).length)), el("span", {}, "conectores")),
        el("div", { class: "stat" }, el("b", {}, String(enabled("chatgpt"))), el("span", {}, "capacidades ChatGPT")),
        el("div", { class: "stat" }, el("b", {}, String(enabled("claude"))), el("span", {}, "capacidades Claude"))));
    const task = s.manager.autostart_task || {};
    const cards = $("cards"); cards.replaceChildren(
      card("Administrador local", s.manager.state, [["Puerto", `127.0.0.1:${s.manager.port}`], ["Inició", fmt(s.manager.started_at)],
        ["Tarea de inicio", task.registered ? `registrada (${task.state || "?"})` : task.registered === false ? "no registrada" : "s/d"]]),
      card("MCP ChatGPT (túnel)", c.state, [["PID túnel", c.pid], ["PID servidor", (c.server_pids || []).join(", ") || null],
        ["Gestionado por panel", c.process ? (c.managed ? "sí" : "no (iniciado fuera)") : "—"], ["Último arranque", fmt(c.last_start)],
        ["Último error", c.last_error ? `${fmt(c.last_error.at)} · ${c.last_error.message}` : null],
        ["Inicio automático", c.autostart ? "sí" : "no"]],
        el("div", { class: "levels" }, level("Proceso", c.process), level("Local", c.local, !c.managed && c.process),
          level("Conectado", c.connected, !c.managed && c.process))),
      card("MCP Claude", cl.state, [["PID", (cl.pids || []).join(", ") || null], ["Inició", cl.started && cl.started.length ? fmt(cl.started[0]) : null],
        ["Nota", cl.note]]),
      card("Versión y pruebas locales", null, [["server.py", s.server_version],
        ["Prueba ChatGPT", lastProbe.chatgpt ? (lastProbe.chatgpt.ok ? `ok · ${lastProbe.chatgpt.tools} herramientas` : lastProbe.chatgpt.error) : "sin ejecutar"],
        ["Prueba Claude", lastProbe.claude ? (lastProbe.claude.ok ? `ok · ${lastProbe.claude.tools} herramientas` : lastProbe.claude.error) : "sin ejecutar"]]),
    );
  }

  async function runCheck(kind) {
    const out = $("check-output"); out.classList.remove("hidden"); out.textContent = "Ejecutando…";
    try {
      let r;
      if (kind === "check-azure") r = await api("POST", "/api/check/azure", { client: "chatgpt" });
      else { const client = kind.split("-")[1]; r = await api("POST", `/api/probe/${client}`); lastProbe[client] = r; renderCaps(); renderDashboard(); }
      out.textContent = JSON.stringify(r, null, 2);
    } catch (e) { out.textContent = e.message; }
  }
  document.querySelectorAll("[data-action]").forEach((b) => b.addEventListener("click", () => runCheck(b.dataset.action)));

  // --- capacidades
  function currentValue(client, key, item) {
    return key in pending[client] ? pending[client][key] : item[client].configured;
  }
  function hasPending() { return Object.keys(pending.chatgpt).length + Object.keys(pending.claude).length > 0; }

  function effectiveCell(client, item) {
    const parts = [];
    if (client === "chatgpt") {
      if (item.chatgpt.running !== null) parts.push(el("span", { class: "badge " + (item.chatgpt.running ? "ok" : "off") }, item.chatgpt.running ? "en ejecución" : "no en ejecución"));
    } else {
      parts.push(el("span", { class: "badge " + (item.claude.in_mcp_json ? "ok" : "off") }, item.claude.in_mcp_json ? "en .mcp.json" : "no en .mcp.json"));
    }
    const probe = lastProbe[client];
    if (probe && probe.ok) parts.push(el("span", { class: "badge " + (probe.effective[item.key] ? "ok" : "off") }, probe.effective[item.key] ? "efectiva (prueba)" : "no efectiva (prueba)"));
    if (currentValue(client, item.key, item) && !item[client].confirmed) parts.push(el("span", { class: "badge warn" }, "sin confirmar"));
    return parts;
  }

  function renderCaps() {
    if (!caps) return;
    $("cap-note").textContent = caps.note + " Para Claude, el cambio se escribe en .mcp.json y aplica en la próxima sesión.";
    const body = $("cap-body"); body.replaceChildren();
    for (const item of caps.items) {
      const cells = ["chatgpt", "claude"].map((client) => {
        const checked = currentValue(client, item.key, item);
        const changed = item.key in pending[client];
        const input = el("input", { type: "checkbox", role: "switch", "aria-label": `${item.label} en ${client}`, checked,
          onchange: (ev) => {
            if (ev.target.checked === item[client].configured) delete pending[client][item.key];
            else pending[client][item.key] = ev.target.checked;
            renderCaps();
          } });
        return el("td", { class: changed ? "changed" : null },
          el("label", { class: "switch" }, input, el("span", { class: "small" }, checked ? "configurada" : "deshabilitada")),
          el("div", { class: "levels" }, effectiveCell(client, item)));
      });
      const req = [];
      if (item.write) req.push(el("span", { class: "badge warn" }, "escritura"));
      if (item.approval) req.push(el("span", { class: "badge info" }, "aprobación local"));
      req.push(el("span", { class: "badge off" }, "requiere reinicio"));
      body.append(el("tr", {},
        el("td", {}, el("strong", {}, item.label), el("div", { class: "muted small" }, item.description),
          el("div", { class: "muted small" }, `Opción: -${item.switch}`)),
        cells[0], cells[1],
        el("td", {}, el("div", { class: "levels" }, req),
          el("div", { class: "muted small" }, [(item.scopes || []).join(", "), (item.credentials || []).join(", ")].filter(Boolean).join(" · ") || "—"))));
    }
    $("pending-badge").classList.toggle("hidden", !hasPending());
  }

  function profilesPayload() {
    const out = {};
    for (const client of ["chatgpt", "claude"]) {
      const capsMap = {};
      for (const item of caps.items) capsMap[item.key] = currentValue(client, item.key, item);
      out[client] = { capabilities: capsMap };
    }
    return out;
  }

  $("cap-reset").addEventListener("click", () => { pending = { chatgpt: {}, claude: {} }; renderCaps(); });
  $("cap-apply").addEventListener("click", () => reviewAndApply({ profiles: profilesPayload() }));

  async function reviewAndApply(change) {
    let info;
    try { info = await api("POST", "/api/config/validate", change); } catch (e) { toast(e.message, true); return; }
    const body = [];
    const phraseInputs = { chatgpt: {}, claude: {} };
    for (const client of ["chatgpt", "claude"]) {
      const d = info.diff[client], chk = info.checks[client];
      const name = client === "chatgpt" ? "ChatGPT" : "Claude";
      const items = [];
      if (d.added.length) items.push(el("li", {}, `Habilitar: ${d.added.join(", ")}`));
      if (d.removed.length) items.push(el("li", {}, `Deshabilitar: ${d.removed.join(", ")}`));
      chk.errors.forEach((e) => items.push(el("li", { class: "error" }, e)));
      chk.warnings.forEach((w) => items.push(el("li", { class: "muted" }, w)));
      if (chk.credentials_missing.length) items.push(el("li", { class: "error" }, `Faltan credenciales: ${chk.credentials_missing.join(", ")}`));
      items.push(el("li", { class: "muted" }, `Alcances del PAT: ${chk.scopes.join(", ")}`));
      body.push(el("h4", {}, name + (d.restart ? " — requiere reinicio" : "")), el("ul", {}, items));
      for (const [key, phrase] of Object.entries(info.phrases[client])) {
        const input = el("input", { type: "text", autocomplete: "off", placeholder: phrase, "aria-label": `Frase para ${key}` });
        phraseInputs[client][key] = input;
        body.push(el("label", { class: "phrase" }, el("span", {}, `${name} · ${key}: escriba `, el("code", {}, phrase)), input));
      }
    }
    const running = status && status.chatgpt.managed;
    let restartBox = null;
    if (info.diff.chatgpt.restart && running) {
      restartBox = el("input", { type: "checkbox" });
      body.push(el("label", { class: "check" }, restartBox, " Entiendo que se reinicia el túnel de ChatGPT (se cortan conversaciones y se pierden aprobaciones pendientes)."));
    } else if (info.diff.chatgpt.restart) {
      body.push(el("p", { class: "muted" }, "ChatGPT no está gestionado por el panel en este momento: el cambio se usará en el próximo arranque."));
    }
    if (info.diff.port_changed) body.push(el("p", { class: "muted" }, "El puerto nuevo se usa al reiniciar el Control Center."));
    body.push(el("p", { class: "muted" }, "Antes de guardar se crea una copia de la configuración anterior; si el reinicio falla, se restaura."));
    const ok = await modal("Revisar cambios", body);
    if (!ok) return;
    const phrases = { chatgpt: {}, claude: {} };
    for (const client of ["chatgpt", "claude"]) for (const [k, inp] of Object.entries(phraseInputs[client])) phrases[client][k] = inp.value.trim();
    try {
      const r = await api("POST", "/api/config/apply", { ...change, phrases, confirm_restart: restartBox ? restartBox.checked : false });
      pending = { chatgpt: {}, claude: {} };
      if (r.rolled_back) toast(`El reinicio falló; se restauró la configuración anterior (${r.rolled_back.restored_from}).`, true);
      else toast(r.restarted ? "Configuración aplicada y ChatGPT reiniciado." : "Configuración guardada.");
      await refreshAll();
    } catch (e) {
      const extra = e.data && (e.data.missing ? " Frases incorrectas o vacías." : e.data.errors ? " " + e.data.errors.join(" ") : "");
      toast(e.message + (extra || ""), true);
    }
  }

  function modal(title, bodyNodes) {
    return new Promise((resolve) => {
      $("modal-title").textContent = title;
      $("modal-body").replaceChildren(...bodyNodes);
      const dlg = $("modal");
      dlg.onclose = () => resolve(dlg.returnValue === "ok");
      dlg.showModal();
    });
  }

  // --- procesos
  function renderProcesses() {
    if (!status) return;
    const c = status.chatgpt;
    const busy = Boolean(c.busy);
    const box = $("proc-chatgpt");
    box.replaceChildren(
      el("div", { class: "row between" }, el("h3", {}, "ChatGPT (tunnel-client)"), badge(c.state)),
      el("dl", { class: "kv" }, [["PID", c.pid], ["Servidor", (c.server_pids || []).join(", ") || "—"], ["Capacidades en ejecución", (c.capabilities || []).join(", ") || "—"],
        ["Configuradas", (c.configured || []).join(", ")], ["Operación", c.busy || "—"]].flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v ?? "—")])),
      c.process && !c.managed ? el("p", { class: "muted" }, "Este túnel lo inició otro proceso (por ejemplo start-mcp.ps1). El panel no lo detiene: ciérrelo desde su ventana y luego inícielo aquí.") : null,
      el("div", { class: "row wrap" },
        el("button", { class: "primary", disabled: busy || c.process, onclick: () => proc("start") }, "Iniciar"),
        el("button", { disabled: busy || !c.managed, onclick: () => proc("restart") }, "Reiniciar"),
        el("button", { class: "danger", disabled: busy || !c.managed, onclick: () => proc("stop") }, "Detener")),
    );
    const cl = status.claude;
    $("proc-claude").replaceChildren(
      el("div", { class: "row between" }, el("h3", {}, "Claude (claude_launcher.py)"), badge(cl.state)),
      el("dl", { class: "kv" }, [["PID", (cl.pids || []).join(", ") || "—"], ["Capacidades en .mcp.json", (cl.configured_capabilities || []).join(", ") || "—"]]
        .flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])),
      el("p", { class: "muted" }, cl.note + " Para reiniciarlo, abra una nueva sesión de Claude Code en la carpeta del proyecto."),
    );
  }

  async function proc(action) {
    const msgs = { stop: "Se detendrá el túnel de ChatGPT: se cortan las conversaciones en curso.",
      restart: "Se reiniciará el túnel de ChatGPT: se cortan conversaciones y se pierden aprobaciones pendientes." };
    if (msgs[action] && !(await modal(action === "stop" ? "Detener ChatGPT" : "Reiniciar ChatGPT", [el("p", {}, msgs[action])]))) return;
    toast(action === "start" ? "Validando credenciales e iniciando (puede tardar)…" : "Procesando…");
    try {
      await api("POST", `/api/process/chatgpt/${action}`, { confirm: true });
      toast("Listo.");
    } catch (e) { toast(e.message, true); }
    await refreshAll();
  }

  // --- logs
  async function loadLogs() {
    const source = $("log-source").value, lv = $("log-level").value;
    try {
      const data = await api("GET", `/api/logs?source=${encodeURIComponent(source)}&limit=300`);
      const rows = data.items.filter((r) => !lv || (lv === "error" ? r.error : ["warn", "warning", "error", "fatal", "critical"].includes(r.level)));
      $("log-body").replaceChildren(...(rows.length ? rows.map((r) => el("tr", { class: r.error ? "err" : null },
        el("td", {}, fmt(r.ts)), el("td", {}, r.level), el("td", {}, r.component), el("td", {}, r.message))) :
        [el("tr", {}, el("td", { colspan: 4, class: "muted" }, "Sin registros."))]));
    } catch (e) { toast(e.message, true); }
  }
  $("log-refresh").addEventListener("click", loadLogs);
  $("log-source").addEventListener("change", loadLogs);
  $("log-level").addEventListener("change", loadLogs);
  $("log-auto").addEventListener("change", (ev) => { clearInterval(logTimer); if (ev.target.checked) logTimer = setInterval(loadLogs, 10000); });

  // --- credenciales
  function renderCredentials(items) {
    if (!items) return;
    $("cred-body").replaceChildren(...items.map((c) => el("tr", {},
      el("td", {}, el("strong", {}, c.name), el("div", { class: "muted small" }, c.label)),
      el("td", {}, c.clients.join(", ")),
      el("td", {}, el("span", { class: "badge " + (c.present ? "ok" : "off") }, c.present ? "guardada" : "falta")),
      el("td", {}, fmt(c.updated)),
      el("td", {}, c.present ? el("button", { class: "danger", onclick: () => delCred(c.name) }, "Eliminar") : null))));
    const sel = $("cred-name");
    if (!sel.options.length) items.forEach((c) => sel.append(el("option", { value: c.name }, `${c.name} — ${c.label}`)));
  }
  $("cred-show").addEventListener("change", (ev) => { $("cred-value").type = ev.target.checked ? "text" : "password"; });
  $("cred-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const name = $("cred-name").value, value = $("cred-value").value;
    if (!value.trim()) { toast("Ingrese un valor.", true); return; }
    try {
      const r = await api("POST", "/api/credentials", { name, value });
      $("cred-value").value = ""; $("cred-show").checked = false; $("cred-value").type = "password";
      renderCredentials(r.items); toast(`${name} guardada. Reinicie el proceso que la use para aplicarla.`);
    } catch (e) { toast(e.message, true); }
  });
  async function delCred(name) {
    if (!(await modal("Eliminar credencial", [el("p", {}, `Se eliminará ${name} del Administrador de credenciales. Los procesos en ejecución no se ven afectados hasta reiniciarse.`)]))) return;
    try { const r = await api("DELETE", `/api/credentials/${encodeURIComponent(name)}`); renderCredentials(r.items); toast(`${name} eliminada.`); }
    catch (e) { toast(e.message, true); }
  }

  // --- bases de datos (perfiles sin secretos; la contraseña solo se envía, nunca se recibe)
  let dbView = null;
  let dbEditing = null;
  const ENV_CLASS = { DEV: "info", CERT: "warn", PROD: "err" };
  const TIER_LABEL = { metadata: "metadatos", named_queries: "registradas", structured_query: "estructurada" };
  const splitList = (v) => v.split(/[,\n]/).map((s) => s.trim()).filter(Boolean);

  async function loadDatabases() {
    try { dbView = await api("GET", "/api/databases"); renderDatabases(); } catch (e) { toast(e.message, true); }
  }

  function renderDatabases() {
    const v = dbView; if (!v) return;
    $("db-status").textContent = (v.error ? `Archivo de perfiles inválido: ${v.error} ` : "") +
      `Driver: ${v.driver || "no disponible (instale ODBC Driver 17/18 for SQL Server)"}. Archivo: ${v.path}`;
    $("db-status").className = v.error ? "err" : "muted";
    const rows = v.profiles.map((p) => {
      const pw = p.password;
      const pwBadge = !pw.required ? el("span", { class: "badge off" }, "integrada") :
        el("span", { class: "badge " + (pw.present ? "ok" : "warn") }, pw.present ? "guardada" : "falta");
      const server = p.host + (p.instance ? `\\${p.instance}` : "") + (p.port ? `,${p.port}` : "");
      return el("tr", {},
        el("td", {}, el("strong", {}, p.name), el("div", { class: "muted small" }, p.id + (v.default_profile === p.id ? " · predeterminado" : ""))),
        el("td", {}, el("span", { class: `badge ${ENV_CLASS[p.environment]}` }, p.environment)),
        el("td", {}, server, p.tls.host_name_in_certificate ? el("div", { class: "muted small" }, `certificado: ${p.tls.host_name_in_certificate}`) : null,
          p.tls_exception_state !== "none" ? el("div", {}, el("span", { class: "badge " + (p.tls_exception_state === "active" ? "warn" : "off") },
            p.tls_exception_state === "active" ? `excepción TLS ${p.tls.exception.mode} hasta ${p.tls.exception.expires_at}` : `excepción TLS vencida (${p.tls.exception.expires_at}): estricto`)) : null),
        el("td", {}, p.databases.join(", ")),
        el("td", {}, p.tiers.map((t) => TIER_LABEL[t]).join(", ")),
        el("td", {}, pwBadge),
        el("td", {}, el("span", { class: "badge " + (p.enabled ? "ok" : "off") }, p.enabled ? "habilitado" : "deshabilitado")),
        el("td", {}, el("div", { class: "row wrap" },
          el("button", { onclick: () => editProfile(p) }, "Editar"),
          pw.required ? el("button", { onclick: () => setDbPassword(p) }, "Contraseña") : null,
          el("button", { onclick: () => testProfile(p) }, "Probar"),
          el("button", { onclick: () => tlsException(p) }, p.tls.exception ? "Excepción TLS" : "TLS"),
          v.default_profile !== p.id ? el("button", { onclick: () => dbPost("/api/databases/default", { id: p.id }, "Perfil predeterminado actualizado.") }, "Predeterminado") : null,
          el("button", { class: "danger", onclick: () => deleteProfile(p) }, "Eliminar"))));
    });
    $("db-body").replaceChildren(...(rows.length ? rows : [el("tr", {}, el("td", { colspan: 8, class: "muted" }, "Sin perfiles."))]));
    const box = $("db-limits");
    if (!box.children.length) {
      Object.entries(v.options.limits).forEach(([k, l]) => box.append(el("label", {}, k.replace(/_/g, " "),
        el("input", { type: "number", id: `db-limit-${k}`, min: l.min, max: l.max, value: l.default }))));
    }
  }

  async function dbPost(path, body, okMsg, method = "POST") {
    try { dbView = await api(method, path, body); renderDatabases(); if (okMsg) toast(okMsg); return true; }
    catch (e) { toast(e.message, true); return false; }
  }

  function editProfile(p) {
    dbEditing = p ? p.id : null;
    const d = p || { id: "", name: "", environment: "DEV", engine: "sqlserver", host: "", port: null, instance: null, databases: [], schemas: ["dbo"],
      authentication: "sql_login", user: "", tls: { host_name_in_certificate: null }, enabled: false, tiers: ["metadata"], objects: [],
      blocked_columns: [], named_queries: [], limits: {}, description: "" };
    $("db-editor-title").textContent = p ? `Editar perfil ${p.id}` : "Nuevo perfil";
    $("db-id").value = d.id; $("db-name").value = d.name; $("db-env").value = d.environment; $("db-engine").value = d.engine;
    $("db-host").value = d.host; $("db-port").value = d.port || ""; $("db-instance").value = d.instance || "";
    $("db-hnic").value = d.tls.host_name_in_certificate || ""; $("db-databases").value = d.databases.join(", ");
    $("db-schemas").value = d.schemas.join(", "); $("db-auth").value = d.authentication; $("db-user").value = d.user || "";
    ["named_queries", "structured_query"].forEach((t) => { $(`db-tier-${t}`).checked = d.tiers.includes(t); });
    $("db-objects").value = d.objects.join("\n"); $("db-blocked").value = d.blocked_columns.join(", ");
    $("db-named").value = JSON.stringify(d.named_queries, null, 2); $("db-desc").value = d.description || "";
    $("db-enabled").checked = d.enabled;
    Object.entries(dbView.options.limits).forEach(([k, l]) => { $(`db-limit-${k}`).value = (d.limits || {})[k] ?? l.default; });
    $("db-editor").classList.remove("hidden");
    $("db-id").focus();
  }
  $("db-new").addEventListener("click", () => editProfile(null));
  $("db-cancel").addEventListener("click", () => { $("db-editor").classList.add("hidden"); dbEditing = null; });

  $("db-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    let named;
    try { named = JSON.parse($("db-named").value || "[]"); } catch (_) { toast("Consultas registradas: JSON inválido.", true); return; }
    const limits = {};
    Object.keys(dbView.options.limits).forEach((k) => { limits[k] = Number($(`db-limit-${k}`).value); });
    const auth = $("db-auth").value;
    const profile = {
      id: $("db-id").value.trim(), name: $("db-name").value.trim(), environment: $("db-env").value, engine: $("db-engine").value,
      host: $("db-host").value.trim(), port: $("db-port").value ? Number($("db-port").value) : null, instance: $("db-instance").value.trim() || null,
      databases: splitList($("db-databases").value), schemas: splitList($("db-schemas").value), authentication: auth,
      user: auth === "sql_login" ? $("db-user").value.trim() : null, tls: { host_name_in_certificate: $("db-hnic").value.trim() || null },
      enabled: $("db-enabled").checked,
      tiers: ["metadata", ...["named_queries", "structured_query"].filter((t) => $(`db-tier-${t}`).checked)],
      objects: splitList($("db-objects").value), blocked_columns: splitList($("db-blocked").value), named_queries: named,
      limits, description: $("db-desc").value.trim(),
    };
    const body = { profile, original_id: dbEditing };
    const wasProdEnabled = dbEditing && dbView.profiles.some((p) => p.id === dbEditing && p.enabled && p.environment === "PROD");
    if (profile.environment === "PROD" && profile.enabled && !wasProdEnabled) {
      const input = el("input", { type: "text", autocomplete: "off", "aria-label": "Frase de confirmación" });
      const ok = await modal("Habilitar perfil PROD", [el("p", {}, "El perfil quedará visible para ChatGPT y Claude con nivel de solo metadatos. Para confirmar escriba:"),
        el("p", {}, el("strong", {}, dbView.options.prod_phrase)), input]);
      if (!ok) return;
      body.confirm = input.value.trim();
    }
    if (await dbPost("/api/databases/profile", body, "Perfil guardado. Las herramientas db_* lo verán en la próxima llamada.")) {
      $("db-editor").classList.add("hidden"); dbEditing = null;
    }
  });

  async function setDbPassword(p) {
    const input = el("input", { type: "password", autocomplete: "new-password", "aria-label": "Contraseña" });
    const ok = await modal(`Contraseña de ${p.id}`, [el("p", {}, `Login SQL: ${p.user}. Se guarda en el Administrador de credenciales de Windows; no se vuelve a mostrar.`), input]);
    const value = input.value; input.value = "";
    if (!ok) return;
    if (!value) { toast("Ingrese la contraseña.", true); return; }
    await dbPost("/api/databases/password", { id: p.id, value }, "Contraseña guardada.");
  }

  async function testProfile(p) {
    const extra = p.environment === "PROD" ? " Es un servidor de PRODUCCIÓN." : "";
    if (!(await modal(`Probar ${p.id}`, [el("p", {}, `Se abrirá una conexión real a ${p.host} (${p.environment}) para validar login, TLS y privilegios. No se leen datos.${extra}`)]))) return;
    const out = $("db-test-output");
    out.classList.remove("hidden"); out.textContent = "Probando conexión…";
    try {
      const r = await api("POST", "/api/databases/test", { id: p.id });
      out.textContent = r.ok
        ? `Correcta. Versión ${r.product_version || "s/d"} · base ${r.database || "s/d"} · mínimo privilegio: ${r.least_privilege ? "sí" : "NO"} · driver ${r.driver || "s/d"}\n${(r.warnings || []).join("\n")}`
        : `Falló [${r.error_kind}]: ${r.error}`;
      out.className = "output" + (r.ok ? "" : " err");
    } catch (e) { out.textContent = e.message; out.className = "output err"; }
  }

  async function tlsException(p) {
    const rules = dbView.options.tls_exception_rules;
    if (p.tls.exception) {
      const e = p.tls.exception;
      const ok = await modal(`Excepción TLS de ${p.id}`, [
        el("p", {}, `Modo ${e.mode}, ${p.tls_exception_state === "active" ? "vigente" : "vencida"} (vence ${e.expires_at}).`),
        el("p", { class: "muted" }, `Autorización ${e.approval_reference} · ${e.approved_by_role} · aprobada ${e.approved_at}.`),
        el("p", {}, "¿Retirar la excepción? El perfil vuelve a validación estricta en la siguiente llamada.")]);
      if (ok) await dbPost(`/api/databases/tls-exception/${encodeURIComponent(p.id)}`, {}, "Excepción TLS retirada.", "DELETE");
      return;
    }
    const today = new Date().toISOString().slice(0, 10);
    const allowed = Object.entries(rules).filter(([, r]) => r.environments.includes(p.environment));
    if (!allowed.length) { toast(`${p.environment} no admite excepciones TLS.`, true); return; }
    const mode = el("select", { "aria-label": "Modo" }, allowed.map(([m, r]) => el("option", { value: m }, `${m} (máx. ${r.max_days} días)`)));
    const field = (label, attrs) => { const i = el("input", attrs); return [i, el("label", { class: "stack" }, label, i)]; };
    const [reason, reasonL] = field("Motivo (20 a 500 caracteres)", { maxlength: 500 });
    const [ref, refL] = field("Referencia de autorización", { maxlength: 80 });
    const [role, roleL] = field("Rol que autoriza", { maxlength: 80, value: "Seguridad de la Información" });
    const [appr, apprL] = field("Aprobada el", { type: "date", value: today });
    const [exp, expL] = field("Vence el", { type: "date" });
    const [sha, shaL] = field("SHA-256 del certificado (solo pinned)", { maxlength: 64, spellcheck: "false" });
    const file = el("input", { type: "file", accept: ".cer,.der", "aria-label": "Certificado DER" });
    const [phrase, phraseL] = field(`Escriba ${dbView.options.tls_phrase_prefix}${p.id}`, { autocomplete: "off" });
    const ok = await modal(`Excepción TLS para ${p.id}`, [
      el("p", { class: "err" }, "trust_server_certificate cifra pero NO verifica la identidad del servidor. Úsela solo con autorización vigente."),
      el("label", { class: "stack" }, "Modo", mode), reasonL, refL, roleL, apprL, expL, shaL,
      el("label", { class: "stack" }, "Certificado .cer (solo pinned)", file), phraseL]);
    if (!ok) return;
    const exception = { mode: mode.value, reason: reason.value.trim(), approval_reference: ref.value.trim(),
      approved_by_role: role.value.trim(), approved_at: appr.value, expires_at: exp.value };
    const body = { id: p.id, exception, confirm: phrase.value.trim() };
    if (mode.value === "pinned") {
      exception.pinned_sha256 = sha.value.trim().toLowerCase();
      if (!file.files.length) { toast("Seleccione el certificado .cer.", true); return; }
      const bytes = new Uint8Array(await file.files[0].arrayBuffer());
      body.certificate_b64 = btoa(String.fromCharCode(...bytes));
    }
    await dbPost("/api/databases/tls-exception", body, "Excepción TLS activada.");
  }

  async function deleteProfile(p) {
    if (!(await modal("Eliminar perfil", [el("p", {}, `Se eliminará el perfil ${p.id} y su contraseña guardada. Queda copia del archivo de perfiles anterior.`)]))) return;
    await dbPost(`/api/databases/profile/${encodeURIComponent(p.id)}`, {}, "Perfil eliminado.", "DELETE");
  }

  // --- configuración
  function renderSettings() {
    if (!cfg) return;
    const c = cfg.config;
    $("set-port").value = c.port; $("set-level").value = c.log_level; $("set-logkb").value = c.log_max_kb;
    $("set-auto-chatgpt").checked = c.autostart.chatgpt; $("set-retries").value = c.autostart.retries; $("set-retry-sec").value = c.autostart.retry_seconds;
    const task = status && status.manager.autostart_task || {};
    $("task-status").textContent = task.registered ? `Tarea «${cfg.task_name}» registrada (${task.state || "estado desconocido"}).` : `Tarea «${cfg.task_name}» no registrada.`;
    $("task-commands").textContent = [
      "# Vista previa (no registra nada):",
      ".\\scripts\\install-autostart.ps1",
      "# Registrar, tras revisar la vista previa:",
      ".\\scripts\\install-autostart.ps1 -Register",
      "# Desactivar / quitar:",
      ".\\scripts\\uninstall-autostart.ps1 -Disable",
      ".\\scripts\\uninstall-autostart.ps1",
    ].join("\n");
    $("tunnel-info").textContent = `${c.tunnel.path} · perfil ${c.tunnel.profile} (solo lectura en el panel). Estado en ${cfg.state_dir}`;
  }
  $("settings-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    reviewAndApply({
      port: Number($("set-port").value), log_level: $("set-level").value, log_max_kb: Number($("set-logkb").value),
      autostart: { chatgpt: $("set-auto-chatgpt").checked, retries: Number($("set-retries").value), retry_seconds: Number($("set-retry-sec").value) },
    });
  });

  boot().catch((e) => toast(e.message, true));
})();
