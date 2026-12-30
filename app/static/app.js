"use strict";

const $ = (id) => document.getElementById(id);

// Mirrors the server-side sentinel: means "the stored key is unchanged".
const SECRET_PLACEHOLDER = "__unchanged__";

let history = [];       // {role, content} pairs sent back to the server each turn
let controller = null;  // AbortController for the in-flight chat request
let me = null;          // {username, role} once signed in

const isAdmin = () => me?.role === "admin";

// ------------------------------------------------------------------ session

/**
 * fetch() wrapper that funnels an expired or revoked session back to the login
 * screen. Any 401 means the cookie is no longer good, whatever we were asking for.
 */
async function api(path, opts) {
  const res = await fetch(path, opts);
  if (res.status === 401 && me) {
    me = null;
    showLogin("Your session ended. Sign in again.");
  }
  return res;
}

async function errorText(res, fallback) {
  try {
    const body = await res.json();
    if (body.detail) return body.detail;
  } catch { /* non-JSON error body */ }
  return fallback || `HTTP ${res.status}`;
}

function showLogin(message) {
  $("login-view").classList.remove("hidden");
  $("app-view").classList.add("hidden");
  $("drawer").classList.add("hidden");
  $("overlay").classList.add("hidden");
  $("login-error").textContent = message || "";
  $("login-password").value = "";
  $("login-username").focus();
}

function showApp() {
  $("login-view").classList.add("hidden");
  $("app-view").classList.remove("hidden");
  const badge = isAdmin() ? "admin" : "viewer";
  $("whoami").textContent = `${me.username} · ${badge}`;
  $("whoami").title = isAdmin()
    ? "Full access, including settings and users"
    : "Read-only: you can chat, but not change settings";
  $("account-hint").textContent = me.anonymous
    ? "Anonymous mode — no account is configured, so there is no password to change."
    : `Signed in as ${me.username}.`;
  $("input").focus();
}

async function bootstrap() {
  try {
    const res = await fetch("/api/me");
    if (!res.ok) { showLogin(); return; }
    me = await res.json();
  } catch (err) {
    showLogin(`Cannot reach the server: ${err.message}`);
    return;
  }
  showApp();
  loadSettings();
}

async function doLogin(event) {
  event.preventDefault();
  const btn = $("login-btn");
  btn.disabled = true;
  $("login-error").textContent = "";
  try {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: $("login-username").value.trim(),
        password: $("login-password").value,
      }),
    });
    if (!res.ok) {
      $("login-error").textContent = await errorText(res, "Sign-in failed.");
      return;
    }
    me = await res.json();
    // Clear any transcript left over from a previous user on this browser.
    clearTranscript();
    showApp();
    loadSettings();
  } catch (err) {
    $("login-error").textContent = err.message;
  } finally {
    btn.disabled = false;
    $("login-password").value = "";
  }
}

async function doLogout() {
  try { await fetch("/api/logout", { method: "POST" }); } catch { /* sign out anyway */ }
  me = null;
  clearTranscript();
  showLogin("Signed out.");
}

// ------------------------------------------------------------------ transcript

function hideEmptyState() {
  $("empty-state")?.classList.add("hidden");
}

function clearTranscript() {
  history = [];
  $("transcript").innerHTML = "";
  const empty = document.createElement("div");
  empty.className = "empty";
  empty.id = "empty-state";
  empty.innerHTML = "<p>No messages yet.</p>";
  $("transcript").appendChild(empty);
}

function scrollDown() {
  const t = $("transcript");
  t.scrollTop = t.scrollHeight;
}

function addMessage(role, text) {
  hideEmptyState();
  const el = document.createElement("div");
  el.className = `msg ${role}`;
  el.textContent = text;
  $("transcript").appendChild(el);
  scrollDown();
  return el;
}

function addNotice(text, kind) {
  hideEmptyState();
  const el = document.createElement("div");
  el.className = `notice ${kind || ""}`;
  el.textContent = text;
  $("transcript").appendChild(el);
  scrollDown();
}

function addToolCard(name, args) {
  hideEmptyState();
  const el = document.createElement("details");
  el.className = "tool";
  const summary = document.createElement("summary");
  summary.innerHTML = `called <strong></strong><span class="badge"></span>`;
  summary.querySelector("strong").textContent = name;
  el.appendChild(summary);

  const pre = document.createElement("pre");
  pre.textContent = `arguments:\n${JSON.stringify(args, null, 2)}`;
  el.appendChild(pre);

  $("transcript").appendChild(el);
  scrollDown();
  return el;
}

function finishToolCard(card, ok, preview) {
  const badge = card.querySelector(".badge");
  badge.textContent = ok ? "ok" : "error";
  badge.className = `badge ${ok ? "ok" : "err"}`;
  const pre = card.querySelector("pre");
  pre.textContent += `\n\nresult:\n${preview}`;
  scrollDown();
}

// ------------------------------------------------------------------ chat

function setBusy(busy) {
  $("send-btn").disabled = busy;
  $("input").disabled = busy;
  $("stop-btn").classList.toggle("hidden", !busy);
}

async function sendMessage(text) {
  addMessage("user", text);
  history.push({ role: "user", content: text });

  setBusy(true);
  controller = new AbortController();

  // Created lazily so tool cards appear above the reply that follows them.
  let bubble = null;
  let streamed = "";
  const openCards = new Map();

  const ensureBubble = () => {
    if (!bubble) {
      bubble = addMessage("assistant", "");
      bubble.classList.add("streaming");
    }
    return bubble;
  };

  try {
    const res = await api("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ messages: history }),
      signal: controller.signal,
    });

    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body.detail) detail = body.detail;
      } catch { /* non-JSON error body */ }
      addNotice(detail, "error");
      return;
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      // SSE frames are separated by a blank line.
      const frames = buffer.split("\n\n");
      buffer = frames.pop();

      for (const frame of frames) {
        const line = frame.split("\n").find((l) => l.startsWith("data:"));
        if (!line) continue;

        let ev;
        try { ev = JSON.parse(line.slice(5).trim()); } catch { continue; }

        if (ev.type === "delta") {
          streamed += ev.text;
          ensureBubble().textContent = streamed;
          scrollDown();
        } else if (ev.type === "tool_call") {
          // Flush any partial text so ordering stays truthful.
          if (bubble) { bubble.classList.remove("streaming"); bubble = null; streamed = ""; }
          openCards.set(ev.name, addToolCard(ev.name, ev.arguments));
        } else if (ev.type === "tool_result") {
          const card = openCards.get(ev.name);
          if (card) { finishToolCard(card, ev.ok, ev.preview); openCards.delete(ev.name); }
        } else if (ev.type === "tools") {
          setStatus(`${ev.names.length} MCP tool${ev.names.length === 1 ? "" : "s"} available`);
        } else if (ev.type === "warning") {
          addNotice(ev.message, "warn");
        } else if (ev.type === "error") {
          addNotice(ev.message, "error");
        } else if (ev.type === "done") {
          if (ev.content) {
            ensureBubble().textContent = ev.content;
            history.push({ role: "assistant", content: ev.content });
          } else if (streamed) {
            history.push({ role: "assistant", content: streamed });
          }
        }
      }
    }
  } catch (err) {
    if (err.name === "AbortError") addNotice("Stopped.", "warn");
    else addNotice(`Request failed: ${err.message}`, "error");
  } finally {
    bubble?.classList.remove("streaming");
    setBusy(false);
    controller = null;
    $("input").focus();
  }
}

// ------------------------------------------------------------------ settings

function renderHeaderRow(container, name, value) {
  const row = $("header-template").content.firstElementChild.cloneNode(true);
  row.querySelector(".header-name").value = name || "";
  const valueInput = row.querySelector(".header-value");
  // Stored values are never sent to the browser; show a placeholder instead.
  if (value === null) {
    valueInput.placeholder = "(unchanged)";
    valueInput.dataset.stored = "true";
  } else {
    valueInput.value = value || "";
  }
  row.querySelector(".header-remove").onclick = () => row.remove();
  container.appendChild(row);
  return row;
}

function renderMCPCard(server) {
  const card = $("mcp-template").content.firstElementChild.cloneNode(true);
  card.dataset.id = server?.id || "";
  card.querySelector(".mcp-enabled").checked = server ? server.enabled : true;
  card.querySelector(".mcp-name").value = server?.name || "";
  card.querySelector(".mcp-url").value = server?.url || "";

  const headerBox = card.querySelector(".mcp-headers");
  for (const name of server?.header_names || []) renderHeaderRow(headerBox, name, null);

  card.querySelector(".mcp-add-header").onclick = () => renderHeaderRow(headerBox, "", "");
  card.querySelector(".mcp-remove").onclick = () => card.remove();
  card.querySelector(".mcp-test").onclick = () => testMCP(card);

  $("mcp-list").appendChild(card);
  return card;
}

function collectMCPCard(card) {
  const headers = {};
  let allStored = true;
  for (const row of card.querySelectorAll(".header-row")) {
    const name = row.querySelector(".header-name").value.trim();
    const valueInput = row.querySelector(".header-value");
    if (!name) continue;
    // An untouched stored value is omitted so the server keeps what it has.
    if (valueInput.dataset.stored === "true" && valueInput.value === "") continue;
    headers[name] = valueInput.value;
    allStored = false;
  }
  const server = {
    name: card.querySelector(".mcp-name").value.trim() || "mcp",
    url: card.querySelector(".mcp-url").value.trim(),
    enabled: card.querySelector(".mcp-enabled").checked,
  };
  if (card.dataset.id) server.id = card.dataset.id;
  // Omitting `headers` entirely tells the server to reuse the stored values.
  const untouched = allStored && card.querySelectorAll(".header-row").length > 0;
  if (!untouched) server.headers = headers;
  return server;
}

async function testMCP(card) {
  const out = card.querySelector(".mcp-result");
  const server = collectMCPCard(card);
  if (!server.url) {
    out.textContent = "Enter a URL first.";
    out.className = "mcp-result err";
    return;
  }
  out.textContent = "Connecting…";
  out.className = "mcp-result muted";
  try {
    const res = await api("/api/mcp/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(server),
    });
    const body = await res.json();
    if (body.ok) {
      out.textContent = `${body.tools.length} tool${body.tools.length === 1 ? "" : "s"}: ` +
        body.tools.map((t) => t.name).join(", ").slice(0, 120);
      out.className = "mcp-result ok";
    } else {
      out.textContent = body.error || body.detail || "Connection failed.";
      out.className = "mcp-result err";
    }
  } catch (err) {
    out.textContent = err.message;
    out.className = "mcp-result err";
  }
}

function setStatus(text, bad) {
  const el = $("status");
  el.textContent = text || "";
  el.className = `status${bad ? " bad" : ""}`;
}

function renderTlsHint() {
  const hint = $("tls-hint");
  if ($("verify_tls").checked) {
    hint.className = "hint";
    hint.textContent = "Turn off only for an internal gateway with a self-signed certificate.";
  } else {
    hint.className = "hint warn";
    hint.textContent =
      "Certificate checks are off: chat traffic and the API key go to whatever server " +
      "answers at this URL, including an impostor. Use for internal testing only.";
  }
}

async function loadSettings() {
  const res = await api("/api/settings");
  const s = await res.json();

  $("base_url").value = s.base_url || "";
  $("api_key").value = "";
  $("api_key").placeholder = s.api_key_set ? "(unchanged)" : "sk-…";
  $("key-hint").textContent = s.api_key_set
    ? "A key is set. Leave blank to keep it."
    : "No key set.";
  $("model").value = s.model || "";
  $("temperature").value = s.temperature;
  $("max_tokens").value = s.max_tokens;
  $("verify_tls").checked = s.verify_tls !== false;
  renderTlsHint();
  $("system_prompt").value = s.system_prompt || "";
  $("mcp_enabled").checked = s.mcp_enabled;

  $("mcp-list").innerHTML = "";
  for (const server of s.mcp_servers || []) renderMCPCard(server);

  // can_edit comes from the server, so a viewer who edits the DOM still gets a 403.
  applyEditability(s.can_edit !== false);

  if (!s.base_url || !s.model) {
    setStatus(isAdmin() ? "Not configured — open Settings" : "Not configured", true);
  } else {
    setStatus(`${s.model}${s.mcp_enabled ? " · MCP on" : ""}`);
  }
}

/**
 * Freeze the configuration sections for read-only users.
 *
 * This is presentation only: every write endpoint checks the role server-side, so
 * re-enabling these controls in devtools gains nothing.
 */
function applyEditability(canEdit) {
  $("readonly-banner").classList.toggle("hidden", canEdit);
  $("save-btn").classList.toggle("hidden", !canEdit);
  $("add-mcp").classList.toggle("hidden", !canEdit);
  for (const section of document.querySelectorAll(".config-section")) {
    for (const el of section.querySelectorAll("input, textarea, select, button")) {
      el.disabled = !canEdit;
    }
  }
  $("users-section").classList.toggle("hidden", !canEdit);
  if (canEdit) loadUsers();
}

// ------------------------------------------------------------------ users

function renderUserCard(user) {
  const card = $("user-template").content.firstElementChild.cloneNode(true);
  card.querySelector(".user-name").textContent = user.username;
  card.querySelector(".user-role").value = user.role;
  const out = card.querySelector(".user-result");
  const isSelf = user.username === me?.username;

  card.querySelector(".user-you").classList.toggle("hidden", !isSelf);
  // You cannot delete the account you are signed in as; the server refuses too.
  card.querySelector(".user-delete").disabled = isSelf;

  card.querySelector(".user-role").onchange = async (e) => {
    const role = e.target.value;
    out.textContent = "Saving…";
    out.className = "mcp-result muted user-result";
    const res = await api(`/api/users/${encodeURIComponent(user.username)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ role }),
    });
    if (!res.ok) {
      out.textContent = await errorText(res, "Failed.");
      out.className = "mcp-result err user-result";
      e.target.value = user.role;  // put the control back
      return;
    }
    const body = await res.json();
    out.textContent = body.warning || `Now ${role}. Signed out of other sessions.`;
    out.className = `mcp-result ${body.warning ? "warn" : "ok"} user-result`;
    loadUsers();
  };

  card.querySelector(".user-save-password").onclick = async () => {
    const field = card.querySelector(".user-password");
    if (!field.value) {
      out.textContent = "Enter a password first.";
      out.className = "mcp-result err user-result";
      return;
    }
    out.textContent = "Saving…";
    out.className = "mcp-result muted user-result";
    const res = await api(`/api/users/${encodeURIComponent(user.username)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: field.value }),
    });
    if (!res.ok) {
      out.textContent = await errorText(res, "Failed.");
      out.className = "mcp-result err user-result";
      return;
    }
    const body = await res.json();
    field.value = "";
    out.textContent = body.warning || "Password set. Their sessions were signed out.";
    out.className = `mcp-result ${body.warning ? "warn" : "ok"} user-result`;
  };

  card.querySelector(".user-delete").onclick = async () => {
    if (!confirm(`Delete the account "${user.username}"?`)) return;
    const res = await api(`/api/users/${encodeURIComponent(user.username)}`, {
      method: "DELETE",
    });
    if (!res.ok) {
      out.textContent = await errorText(res, "Failed.");
      out.className = "mcp-result err user-result";
      return;
    }
    loadUsers();
  };

  $("users-list").appendChild(card);
}

async function loadUsers() {
  const res = await api("/api/users");
  if (!res.ok) return;  // a viewer never gets here; 401 is handled by api()
  const body = await res.json();
  $("users-list").innerHTML = "";
  for (const user of body.users || []) renderUserCard(user);
  $("users-hint").textContent = body.accounts_persisted
    ? "Stored in the chatbot-users Secret, so changes survive a restart."
    : "Not persisted: no users Secret is configured, so changes are lost on restart.";
  $("users-hint").className = body.accounts_persisted ? "hint" : "hint warn";
}

async function createUser(event) {
  event.preventDefault();
  const status = $("add-user-status");
  status.textContent = "Creating…";
  status.className = "mcp-result muted";
  const res = await api("/api/users", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username: $("new_username").value.trim(),
      password: $("new_user_password").value,
      role: $("new_user_role").value,
    }),
  });
  if (!res.ok) {
    status.textContent = await errorText(res, "Failed.");
    status.className = "mcp-result err";
    return;
  }
  const body = await res.json();
  $("new_username").value = "";
  $("new_user_password").value = "";
  status.textContent = body.warning || "Created.";
  status.className = `mcp-result ${body.warning ? "warn" : "ok"}`;
  loadUsers();
}

async function changeOwnPassword(event) {
  event.preventDefault();
  const status = $("password-status");
  const next = $("new_password").value;
  if (next !== $("confirm_password").value) {
    status.textContent = "The new passwords do not match.";
    status.className = "mcp-result err";
    return;
  }
  status.textContent = "Saving…";
  status.className = "mcp-result muted";
  const res = await api("/api/me/password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      current_password: $("current_password").value,
      new_password: next,
    }),
  });
  if (!res.ok) {
    status.textContent = await errorText(res, "Failed.");
    status.className = "mcp-result err";
    return;
  }
  const body = await res.json();
  for (const id of ["current_password", "new_password", "confirm_password"]) {
    $(id).value = "";
  }
  status.textContent = body.warning || "Password changed.";
  status.className = `mcp-result ${body.warning ? "warn" : "ok"}`;
}

async function saveSettings() {
  const key = $("api_key").value;
  const payload = {
    base_url: $("base_url").value.trim(),
    // Blank means "keep the stored key"; the UI has no way to clear it deliberately.
    api_key: key === "" ? SECRET_PLACEHOLDER : key,
    model: $("model").value.trim(),
    system_prompt: $("system_prompt").value,
    temperature: parseFloat($("temperature").value) || 0,
    max_tokens: parseInt($("max_tokens").value, 10) || 4096,
    verify_tls: $("verify_tls").checked,
    mcp_enabled: $("mcp_enabled").checked,
    mcp_servers: Array.from($("mcp-list").children).map(collectMCPCard),
  };

  const status = $("save-status");
  status.textContent = "Saving…";
  try {
    const res = await api("/api/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      status.textContent = body.detail || `Failed (HTTP ${res.status})`;
      return;
    }
    status.textContent = "Saved.";
    await loadSettings();
    setTimeout(() => { status.textContent = ""; }, 2500);
  } catch (err) {
    status.textContent = err.message;
  }
}

// ------------------------------------------------------------------ wiring

function openDrawer(open) {
  $("drawer").classList.toggle("hidden", !open);
  $("overlay").classList.toggle("hidden", !open);
  if (open) loadSettings();
}

$("settings-btn").onclick = () => openDrawer(true);
$("close-btn").onclick = () => openDrawer(false);
$("overlay").onclick = () => openDrawer(false);
$("save-btn").onclick = saveSettings;
$("add-mcp").onclick = () => renderMCPCard(null);
$("verify_tls").onchange = renderTlsHint;
$("stop-btn").onclick = () => controller?.abort();

$("login-form").onsubmit = doLogin;
$("logout-btn").onclick = doLogout;
$("password-form").onsubmit = changeOwnPassword;
$("add-user-form").onsubmit = createUser;

$("clear-btn").onclick = clearTranscript;

$("composer").onsubmit = (e) => {
  e.preventDefault();
  const input = $("input");
  const text = input.value.trim();
  if (!text || controller) return;
  input.value = "";
  input.style.height = "auto";
  sendMessage(text);
};

const input = $("input");
input.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    $("composer").requestSubmit();
  }
});
input.addEventListener("input", () => {
  input.style.height = "auto";
  input.style.height = `${Math.min(input.scrollHeight, 180)}px`;
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") openDrawer(false);
});

bootstrap();
input.focus();
