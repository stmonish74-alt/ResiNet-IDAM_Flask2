/* ResiNet-IDAM frontend integration layer.
   Connects the existing interface to the Flask APIs. */
const pageTitles = {
  dashboard: "Security Dashboard", detection: "AI Intrusion Detection",
  datasets: "IT Dataset Explorer", identity: "Identity & Access",
  "zero-trust": "Zero-Trust Security", monitoring: "Adaptive Monitoring",
  reports: "Reports & Audit Logs"
};
let currentEvents = [];
let currentZeroTrustLogs = [];

function byId(id) { return document.getElementById(id); }
function toast(message) {
  const el = byId("toast");
  if (!el) return;
  el.textContent = message;
  el.classList.add("show");
  clearTimeout(window.toastTimeout);
  window.toastTimeout = setTimeout(() => el.classList.remove("show"), 2800);
}
function setMessage(id, message, isError = false) {
  const el = byId(id);
  if (!el) return;
  el.textContent = message;
  el.style.color = isError ? "#ff8585" : "";
}
function setBusy(buttonId, busy, busyText = "Please wait…") {
  const button = byId(buttonId);
  if (!button) return;
  if (busy) {
    button.dataset.originalText = button.textContent.trim();
    button.disabled = true;
    button.textContent = busyText;
  } else {
    button.disabled = false;
    if (button.dataset.originalText) button.textContent = button.dataset.originalText;
  }
}
async function api(url, options = {}) {
  const response = await fetch(url, options);
  const payload = await response.json().catch(() => ({}));
  if (response.status === 401) {
    window.location.href = "/login";
    throw new Error("Your administrator session has expired. Please sign in again.");
  }
  if (!response.ok) throw new Error(payload.error || payload.message || `Request failed (${response.status})`);
  return payload;
}
function navigate(page) {
  if (!pageTitles[page]) return;
  document.querySelectorAll(".page").forEach(el => el.classList.remove("active"));
  const target = byId(`page-${page}`);
  if (target) target.classList.add("active");
  document.querySelectorAll(".nav-item").forEach(el => el.classList.toggle("active", el.dataset.page === page));
  if (byId("breadcrumb-current")) byId("breadcrumb-current").textContent = pageTitles[page];
  if (byId("sidebar")) byId("sidebar").classList.remove("open");
  window.scrollTo({ top: 0, behavior: "smooth" });
  if (page === "monitoring" || page === "reports") renderEventLists();
  if (page === "monitoring") loadAlerts();
  if (page === "identity") loadIdentities();
  if (page === "zero-trust" || page === "reports") loadZeroTrustLogs();
}
document.querySelectorAll(".nav-item").forEach(button => button.addEventListener("click", () => navigate(button.dataset.page)));
document.querySelectorAll("[data-goto]").forEach(button => button.addEventListener("click", () => navigate(button.dataset.goto)));
if (byId("menu-toggle")) byId("menu-toggle").addEventListener("click", () => byId("sidebar")?.classList.toggle("open"));

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function severityClass(value) {
  const v = String(value || "").toLowerCase();
  if (v === "high") return "severity-high";
  if (v === "medium" || v === "suspicious") return "severity-medium";
  return "severity-info";
}
function eventRows(events) {
  if (!events.length) return '<tr><td colspan="5" class="empty-cell">No events available.</td></tr>';
  return events.map(e => `<tr><td>${escapeHtml(e.time)}</td><td>${escapeHtml(e.event)}</td><td><span class="severity ${severityClass(e.severity)}">${escapeHtml(e.severity)}</span></td><td>${escapeHtml(e.source)}</td><td class="action-text">${escapeHtml(e.action)}</td></tr>`).join("");
}
function renderEventLists() {
  if (byId("events-body")) byId("events-body").innerHTML = eventRows(currentEvents);
  if (byId("audit-body")) byId("audit-body").innerHTML = eventRows(currentEvents);
  if (byId("monitor-event-list")) byId("monitor-event-list").innerHTML = currentEvents.map(e =>
    `<div class="monitor-item"><span class="monitor-bullet"></span><div class="monitor-copy"><b>${escapeHtml(e.event)}</b><small>${escapeHtml(e.source)} · ${escapeHtml(e.severity)} severity</small></div><span class="monitor-time">${escapeHtml(e.time)}</span></div>`
  ).join("");
}
function drawTraffic(points = []) {
  const svg = byId("traffic-chart");
  if (!svg || !points.length) return;
  const w = 700, h = 205, max = Math.max(1, ...points.map(p => Number(p.value) || 0));
  const coords = points.map((p, i) => [i * (w / Math.max(1, points.length - 1)), h - ((Number(p.value) || 0) / max) * (h - 12) - 4]);
  const line = coords.map((p, i) => `${i ? "L" : "M"} ${p[0]} ${p[1]}`).join(" ");
  const area = `${line} L ${w} ${h} L 0 ${h} Z`;
  svg.innerHTML = `<defs><linearGradient id="areaFill" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="#36c8ee" stop-opacity=".28"/><stop offset="100%" stop-color="#36c8ee" stop-opacity="0"/></linearGradient></defs><path d="${area}" fill="url(#areaFill)"/><path d="${line}" fill="none" stroke="#42cbea" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>${coords.map(p => `<circle cx="${p[0]}" cy="${p[1]}" r="4" fill="#0e1827" stroke="#63def6" stroke-width="2"/>`).join("")}`;
}
async function loadDashboard() {
  try {
    const [health, data, eventData] = await Promise.all([api("/api/health"), api("/api/dashboard"), api("/api/events")]);
    if (byId("backend-status")) byId("backend-status").textContent = health.status === "ok" ? "Backend connected" : "Backend unavailable";
    ["network_events", "threats_detected", "access_allowed", "access_denied"].forEach((key, i) => {
      const ids = ["metric-events", "metric-threats", "metric-allowed", "metric-denied"];
      if (byId(ids[i])) byId(ids[i]).textContent = Number(data[key] || 0).toLocaleString();
    });
    currentEvents = eventData.events || [];
    drawTraffic(data.traffic || []);
    renderEventLists();
  } catch (error) {
    if (byId("backend-status")) byId("backend-status").textContent = "Backend disconnected";
    toast(`Dashboard API error: ${error.message}`);
  }
}
if (byId("refresh-dashboard")) byId("refresh-dashboard").addEventListener("click", async () => { await loadDashboard(); toast("Dashboard refreshed."); });
if (byId("current-date")) byId("current-date").textContent = new Intl.DateTimeFormat("en-IN", { day: "2-digit", month: "short", year: "numeric" }).format(new Date());

// Optional browser-only CSV preview.
if (byId("csv-file")) byId("csv-file").addEventListener("change", event => {
  const file = event.target.files[0]; if (!file) return;
  if (!file.name.toLowerCase().endsWith(".csv") || file.size > 10 * 1024 * 1024) { toast("Choose a CSV file smaller than 10 MB."); event.target.value = ""; return; }
  const reader = new FileReader();
  reader.onload = e => previewCsv(String(e.target.result || ""), file.name);
  reader.onerror = () => toast("Unable to read this file.");
  reader.readAsText(file);
});
function parseCsvLine(line) {
  const result = []; let cell = "", quoted = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"' && quoted && line[i + 1] === '"') { cell += '"'; i++; }
    else if (ch === '"') quoted = !quoted;
    else if (ch === "," && !quoted) { result.push(cell); cell = ""; }
    else cell += ch;
  }
  result.push(cell); return result;
}
function previewCsv(content, filename) {
  const lines = content.replace(/^\uFEFF/, "").split(/\r?\n/).filter(x => x.trim()).slice(0, 101);
  if (lines.length < 2) { toast("CSV needs a header and at least one data row."); return; }
  const headers = parseCsvLine(lines[0]).slice(0, 10), records = lines.slice(1, 11).map(parseCsvLine);
  byId("preview-head").innerHTML = `<tr>${headers.map(h => `<th>${escapeHtml(h)}</th>`).join("")}</tr>`;
  byId("preview-body").innerHTML = records.map(row => `<tr>${headers.map((_, i) => `<td>${escapeHtml(row[i] ?? "")}</td>`).join("")}</tr>`).join("");
  byId("dataset-summary").textContent = `${filename} · ${lines.length - 1} preview rows read · ${headers.length} columns shown`;
  byId("dataset-status").textContent = "PREVIEW LOADED";
  byId("upload-hint").textContent = `${filename} · Browser preview only · First 10 records displayed`;
  toast("Local CSV preview loaded.");
}

// One-click bundled demo data loader for first-time demonstrations.
if (byId("load-demo-data-button")) byId("load-demo-data-button").addEventListener("click", async () => {
  setBusy("load-demo-data-button", true, "Loading demo data…");
  setMessage("demo-data-status", "Copying the bundled IT sample dataset and preparing demonstration audit records…");
  try {
    const result = await api("/api/load-demo-data", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    const d = result;
    byId("server-dataset-results").hidden = false;
    byId("server-dataset-filename").textContent = `${d.filename} · Built-in demo dataset`;
    byId("server-dataset-metrics").innerHTML = [
      ["Original rows", d.total_rows], ["Columns", d.total_columns], ["Missing values", d.missing_values],
      ["Duplicate rows", d.duplicate_rows], ["Processed rows", d.processed_rows]
    ].map(([label, value]) => `<article class="metric-card"><div class="metric-top"><span>${label}</span></div><div class="metric-value">${Number(value).toLocaleString()}</div></article>`).join("");
    byId("server-dataset-columns").innerHTML = d.columns.map(c => `<span class="dataset-column">${escapeHtml(c)}</span>`).join(" ");
    const cols = d.columns.slice(0, 10);
    byId("server-preview-head").innerHTML = `<tr>${cols.map(c => `<th>${escapeHtml(c)}</th>`).join("")}</tr>`;
    byId("server-preview-body").innerHTML = (d.preview || []).map(row => `<tr>${cols.map(c => `<td>${escapeHtml(row[c])}</td>`).join("")}</tr>`).join("");
    setMessage("demo-data-status", `${result.message} ${d.seeded_audit_records} sample audit records added (existing audit records were preserved).`);
    setMessage("server-upload-status", "Built-in demo CSV is ready at datasets/processed_dataset.csv.");
    await loadDashboard();
    await loadZeroTrustLogs();
    toast("Demo data loaded successfully.");
  } catch (error) {
    setMessage("demo-data-status", error.message, true);
    toast(`Demo data error: ${error.message}`);
  } finally {
    setBusy("load-demo-data-button", false);
  }
});

// Server-side dataset upload and preprocessing.
if (byId("server-dataset-form")) byId("server-dataset-form").addEventListener("submit", async event => {
  event.preventDefault();
  const file = byId("server-dataset-file")?.files?.[0];
  if (!file) { setMessage("server-upload-status", "Select a CSV file first.", true); return; }
  const form = new FormData(); form.append("file", file);
  setBusy("server-upload-button", true, "Processing dataset…");
  setMessage("server-upload-status", "Uploading CSV to Flask and preprocessing it…");
  try {
    const result = await api("/api/upload-dataset", { method: "POST", body: form });
    const d = result.data;
    byId("server-dataset-results").hidden = false;
    byId("server-dataset-filename").textContent = d.filename;
    byId("server-dataset-metrics").innerHTML = [
      ["Original rows", d.total_rows], ["Columns", d.total_columns], ["Missing values", d.missing_values],
      ["Duplicate rows", d.duplicate_rows], ["Processed rows", d.processed_rows]
    ].map(([label, value]) => `<article class="metric-card"><div class="metric-top"><span>${label}</span></div><div class="metric-value">${Number(value).toLocaleString()}</div></article>`).join("");
    byId("server-dataset-columns").innerHTML = d.columns.map(c => `<span class="dataset-column">${escapeHtml(c)}</span>`).join(" ");
    const cols = d.columns.slice(0, 10);
    byId("server-preview-head").innerHTML = `<tr>${cols.map(c => `<th>${escapeHtml(c)}</th>`).join("")}</tr>`;
    byId("server-preview-body").innerHTML = (d.preview || []).map(row => `<tr>${cols.map(c => `<td>${escapeHtml(row[c])}</td>`).join("")}</tr>`).join("");
    setMessage("server-upload-status", `Processed ${d.processed_rows} rows successfully. The cleaned CSV is saved in datasets/processed_dataset.csv.`);
    toast("Dataset uploaded and processed.");
  } catch (error) { setMessage("server-upload-status", error.message, true); toast(error.message); }
  finally { setBusy("server-upload-button", false); }
});

// Model training and held-out evaluation.
if (byId("train-ai-model")) byId("train-ai-model").addEventListener("click", async () => {
  setBusy("train-ai-model", true, "Training model…");
  setMessage("ai-training-status", "Training Random Forest. Large datasets may take some time…");
  try {
    const r = await api("/api/train-model", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    if (byId("ai-training-badge")) { byId("ai-training-badge").textContent = "TRAINED"; byId("ai-training-badge").classList.remove("pending"); }
    setMessage("ai-training-status", `${r.message} Algorithm: ${r.algorithm}. Training: ${r.training_records.toLocaleString()} rows; test: ${r.testing_records.toLocaleString()} rows. ${r.sampling_note || ""}`);
    byId("ai-evaluation-results").hidden = false;
    byId("ai-evaluation-subtitle").textContent = `Held-out test split · ${r.testing_records.toLocaleString()} test records · ${r.classes.join(", ")}`;
    byId("ai-evaluation-metrics").innerHTML = [["Accuracy", r.accuracy], ["Precision", r.precision], ["Recall", r.recall], ["F1-score", r.f1_score]].map(([label, value]) => `<article class="metric-card"><div class="metric-top"><span>${label}</span></div><div class="metric-value">${Number(value).toFixed(2)}%</div></article>`).join("");
    const classes = r.classes;
    byId("ai-confusion-head").innerHTML = `<tr><th>ACTUAL / PREDICTED</th>${classes.map(c => `<th>${escapeHtml(c)}</th>`).join("")}</tr>`;
    byId("ai-confusion-body").innerHTML = r.confusion_matrix.map((row, i) => `<tr><th>${escapeHtml(classes[i])}</th>${row.map(v => `<td>${Number(v).toLocaleString()}</td>`).join("")}</tr>`).join("");
    toast("Random Forest training completed.");
  } catch (error) { setMessage("ai-training-status", error.message, true); toast(error.message); }
  finally { setBusy("train-ai-model", false); }
});

// Prediction form: sends the form's feature names and values to the model API.
if (byId("ai-prediction-form")) byId("ai-prediction-form").addEventListener("submit", async event => {
  event.preventDefault();
  const record = {};
  new FormData(event.currentTarget).forEach((value, key) => { record[key] = value.trim() !== "" && Number.isFinite(Number(value)) ? Number(value) : value; });
  setBusy("ai-predict-button", true, "Analyzing…");
  setMessage("ai-prediction-status", "Sending network record to the trained model…");
  try {
    const r = await api("/api/predict-intrusion", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(record) });
    const d = r.data;
    byId("ai-prediction-result").hidden = false;
    byId("ai-prediction-label").textContent = d.prediction;
    byId("ai-prediction-confidence").textContent = `${d.confidence}%`;
    byId("ai-class-probabilities").innerHTML = Object.entries(d.class_probabilities).map(([name, pct]) => `<div class="probability-row"><span>${escapeHtml(name)}</span><b>${pct}%</b></div>`).join("");
    setMessage("ai-prediction-status", "Prediction returned by the Flask model.");
  } catch (error) { setMessage("ai-prediction-status", error.message, true); toast(error.message); }
  finally { setBusy("ai-predict-button", false); }
});

// Zero-Trust policy evaluation is performed by Flask, not in the browser.
if (byId("access-form")) byId("access-form").addEventListener("submit", async event => {
  event.preventDefault();
  const payload = {
    username: byId("zt-user").value.trim(), role: byId("zt-role").value,
    resource: byId("zt-resource").value,
    device_trusted: byId("zt-device").value === "trusted",
    mfa_verified: byId("zt-mfa").value === "verified",
    risk_score: Number(byId("zt-risk").value)
  };
  setBusy("zt-evaluate-button", true, "Evaluating…");
  setMessage("zt-api-message", "Evaluating request with the Flask Zero-Trust policy engine…");
  try {
    const r = await api("/api/zero-trust/evaluate", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    const allowed = r.decision === "ALLOW";
    byId("decision-panel").innerHTML = `<div class="decision-result ${allowed ? "allowed" : "denied"}"><div class="decision-icon"><i data-lucide="${allowed ? "shield-check" : "shield-x"}"></i></div><h3>${r.decision}</h3><p>Backend policy decision for <b>${escapeHtml(payload.username)}</b>.</p><div class="decision-reason">${escapeHtml(r.reason)}<br><br><b>Resource:</b> ${escapeHtml(payload.resource)}<br><b>Audit record:</b> #${r.log_id}</div></div>`;
    if (window.lucide) window.lucide.createIcons();
    setMessage("zt-api-message", `Decision saved to SQLite audit log (record #${r.log_id}).`);
    await loadZeroTrustLogs();
  } catch (error) { setMessage("zt-api-message", error.message, true); toast(error.message); }
  finally { setBusy("zt-evaluate-button", false); }
});

function auditRows(logs) {
  if (!logs.length) return '<tr><td colspan="7" class="empty-cell">No Zero-Trust decisions recorded yet.</td></tr>';
  return logs.map(x => `<tr><td>${escapeHtml(x.timestamp)}</td><td>${escapeHtml(x.username)}</td><td>${escapeHtml(x.role)}</td><td>${escapeHtml(x.resource)}</td><td>${escapeHtml(x.risk_score)}</td><td><span class="severity ${x.decision === "ALLOW" ? "severity-info" : "severity-high"}">${escapeHtml(x.decision)}</span></td><td>${escapeHtml(x.reason)}</td></tr>`).join("");
}
async function loadZeroTrustLogs() {
  try {
    const r = await api("/api/zero-trust/logs"); currentZeroTrustLogs = r.logs || [];
    renderNotificationCenter();
    if (byId("zt-audit-body")) byId("zt-audit-body").innerHTML = auditRows(currentZeroTrustLogs);
    if (byId("report-zt-audit-body")) byId("report-zt-audit-body").innerHTML = auditRows(currentZeroTrustLogs);
    if (byId("report-total-logs")) byId("report-total-logs").textContent = r.total_logs;
    if (byId("report-allowed-logs")) byId("report-allowed-logs").textContent = currentZeroTrustLogs.filter(x => x.decision === "ALLOW").length;
    if (byId("report-denied-logs")) byId("report-denied-logs").textContent = currentZeroTrustLogs.filter(x => x.decision === "DENY").length;
    setMessage("report-zt-status", `${r.total_logs} persistent Zero-Trust records loaded from SQLite.`);
  } catch (error) {
    if (byId("zt-audit-body")) byId("zt-audit-body").innerHTML = `<tr><td colspan="7">${escapeHtml(error.message)}</td></tr>`;
    if (byId("report-zt-audit-body")) byId("report-zt-audit-body").innerHTML = `<tr><td colspan="7">${escapeHtml(error.message)}</td></tr>`;
    setMessage("report-zt-status", error.message, true);
  }
}
["zt-refresh-logs", "report-refresh-zt"].forEach(id => { if (byId(id)) byId(id).addEventListener("click", loadZeroTrustLogs); });
function downloadCsv(filename, rows, columns) {
  if (!rows.length) { toast("No records available to export."); return; }
  const quote = value => `"${String(value ?? "").replace(/"/g, '""')}"`;
  const csv = [columns.map(quote).join(","), ...rows.map(row => columns.map(c => quote(row[c])).join(","))].join("\r\n");
  const url = URL.createObjectURL(new Blob(["\uFEFF", csv], { type: "text/csv;charset=utf-8" }));
  const a = document.createElement("a"); a.href = url; a.download = filename; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
if (byId("download-zt-audit")) byId("download-zt-audit").addEventListener("click", () => downloadCsv("resinet_zero_trust_audit.csv", currentZeroTrustLogs, ["id", "timestamp", "username", "role", "resource", "device_trusted", "mfa_verified", "risk_score", "decision", "reason"]));
if (byId("download-events")) byId("download-events").addEventListener("click", () => downloadCsv("resinet_sample_events.csv", currentEvents, ["time", "event", "severity", "source", "action"]));



// ------------------------------------------------------------
// Notification centre: combines live API event-feed and saved
// Zero-Trust decisions. Read state is kept in this browser.
// ------------------------------------------------------------
const notificationReadKey = "resinet-idam-notification-read-v1";
function getReadNotificationIds() {
  try { return JSON.parse(localStorage.getItem(notificationReadKey) || "[]"); }
  catch (_) { return []; }
}
function saveReadNotificationIds(ids) {
  try { localStorage.setItem(notificationReadKey, JSON.stringify(ids)); }
  catch (_) { /* Browser storage may be disabled; notifications still display. */ }
}
function buildNotifications() {
  const items = [];
  (currentZeroTrustLogs || []).forEach(log => {
    const denied = String(log.decision).toUpperCase() === "DENY";
    items.push({
      id: `zt-${log.id}`,
      title: denied ? "Zero-Trust access denied" : "Access request allowed",
      detail: `${log.username} · ${log.resource} · ${log.reason}`,
      severity: denied ? "high" : "info",
      time: log.timestamp || "",
      target: "zero-trust"
    });
  });
  (currentEvents || []).forEach((event, index) => {
    items.push({
      id: `event-${index}-${event.time}-${event.event}`,
      title: event.event,
      detail: `${event.source} · ${event.action}`,
      severity: String(event.severity || "info").toLowerCase(),
      time: event.time || "",
      target: "monitoring"
    });
  });
  return items.slice(0, 20);
}
function renderNotificationCenter() {
  const list = byId("notification-list");
  if (!list) return;
  const items = buildNotifications();
  const read = new Set(getReadNotificationIds());
  const unread = items.filter(item => !read.has(item.id)).length;
  const count = byId("notification-count");
  if (count) {
    count.textContent = unread > 9 ? "9+" : String(unread);
    count.hidden = unread === 0;
  }
  if (byId("notification-summary")) {
    byId("notification-summary").textContent = unread ? `${unread} unread · ${items.length} recent events` : `${items.length} recent events · all caught up`;
  }
  if (!items.length) {
    list.innerHTML = '<div class="notification-empty">No security notifications yet. New access decisions and security events will appear here.</div>';
    return;
  }
  list.innerHTML = items.map(item => {
    const isRead = read.has(item.id);
    const severity = ["high", "medium", "suspicious"].includes(item.severity) ? "alert" : "normal";
    return `<button class="notification-item ${isRead ? "is-read" : "is-unread"}" type="button" data-notification-id="${escapeHtml(item.id)}" data-notification-target="${escapeHtml(item.target)}">
      <span class="notification-indicator ${severity}"></span>
      <span class="notification-copy"><b>${escapeHtml(item.title)}</b><small>${escapeHtml(item.detail)}</small><time>${escapeHtml(item.time)}</time></span>
      ${isRead ? "" : '<span class="unread-dot"></span>'}
    </button>`;
  }).join("");
  list.querySelectorAll("[data-notification-id]").forEach(button => {
    button.addEventListener("click", () => {
      const ids = new Set(getReadNotificationIds());
      ids.add(button.dataset.notificationId);
      saveReadNotificationIds([...ids]);
      renderNotificationCenter();
      closeNotificationPanel();
      navigate(button.dataset.notificationTarget);
    });
  });
}
function closeNotificationPanel() {
  const panel = byId("notification-panel");
  const toggle = byId("notification-toggle");
  if (panel) panel.hidden = true;
  if (toggle) toggle.setAttribute("aria-expanded", "false");
}
if (byId("notification-toggle")) {
  byId("notification-toggle").addEventListener("click", () => {
    const panel = byId("notification-panel");
    const opening = panel.hidden;
    panel.hidden = !opening;
    byId("notification-toggle").setAttribute("aria-expanded", String(opening));
    if (opening) renderNotificationCenter();
  });
}
if (byId("mark-notifications-read")) {
  byId("mark-notifications-read").addEventListener("click", () => {
    saveReadNotificationIds(buildNotifications().map(item => item.id));
    renderNotificationCenter();
    toast("All notifications marked as read.");
  });
}

// ------------------------------------------------------------
// Authenticated administrator workspace menu.
// ------------------------------------------------------------
function closeAdminMenu() {
  const menu = byId("admin-menu");
  const toggle = byId("admin-profile-toggle");
  if (menu) menu.hidden = true;
  if (toggle) toggle.setAttribute("aria-expanded", "false");
}
if (byId("admin-profile-toggle")) {
  byId("admin-profile-toggle").addEventListener("click", () => {
    const menu = byId("admin-menu");
    const opening = menu.hidden;
    menu.hidden = !opening;
    byId("admin-profile-toggle").setAttribute("aria-expanded", String(opening));
    closeNotificationPanel();
  });
}
document.querySelectorAll("[data-admin-action]").forEach(button => {
  button.addEventListener("click", () => {
    const destinations = { identity: "identity", security: "zero-trust", reports: "reports" };
    closeAdminMenu();
    navigate(destinations[button.dataset.adminAction]);
  });
});
document.addEventListener("click", event => {
  if (!event.target.closest("#notification-panel") && !event.target.closest("#notification-toggle")) closeNotificationPanel();
  if (!event.target.closest("#admin-menu") && !event.target.closest("#admin-profile-toggle")) closeAdminMenu();
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape") { closeNotificationPanel(); closeAdminMenu(); }
});

// Refresh notification content whenever the API-backed feeds change.
const originalRenderEventLists = renderEventLists;
renderEventLists = function() {
  originalRenderEventLists();
  renderNotificationCenter();
};




// ------------------------------------------------------------
// Identity directory: SQLite-backed demonstration records.
// This does not create authenticated login credentials.
// ------------------------------------------------------------
const roleLabels = {
  administrator: "Administrator",
  security_analyst: "Security Analyst",
  viewer: "Viewer"
};
async function loadIdentities() {
  const body = byId("identity-table-body");
  if (!body) return;
  body.innerHTML = '<tr><td colspan="6" class="empty-cell">Loading identities…</td></tr>';
  try {
    const result = await api("/api/identities");
    const rows = result.identities || [];
    if (byId("identity-total")) byId("identity-total").textContent = rows.length;
    if (byId("identity-active")) byId("identity-active").textContent = rows.filter(x => x.status === "Active").length;
    if (byId("identity-suspended")) byId("identity-suspended").textContent = rows.filter(x => x.status === "Suspended").length;
    if (!rows.length) {
      body.innerHTML = '<tr><td colspan="6" class="empty-cell">No identities yet. Add the first identity above.</td></tr>';
      return;
    }
    body.innerHTML = rows.map(item => `<tr>
      <td><b>${escapeHtml(item.full_name)}</b></td>
      <td>${escapeHtml(item.email)}</td>
      <td>${escapeHtml(roleLabels[item.role] || item.role)}</td>
      <td><span class="severity ${item.status === "Active" ? "severity-info" : "severity-medium"}">${escapeHtml(item.status)}</span></td>
      <td>${escapeHtml(String(item.created_at || "").slice(0, 10))}</td>
      <td class="identity-actions">
        <button class="btn btn-secondary identity-status-button" type="button" data-id="${item.id}" data-status="${item.status}">${item.status === "Active" ? "Suspend" : "Activate"}</button>
        <button class="btn btn-danger identity-delete-button" type="button" data-id="${item.id}">Delete</button>
      </td></tr>`).join("");
    body.querySelectorAll(".identity-status-button").forEach(button => button.addEventListener("click", async () => {
      const next = button.dataset.status === "Active" ? "Suspended" : "Active";
      try {
        await api(`/api/identities/${button.dataset.id}`, { method: "PATCH", headers: {"Content-Type":"application/json"}, body: JSON.stringify({status: next}) });
        setMessage("identity-status", `Identity status changed to ${next}.`);
        await loadIdentities();
      } catch (error) { setMessage("identity-status", error.message, true); }
    }));
    body.querySelectorAll(".identity-delete-button").forEach(button => button.addEventListener("click", async () => {
      if (!window.confirm("Delete this demonstration identity?")) return;
      try {
        await api(`/api/identities/${button.dataset.id}`, { method: "DELETE" });
        setMessage("identity-status", "Identity deleted.");
        await loadIdentities();
      } catch (error) { setMessage("identity-status", error.message, true); }
    }));
  } catch (error) {
    body.innerHTML = `<tr><td colspan="6">${escapeHtml(error.message)}</td></tr>`;
    setMessage("identity-status", error.message, true);
  }
}
if (byId("identity-create-form")) {
  byId("identity-create-form").addEventListener("submit", async event => {
    event.preventDefault();
    const button = byId("identity-add-button");
    setBusy("identity-add-button", true, "Adding…");
    try {
      await api("/api/identities", {
        method: "POST",
        headers: {"Content-Type":"application/json"},
        body: JSON.stringify({
          full_name: byId("identity-name").value.trim(),
          email: byId("identity-email").value.trim(),
          role: byId("identity-role").value
        })
      });
      byId("identity-create-form").reset();
      setMessage("identity-status", "Identity added and saved to the SQLite directory.");
      toast("Identity added.");
      await loadIdentities();
    } catch (error) { setMessage("identity-status", error.message, true); }
    finally { setBusy("identity-add-button", false); }
  });
}
if (byId("identity-refresh")) byId("identity-refresh").addEventListener("click", loadIdentities);

// ------------------------------------------------------------
// Alert management: persisted status and analyst notes.
// ------------------------------------------------------------
async function loadAlerts() {
  const body = byId("alerts-table-body");
  if (!body) return;
  body.innerHTML = '<tr><td colspan="6" class="empty-cell">Loading alerts…</td></tr>';
  try {
    const result = await api("/api/alerts");
    const rows = result.alerts || [];
    const active = rows.filter(x => x.status !== "Resolved").length;
    if (byId("alert-total")) byId("alert-total").textContent = rows.length;
    if (byId("alert-open")) byId("alert-open").textContent = active;
    if (byId("alert-resolved")) byId("alert-resolved").textContent = rows.length - active;
    if (!rows.length) {
      body.innerHTML = '<tr><td colspan="6" class="empty-cell">No alerts available.</td></tr>';
      return;
    }
    body.innerHTML = rows.map(alert => `<tr>
      <td><b>${escapeHtml(alert.title)}</b><small class="table-subtext">${escapeHtml(alert.description)}</small></td>
      <td><span class="severity ${severityClass(alert.severity)}">${escapeHtml(alert.severity)}</span></td>
      <td>${escapeHtml(alert.source)}</td>
      <td><select class="alert-status-select" aria-label="Alert status">
        ${["Open","Investigating","Resolved"].map(status => `<option ${alert.status === status ? "selected" : ""}>${status}</option>`).join("")}
      </select></td>
      <td><input class="alert-notes-input" maxlength="500" value="${escapeHtml(alert.notes || "")}" placeholder="Add analyst note"></td>
      <td><button class="btn btn-primary alert-save-button" type="button" data-id="${alert.id}">Save</button></td>
    </tr>`).join("");
    body.querySelectorAll(".alert-save-button").forEach(button => button.addEventListener("click", async () => {
      const row = button.closest("tr");
      button.disabled = true;
      try {
        const status = row.querySelector(".alert-status-select").value;
        const notes = row.querySelector(".alert-notes-input").value.trim();
        await api(`/api/alerts/${button.dataset.id}`, {
          method: "PATCH", headers: {"Content-Type":"application/json"},
          body: JSON.stringify({status, notes})
        });
        toast("Alert response updated.");
        await loadAlerts();
      } catch (error) { toast(error.message); }
      finally { button.disabled = false; }
    }));
  } catch (error) {
    body.innerHTML = `<tr><td colspan="6">${escapeHtml(error.message)}</td></tr>`;
  }
}
if (byId("alerts-refresh")) byId("alerts-refresh").addEventListener("click", loadAlerts);


if (window.lucide) window.lucide.createIcons();
loadDashboard();
loadZeroTrustLogs();
