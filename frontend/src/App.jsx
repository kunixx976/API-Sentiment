import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity, AlertTriangle, ArrowDownToLine, ArrowUpRight, BarChart3,
  CheckCircle2, ChevronRight, CircleHelp, Clock3, Database, Fingerprint,
  Gauge, Globe2, LayoutDashboard, LoaderCircle, LockKeyhole, LogOut,
  Radar, RefreshCw, Search, Shield, ShieldAlert, ShieldCheck, Siren,
  TerminalSquare, X,
} from "lucide-react";
import {
  Bar, BarChart, CartesianGrid, Cell, Line, LineChart, Pie, PieChart,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { api, downloadReport, getJson } from "./api";

const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "inventory", label: "API inventory", icon: Database },
  { id: "shadow", label: "Shadow APIs", icon: Radar },
  { id: "traffic", label: "Traffic", icon: Activity },
  { id: "alerts", label: "Security alerts", icon: Siren },
  { id: "risk", label: "Risk analysis", icon: Gauge },
];

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
const RISK_COLORS = ["#35d39a", "#f0b44c", "#ff805f", "#ef5261"];

function Login({ onLogin, notice }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const response = await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      const result = await response.json();
      if (result.role !== "admin") throw new Error("This console requires an administrator account.");
      sessionStorage.setItem("sentinel_token", result.access_token);
      sessionStorage.setItem("sentinel_role", result.role);
      onLogin();
    } catch (err) {
      setError(err.message || "Unable to sign in.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="login-shell">
      <div className="login-card">
        <div className="brand-mark"><Shield size={21} /></div>
        <p className="eyebrow">API SENTINEL / SECURITY CONSOLE</p>
        <h1>Secure access</h1>
        <p className="muted">Sign in with the administrator account configured for this environment.</p>
        {notice && <p className="form-error">{notice}</p>}
        <form onSubmit={submit} className="login-form">
          <label>Username<input autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required /></label>
          <label>Password<input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required /></label>
          {error && <p className="form-error">{error}</p>}
          <button className="primary-button" disabled={busy}>
            {busy ? <LoaderCircle className="spin" size={16} /> : <LockKeyhole size={16} />} Sign in
          </button>
        </form>
        <div className="login-foot"><ShieldCheck size={14} /> Protected by API Sentinel administrator authentication</div>
      </div>
    </main>
  );
}

function MetricCard({ label, value, icon: Icon, tone = "blue", caption }) {
  return (
    <section className="metric-card">
      <div className={`metric-icon ${tone}`}><Icon size={18} /></div>
      <div className="metric-copy">
        <span>{label}</span>
        <strong>{value ?? "—"}</strong>
        {caption && <small>{caption}</small>}
      </div>
      <ArrowUpRight className="metric-arrow" size={15} />
    </section>
  );
}

function Severity({ value }) {
  return <span className={`severity ${String(value || "").toLowerCase()}`}><i />{value}</span>;
}

function RiskPill({ risk }) {
  if (!risk) return <span>—</span>;
  return <span className={`risk-pill ${risk.level.toLowerCase()}`}><b>{risk.score}</b><span>{risk.level}</span></span>;
}

function EmptyState({ icon: Icon = CircleHelp, title, text }) {
  return <div className="empty-state"><Icon size={22} /><strong>{title}</strong><span>{text}</span></div>;
}

function SectionTitle({ eyebrow, title, detail, action }) {
  return <div className="section-title"><div><span className="eyebrow">{eyebrow}</span><h2>{title}</h2>{detail && <p>{detail}</p>}</div>{action}</div>;
}

function AlertTable({ alerts, onSelect }) {
  if (!alerts.length) return <EmptyState icon={ShieldCheck} title="No alerts recorded" text="Security events will appear here when observed traffic triggers a detection rule." />;
  return (
    <div className="table-wrap"><table>
      <thead><tr><th>Detection</th><th>Severity</th><th>Endpoint</th><th>Caller / token</th><th>Observed</th><th /></tr></thead>
      <tbody>{alerts.map((alert) => <tr className="clickable-row" key={alert.id} onClick={() => onSelect(alert)}>
        <td><strong>{alert.category}</strong><small>{alert.explanation}</small></td>
        <td><Severity value={alert.severity} /></td>
        <td><code>{alert.method} {alert.endpoint}</code></td>
        <td className="mono">{alert.user_identifier}</td>
        <td>{formatTime(alert.created_at)}</td>
        <td><ChevronRight size={16} className="row-arrow" /></td>
      </tr>)}</tbody>
    </table></div>
  );
}

function formatTime(value) {
  if (!value) return "—";
  return new Date(value).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function Overview({ summary, inventory, onNavigate, onSelectAlert }) {
  const metrics = summary.metrics;
  const riskCounts = ["Low", "Medium", "High", "Critical"].map((level) => ({
    name: level,
    value: inventory.filter((item) => item.risk.level === level).length,
  }));
  return <>
    <div className="page-heading"><div><span className="eyebrow">SECURITY OPERATIONS / LIVE</span><h1>Overview</h1><p>Runtime visibility across your observed API surface.</p></div><div className="posture"><span className={`posture-dot ${metrics.security_posture === "Healthy" ? "green" : metrics.security_posture === "Critical" ? "red" : "orange"}`} /><div><small>Security posture</small><strong>{metrics.security_posture}</strong></div></div></div>
    <div className="metric-grid">
      <MetricCard label="Discovered APIs" value={metrics.total_apis} caption="Observed route templates" icon={Globe2} />
      <MetricCard label="Documented" value={metrics.documented_apis} caption="Matched against OpenAPI" icon={CheckCircle2} tone="green" />
      <MetricCard label="Shadow APIs" value={metrics.shadow_apis} caption="Observed, not in specification" icon={Radar} tone={metrics.shadow_apis ? "orange" : "green"} />
      <MetricCard label="High risk" value={metrics.high_risk_apis} caption="High or critical score" icon={ShieldAlert} tone={metrics.high_risk_apis ? "red" : "green"} />
      <MetricCard label="Security alerts" value={metrics.total_alerts} caption="Persisted detections" icon={Siren} tone={metrics.total_alerts ? "red" : "green"} />
      <MetricCard label="Requests / min" value={metrics.requests_per_minute} caption="Observed in the last minute" icon={Activity} tone="blue" />
    </div>
    <div className="content-grid overview-grid">
      <section className="panel chart-panel"><div className="panel-heading"><div><span className="eyebrow">RUNTIME</span><h3>Request activity</h3></div><span className="chart-legend"><i className="normal" /> Normal <i className="suspicious" /> Suspicious</span></div>
        <div className="chart-area"><ResponsiveContainer width="100%" height="100%"><LineChart data={summary.traffic.series} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}><CartesianGrid stroke="#202c3b" vertical={false} /><XAxis dataKey="time" interval={9} tick={{ fill: "#718096", fontSize: 10 }} axisLine={false} tickLine={false} /><YAxis allowDecimals={false} tick={{ fill: "#718096", fontSize: 10 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: "#111d2c", border: "1px solid #29374a", borderRadius: 8, color: "#e7edf5" }} /><Line type="monotone" dataKey="normal_requests" name="Normal" stroke="#50b7f5" strokeWidth={2} dot={false} activeDot={{ r: 4 }} /><Line type="monotone" dataKey="suspicious_requests" name="Suspicious" stroke="#f36b70" strokeWidth={2} dot={false} activeDot={{ r: 4 }} /></LineChart></ResponsiveContainer></div>
      </section>
      <section className="panel distribution-panel"><div className="panel-heading"><div><span className="eyebrow">EXPOSURE</span><h3>Risk distribution</h3></div><button className="text-button" onClick={() => onNavigate("risk")}>Analyze <ChevronRight size={14} /></button></div>
        {inventory.length ? <><div className="donut-area"><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={riskCounts.filter((x) => x.value)} dataKey="value" nameKey="name" innerRadius={54} outerRadius={78} paddingAngle={3} stroke="none">{riskCounts.filter((x) => x.value).map((item) => <Cell key={item.name} fill={RISK_COLORS[["Low", "Medium", "High", "Critical"].indexOf(item.name)]} />)}</Pie><Tooltip contentStyle={{ background: "#111d2c", border: "1px solid #29374a", borderRadius: 8, color: "#e7edf5" }} /></PieChart></ResponsiveContainer><div className="donut-center"><strong>{inventory.length}</strong><span>APIs</span></div></div><div className="legend">{riskCounts.map((item, i) => <div key={item.name}><i style={{ background: RISK_COLORS[i] }} />{item.name}<b>{item.value}</b></div>)}</div></> : <EmptyState icon={Database} title="No inventory yet" text="Captured requests build the risk distribution." />}
      </section>
    </div>
    <section className="panel"><div className="panel-heading"><div><span className="eyebrow">DETECTIONS</span><h3>Recent security events</h3></div><button className="text-button" onClick={() => onNavigate("alerts")}>All alerts <ChevronRight size={14} /></button></div><AlertTable alerts={summary.recent_alerts} onSelect={onSelectAlert} /></section>
  </>;
}

function InventoryTable({ inventory }) {
  if (!inventory.length) return <EmptyState icon={Database} title="Inventory is empty" text="Visit the sample API or run the local traffic simulator to discover routes." />;
  return <div className="table-wrap"><table><thead><tr><th>Endpoint</th><th>Method</th><th>Authentication</th><th>Sensitivity</th><th>Requests</th><th>Risk score</th><th>Documentation</th><th>Lifecycle</th></tr></thead><tbody>{inventory.map((item) => <tr key={`${item.method}:${item.path}`}><td><code>{item.path}</code><small>{item.parameter_names.length ? `Parameters: ${item.parameter_names.join(", ")}` : `Last seen ${formatTime(item.last_seen_at)}`}</small></td><td><span className={`method ${item.method.toLowerCase()}`}>{item.method}</span></td><td>{item.auth_type === "JWT" ? <span className="inline-icon"><LockKeyhole size={13} /> JWT</span> : item.auth_type}</td><td><span className={`sensitivity ${item.sensitivity}`}>{item.sensitivity}</span></td><td>{item.request_count.toLocaleString()}</td><td><RiskPill risk={item.risk} /></td><td><span className={!item.managed ? "doc-shadow" : item.deprecated ? "doc-shadow" : "doc-ok"}>{item.documentation_status}</span></td><td><span className="lifecycle">{item.lifecycle}</span></td></tr>)}</tbody></table></div>;
}

function ShadowTable({ inventory }) {
  const shadows = inventory.filter((item) => !item.documented || item.deprecated);
  if (!shadows.length) return <EmptyState icon={ShieldCheck} title="No shadow APIs observed" text="Undocumented paths are identified by comparison with the generated OpenAPI schema." />;
  return <div className="table-wrap"><table><thead><tr><th>Undocumented / deprecated endpoint</th><th>Method</th><th>First observed</th><th>Last accessed</th><th>Requests</th><th>Risk / reason</th></tr></thead><tbody>{shadows.map((item) => <tr key={`${item.method}:${item.path}`}><td><code>{item.path}</code><small>{item.deprecated ? "Marked deprecated in OpenAPI" : "Not present in the OpenAPI specification"}</small></td><td><span className={`method ${item.method.toLowerCase()}`}>{item.method}</span></td><td>{formatTime(item.first_seen_at)}</td><td>{formatTime(item.last_seen_at)}</td><td>{item.request_count.toLocaleString()}</td><td><RiskPill risk={item.risk} /><small className="explanation">{item.risk.factors.join(" · ")}</small></td></tr>)}</tbody></table></div>;
}

function Traffic({ traffic, summary }) {
  return <><div className="metric-grid traffic-metrics"><MetricCard label="Current requests / min" value={summary.metrics.requests_per_minute} icon={Activity} />  <MetricCard label="Observed callers" value={traffic.unique_callers} caption="Distinct caller identifiers in window" icon={Fingerprint} tone="green" /><MetricCard label="Total observed" value={traffic.series.reduce((sum, point) => sum + point.requests, 0)} caption="Requests in 60-minute window" icon={BarChart3} tone="blue" /></div>
    <section className="panel chart-panel tall"><div className="panel-heading"><div><span className="eyebrow">REQUEST VOLUME</span><h3>Traffic trend · 60 minutes</h3></div><span className="chart-legend"><i className="normal" /> Normal <i className="suspicious" /> Suspicious</span></div><div className="chart-area tall-area"><ResponsiveContainer width="100%" height="100%"><LineChart data={traffic.series} margin={{ top: 10, right: 12, left: -12, bottom: 0 }}><CartesianGrid stroke="#202c3b" vertical={false} /><XAxis dataKey="time" interval={5} tick={{ fill: "#718096", fontSize: 10 }} axisLine={false} tickLine={false} /><YAxis allowDecimals={false} tick={{ fill: "#718096", fontSize: 10 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: "#111d2c", border: "1px solid #29374a", borderRadius: 8, color: "#e7edf5" }} /><Line type="monotone" dataKey="normal_requests" name="Normal" stroke="#50b7f5" strokeWidth={2} dot={false} activeDot={{ r: 4 }} /><Line type="monotone" dataKey="suspicious_requests" name="Suspicious" stroke="#f36b70" strokeWidth={2} dot={false} activeDot={{ r: 4 }} /></LineChart></ResponsiveContainer></div></section>
    <section className="panel"><div className="panel-heading"><div><span className="eyebrow">SOURCE ACTIVITY</span><h3>Top callers</h3></div><span className="caption">Identifiers observed in the last hour</span></div>{traffic.callers.length ? <div className="chart-area caller-chart"><ResponsiveContainer width="100%" height="100%"><BarChart data={traffic.callers} layout="vertical" margin={{ left: 18, right: 12 }}><CartesianGrid stroke="#202c3b" horizontal={false} /><XAxis type="number" allowDecimals={false} tick={{ fill: "#718096", fontSize: 10 }} axisLine={false} tickLine={false} /><YAxis type="category" dataKey="caller" width={100} tick={{ fill: "#aab6c7", fontSize: 10 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: "#111d2c", border: "1px solid #29374a", borderRadius: 8, color: "#e7edf5" }} /><Bar dataKey="requests" fill="#42c99a" radius={[0, 4, 4, 0]} /></BarChart></ResponsiveContainer></div> : <EmptyState icon={Fingerprint} title="No callers observed" text="Traffic activity appears when requests reach the monitored API." />}</section>
  </>;
}

function RiskAnalysis({ inventory }) {
  const [report, setReport] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => {
    getJson("/api/dashboard/health-report").then(setReport).catch((err) => setError(err.message));
  }, []);
  return <><section className="panel health-report"><div className="report-symbol"><ShieldCheck size={20} /></div><div className="report-copy"><span className="eyebrow">SECURITY HEALTH REPORT</span><h3>Observed-surface assessment</h3><p>{report ? `${report.observed_api_count} APIs, ${report.shadow_api_count} shadow routes, ${report.deprecated_api_count} deprecated routes, and ${report.alert_count} alerts in the monitored dataset.` : error || "Loading report..."}</p></div><div className="report-recommendations">{report?.recommendations.map((item) => <div key={item}><ArrowUpRight size={14} />{item}</div>)}</div></section>
    <section className="panel"><div className="panel-heading"><div><span className="eyebrow">EXPLAINABLE SCORING</span><h3>Endpoint risk and remediation</h3></div><span className="caption">0–100 · factors are shown per API</span></div>{inventory.length ? <div className="risk-list">{[...inventory].sort((a, b) => b.risk.score - a.risk.score).map((item) => <article className="risk-row" key={`${item.method}:${item.path}`}><div className="risk-head"><div><span className={`method ${item.method.toLowerCase()}`}>{item.method}</span><code>{item.path}</code></div><RiskPill risk={item.risk} /></div><div className="risk-bar"><i className={item.risk.level.toLowerCase()} style={{ width: `${item.risk.score}%` }} /></div><div className="risk-details"><div><strong>Contributing factors</strong>{item.risk.factors.map((factor) => <span key={factor}><AlertTriangle size={12} />{factor}</span>)}</div><div><strong>Recommended actions</strong>{item.risk.recommendations.length ? item.risk.recommendations.map((text) => <span key={text}><CheckCircle2 size={12} />{text}</span>) : <span><CheckCircle2 size={12} />No additional remediation generated from current observations.</span>}</div></div></article>)}</div> : <EmptyState icon={Gauge} title="No risk scores yet" text="Risk scores are calculated from observed API inventory and security events." />}</section></>;
}

function AlertInvestigation({ alert, detail, onClose }) {
  if (!alert) return null;
  return <div className="drawer-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}><aside className="investigation-drawer"><div className="drawer-header"><div><span className="eyebrow">INCIDENT / #{alert.id}</span><h2>Alert investigation</h2></div><button className="icon-button" onClick={onClose} aria-label="Close investigation"><X size={18} /></button></div><div className="drawer-body"><Severity value={alert.severity} /><h3>{alert.category}</h3><p className="investigation-explanation">{alert.explanation}</p><div className="detail-block"><span className="eyebrow">AFFECTED ENDPOINT</span><code>{alert.endpoint}</code><span className="detail-meta">Observed {formatTime(alert.created_at)} · Caller {alert.user_identifier}</span></div><div className="detail-block"><span className="eyebrow">DETECTION RULE & EVIDENCE</span>{detail?.detection_rule ? <p>{detail.detection_rule.description}</p> : <p>Loading investigation evidence…</p>}<pre>{JSON.stringify(detail?.evidence || alert.evidence, null, 2)}</pre></div><div className="detail-block"><span className="eyebrow">RELATED REQUEST LOGS</span>{detail?.request_logs?.length ? detail.request_logs.map((log) => <div className="request-evidence" key={log.request_id}><div><code>{log.method} {log.endpoint}</code><span className={log.status_code >= 400 ? "status-bad" : "status-good"}>{log.status_code}</span></div><small>{formatTime(log.event_time)} · {log.duration_ms} ms · {log.payload_bytes} bytes · auth {log.auth_status}</small><small>Caller {log.caller_ip} · request {log.request_id}</small></div>) : <p className="muted">{detail ? "No correlated request log was retained for this alert." : "Loading request evidence…"}</p>}</div></div></aside></div>;
}

export default function App() {
  const [authenticated, setAuthenticated] = useState(
    () => Boolean(sessionStorage.getItem("sentinel_token") && sessionStorage.getItem("sentinel_role") === "admin"),
  );
  const [page, setPage] = useState("overview");
  const [summary, setSummary] = useState(null);
  const [inventory, setInventory] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [traffic, setTraffic] = useState({ series: [], callers: [] });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [updatedAt, setUpdatedAt] = useState(null);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [alertDetail, setAlertDetail] = useState(null);
  const [search, setSearch] = useState("");
  const [exporting, setExporting] = useState(false);
  const [signOutNotice, setSignOutNotice] = useState("");

  const refresh = useCallback(async (initial = false) => {
    if (initial) setLoading(true);
    try {
      const [nextSummary, nextInventory, nextAlerts, nextTraffic] = await Promise.all([
        getJson("/api/dashboard/summary"),
        getJson("/api/dashboard/inventory"),
        getJson("/api/dashboard/alerts?limit=100"),
        getJson("/api/dashboard/traffic"),
      ]);
      setSummary(nextSummary);
      setInventory(nextInventory);
      setAlerts(nextAlerts);
      setTraffic(nextTraffic);
      setUpdatedAt(new Date());
      setError("");
    } catch (err) {
      setError(err.message || "Dashboard data could not be loaded.");
    } finally {
      if (initial) setLoading(false);
    }
  }, []);

  useEffect(() => {
    function unauthorized() { setAuthenticated(false); }
    window.addEventListener("sentinel-unauthorized", unauthorized);
    return () => window.removeEventListener("sentinel-unauthorized", unauthorized);
  }, []);

  useEffect(() => {
    if (!authenticated) return undefined;
    refresh(true);
    const timer = window.setInterval(() => refresh(false), 15000);
    return () => window.clearInterval(timer);
  }, [authenticated, refresh]);

  useEffect(() => {
    if (!selectedAlert) {
      setAlertDetail(null);
      return;
    }
    getJson(`/api/dashboard/alerts/${selectedAlert.id}`).then(setAlertDetail).catch((err) => setError(err.message));
  }, [selectedAlert]);

  const filteredInventory = useMemo(() => inventory.filter((item) =>
    `${item.path} ${item.method} ${item.auth_type}`.toLowerCase().includes(search.toLowerCase()),
  ), [inventory, search]);

  async function signOut() {
    let notice = "";
    try {
      await api("/api/auth/logout", { method: "POST" });
    } catch (err) {
      notice = `The session was cleared locally, but server-side token revocation failed: ${err.message}`;
    }
    sessionStorage.removeItem("sentinel_token");
    sessionStorage.removeItem("sentinel_role");
    setSignOutNotice(notice);
    setAuthenticated(false);
  }

  async function exportCsv() {
    setExporting(true);
    try { await downloadReport(); } catch (err) { setError(err.message); } finally { setExporting(false); }
  }

  if (!authenticated) return <Login notice={signOutNotice} onLogin={() => setAuthenticated(true)} />;
  const activeNav = NAV_ITEMS.find((item) => item.id === page);

  return <div className="app-shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark"><Shield size={18} /></div><div><strong>API Sentinel</strong><small>SECURITY OPERATIONS</small></div></div>
      <div className="workspace-label">WORKSPACE <span className="workspace-dot" /></div>
      <nav>{NAV_ITEMS.map(({ id, label, icon: Icon }) => <button key={id} className={`nav-item ${page === id ? "selected" : ""}`} onClick={() => setPage(id)}><Icon size={17} /><span>{label}</span>{id === "alerts" && summary?.metrics.total_alerts > 0 && <b>{summary.metrics.total_alerts}</b>}</button>)}</nav>
      <div className="sidebar-bottom"><div className="connection"><span className="connection-dot" /><div><strong>Monitoring active</strong><small>API telemetry connected</small></div></div><button className="nav-item" onClick={signOut}><LogOut size={16} /><span>Sign out</span></button><div className="sidebar-version">API SENTINEL <span>v1.0.0</span></div></div>
    </aside>
    <main className="main-area">
      <header className="topbar"><div className="breadcrumb"><span>Security console</span><ChevronRight size={14} /><strong>{activeNav?.label || "Overview"}</strong></div><div className="top-actions"><span className="refresh-status"><i /> Auto-refresh 15s{updatedAt ? ` · ${updatedAt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })}` : ""}</span><button className="icon-button" onClick={() => refresh(false)} title="Refresh data"><RefreshCw size={16} /></button><button className="export-button" onClick={exportCsv} disabled={exporting}>{exporting ? <LoaderCircle className="spin" size={15} /> : <ArrowDownToLine size={15} />} Export CSV</button><div className="avatar">AD</div></div></header>
      <div className="page-content">
        {error && <div className="error-banner"><AlertTriangle size={16} /><span>{error}</span><button onClick={() => setError("")} aria-label="Dismiss"><X size={15} /></button></div>}
        {loading || !summary ? <div className="loading-state"><LoaderCircle className="spin" size={22} /><span>Connecting to monitored API data…</span></div> : <>
          {page === "overview" && <Overview summary={summary} inventory={inventory} onNavigate={setPage} onSelectAlert={setSelectedAlert} />}
          {page === "inventory" && <><SectionTitle eyebrow="DISCOVERY / OBSERVED ROUTES" title="API inventory" detail={`${inventory.length} route templates captured from runtime traffic. Parameter values are normalized.`} action={<label className="search-box"><Search size={15} /><input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search endpoints" /></label>} /><section className="panel"><InventoryTable inventory={filteredInventory} /></section></>}
          {page === "shadow" && <><SectionTitle eyebrow="SPECIFICATION DRIFT" title="Shadow API detection" detail="Routes observed in traffic that are not present in the generated OpenAPI specification." /><section className="panel shadow-intro"><div className="shadow-icon"><Radar size={19} /></div><div><strong>Contract comparison is active</strong><p>Each observed route template is matched against the application's OpenAPI schema. Undocumented routes show when they were accessed, request volume, and contributing risk factors.</p></div></section><section className="panel"><ShadowTable inventory={inventory} /></section></>}
          {page === "traffic" && <><SectionTitle eyebrow="RUNTIME TELEMETRY" title="Traffic monitoring" detail="Live request activity and caller behavior from captured backend requests." /><Traffic traffic={traffic} summary={summary} /></>}
          {page === "alerts" && <><SectionTitle eyebrow="DETECTION & RESPONSE" title="Security alerts" detail={`${alerts.length} alert(s) in the current view. Select an event to inspect its evidence and correlated request logs.`} /><section className="panel"><AlertTable alerts={alerts} onSelect={setSelectedAlert} /></section></>}
          {page === "risk" && <><SectionTitle eyebrow="EXPLAINABLE RISK" title="Risk analysis" detail="Scores are computed from exposure, authentication, sensitivity, documentation coverage, and observed security alerts." /><RiskAnalysis inventory={inventory} /></>}
        </>}
        <footer className="page-footer"><span><TerminalSquare size={13} /> Data shown is derived from the connected API Sentinel backend.</span><span><Clock3 size={13} /> Updated {updatedAt ? updatedAt.toLocaleTimeString() : "—"}</span></footer>
      </div>
    </main>
    <AlertInvestigation alert={selectedAlert} detail={alertDetail} onClose={() => setSelectedAlert(null)} />
  </div>;
}
