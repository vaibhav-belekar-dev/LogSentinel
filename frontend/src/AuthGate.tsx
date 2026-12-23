import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { AnimatePresence, MotionConfig, motion } from "framer-motion";

interface UserInfo {
  username: string;
  role: string;
}

interface ManagedUser {
  username: string;
  role: string;
  created_at: string;
}

interface IncidentItem {
  id?: string;
  title?: string;
  severity?: string;
  mitre_id?: string;
  mitre_name?: string;
  count?: number;
  status?: string;
  note?: string;
  updated_by?: string;
}

interface SavedSearchItem {
  id: number;
  name: string;
  query: string;
  platform: string;
  created_by: string;
}

interface AgentItem {
  agent_id?: string;
  hostname?: string;
  host?: string;
  platform?: string;
  status?: string;
  seconds_since_seen?: number | null;
  last_seen?: string;
}

interface RuleItem {
  rule_id?: string;
  id?: string;
  name?: string;
  pattern?: string;
  severity?: string;
  platform?: string;
  enabled?: boolean;
}

interface AuditItem {
  id: number;
  actor: string;
  action: string;
  target: string;
  details: string;
  created_at: string;
}

interface ThreatIpItem {
  ip: string;
  label: string;
  severity: string;
  source: string;
}

interface LookupResult {
  ip: string;
  scope: string;
  asn?: string;
  org?: string;
  region?: string;
  is_malicious: boolean;
  threat_label?: string;
  threat_severity?: string;
}

interface MitreTech {
  id: string;
  tactic: string;
  name: string;
  platforms: string[];
  active_rules: number;
  incident_hits: number;
}

interface PreviewEvent {
  timestamp?: string;
  level?: string;
  service?: string;
  message?: string;
}

const TOKEN_KEY = "logsentinel_token";
const EASE_OUT: [number, number, number, number] = [0.16, 1, 0.3, 1];
const USER_KEY = "logsentinel_user";

export default function AuthGate({ children }: { children: ReactNode }) {
  const [checking, setChecking] = useState(true);
  const [authRequired, setAuthRequired] = useState(false);
  const [user, setUser] = useState<UserInfo | null>(() => {
    try {
      const raw = localStorage.getItem(USER_KEY);
      return raw ? (JSON.parse(raw) as UserInfo) : null;
    } catch {
      return null;
    }
  });
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [loginShake, setLoginShake] = useState(0);

  // Account & User Management Modal State
  const [showAccount, setShowAccount] = useState(false);
  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [pwMsg, setPwMsg] = useState("");
  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [newUsername, setNewUsername] = useState("");
  const [newUserPw, setNewUserPw] = useState("");
  const [newUserRole, setNewUserRole] = useState<"analyst" | "admin">("analyst");
  const [userMsg, setUserMsg] = useState("");

  // Incident Triage Modal State
  const [showTriage, setShowTriage] = useState(false);
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [triageEdits, setTriageEdits] = useState<Record<string, { status: string; note: string }>>({});
  const [triageMsg, setTriageMsg] = useState("");

  // Agents Health Modal State
  const [showAgents, setShowAgents] = useState(false);
  const [agents, setAgents] = useState<AgentItem[]>([]);

  // Rules & Regex Tester Modal State
  const [showRules, setShowRules] = useState(false);
  const [rulesList, setRulesList] = useState<RuleItem[]>([]);
  const [testPattern, setTestPattern] = useState("Failed password.*root");
  const [testSamples, setTestSamples] = useState("sshd[101]: Failed password for invalid user root from 185.220.101.5\nsystemd[1]: Started session");
  const [testResult, setTestResult] = useState("");
  const [sigmaText, setSigmaText] = useState("");
  const [sigmaMsg, setSigmaMsg] = useState("");
  const [activePlaybook, setActivePlaybook] = useState<{ key: string; data: any } | null>(null);
  const [keepDays, setKeepDays] = useState(30);
  const [opsMsg, setOpsMsg] = useState("");
  const [schedRet, setSchedRet] = useState(false);
  const [schedDig, setSchedDig] = useState(false);
  const [schedHours, setSchedHours] = useState(24);
  const [supVal, setSupVal] = useState("");
  const [supScope, setSupScope] = useState("host");
  const [supList, setSupList] = useState<{ suppression_id: string; scope: string; value: string }[]>([]);
  const [tenantName, setTenantName] = useState('');
  const [tenantList, setTenantList] = useState<{ tenant_id: string; name: string; active: boolean }[]>([]);
  const [metricsText, setMetricsText] = useState("");
  const [deliveries, setDeliveries] = useState<{ delivery_id: string; title: string; status_code: number; ok: boolean }[]>([]);

  // Audit Log Modal State
  const [showAudit, setShowAudit] = useState(false);
  const [auditLogs, setAuditLogs] = useState<AuditItem[]>([]);

  // Threat Intel Modal State
  const [showIntel, setShowIntel] = useState(false);
  const [lookupIp, setLookupIp] = useState("185.220.101.5");
  const [lookupRes, setLookupRes] = useState<LookupResult | null>(null);
  const [threatIps, setThreatIps] = useState<ThreatIpItem[]>([]);
  const [newIp, setNewIp] = useState("");
  const [newIpLabel, setNewIpLabel] = useState("");
  const [newIpSev, setNewIpSev] = useState("HIGH");
  const [intelMsg, setIntelMsg] = useState("");

  // Compact ^ Menu & MITRE Modal State
  const [menuOpen, setMenuOpen] = useState(false);
  const [showMitre, setShowMitre] = useState(false);
  const [mitreTechs, setMitreTechs] = useState<MitreTech[]>([]);
  const [mitreStats, setMitreStats] = useState({ covered: 0, total: 0, hits: 0 });

  // Saved Searches Modal State
  const [showSearches, setShowSearches] = useState(false);
  const [searches, setSearches] = useState<SavedSearchItem[]>([]);
  const [searchName, setSearchName] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [searchPlatform, setSearchPlatform] = useState<"all" | "windows" | "linux">("all");
  const [searchMsg, setSearchMsg] = useState("");
  const [previewEvents, setPreviewEvents] = useState<PreviewEvent[]>([]);
  const [activeSearchLabel, setActiveSearchLabel] = useState("");

  useEffect(() => {
    const origFetch = window.fetch.bind(window);
    window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const token = localStorage.getItem(TOKEN_KEY);
      if (token && url.includes("/api/v1/") && !url.includes("/api/v1/auth/login")) {
        const headers = new Headers(init?.headers || (input instanceof Request ? input.headers : undefined));
        if (!headers.has("Authorization")) {
          headers.set("Authorization", `Bearer ${token}`);
        }
        const res = await origFetch(input, { ...init, headers });
        if (res.status === 401) {
          localStorage.removeItem(TOKEN_KEY);
          localStorage.removeItem(USER_KEY);
          setUser(null);
        }
        return res;
      }
      return origFetch(input, init);
    };
    return () => {
      window.fetch = origFetch;
    };
  }, []);

  useEffect(() => {
    fetch("/api/v1/config")
      .then((r) => r.json())
      .then(async (cfg) => {
        const req = Boolean(cfg.auth_required);
        setAuthRequired(req);
        if (req && localStorage.getItem(TOKEN_KEY)) {
          const me = await fetch("/api/v1/auth/me");
          if (me.ok) {
            const u = (await me.json()) as UserInfo;
            setUser(u);
            localStorage.setItem(USER_KEY, JSON.stringify(u));
          } else {
            localStorage.removeItem(TOKEN_KEY);
            localStorage.removeItem(USER_KEY);
            setUser(null);
          }
        }
      })
      .catch(() => {})
      .finally(() => setChecking(false));
  }, []);

  async function loadUsers() {
    const res = await fetch("/api/v1/users");
    if (res.ok) {
      const data = await res.json();
      setUsers(data.users || []);
    }
  }

  async function loadIncidents() {
    setTriageMsg("");
    const res = await fetch("/api/v1/incidents");
    if (res.ok) {
      const data = await res.json();
      const list = (data.incidents || []) as IncidentItem[];
      setIncidents(list);
      const map: Record<string, { status: string; note: string }> = {};
      for (const inc of list) {
        const key = String(inc.id || inc.title || "");
        if (key) {
          map[key] = { status: inc.status || "open", note: inc.note || "" };
        }
      }
      setTriageEdits(map);
    }
  }

  async function loadSearches() {
    setSearchMsg("");
    const res = await fetch("/api/v1/searches");
    if (res.ok) {
      const data = await res.json();
      setSearches((data.searches || []) as SavedSearchItem[]);
    }
  }

  function openAccountModal() {
    setMenuOpen(false);
    setPwMsg("");
    setUserMsg("");
    setShowAccount(true);
    if (user?.role === "admin") {
      loadUsers().catch(() => {});
    }
  }

  function openTriageModal() {
    setMenuOpen(false);
    setShowTriage(true);
    loadIncidents().catch(() => {});
  }

  async function loadAgents() {
    const res = await fetch("/api/v1/agents");
    if (res.ok) {
      const data = await res.json();
      setAgents((data.agents || []) as AgentItem[]);
    }
  }

  function openAgentsModal() {
    setMenuOpen(false);
    setShowAgents(true);
    loadAgents().catch(() => {});
  }

  async function downloadReport() {
    const res = await fetch("/api/v1/reports/summary?platform=all&format=markdown");
    if (!res.ok) return;
    const text = await res.text();
    const blob = new Blob([text], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "logsentinel-soc-report.md";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function loadRules() {
    const res = await fetch("/api/v1/rules");
    if (res.ok) {
      const data = await res.json();
      setRulesList((data.rules || []) as RuleItem[]);
    }
  }

  function openRulesModal() {
    setMenuOpen(false);
    setTestResult("");
    setShowRules(true);
    loadRules().catch(() => {});
  }

  async function handleTestPattern(e: FormEvent) {
    e.preventDefault();
    setTestResult("");
    const res = await fetch("/api/v1/rules/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pattern: testPattern, sample_lines: testSamples }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setTestResult(data.detail || "Invalid pattern");
      return;
    }
    setTestResult(`Matched ${data.matched_count} of ${data.total_tested} lines.`);
  }

  async function handleImportSigma(e: FormEvent) {
    e.preventDefault();
    setSigmaMsg("");
    const res = await fetch("/api/v1/rules/import-sigma", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: sigmaText }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setSigmaMsg(data.detail || "Sigma import failed");
      return;
    }
    setSigmaMsg(`Imported ${data.imported || 0} rule(s).`);
    setSigmaText("");
    loadRules().catch(() => {});
  }

  async function handleToggleRule(ruleId: string, nextEnabled: boolean) {
    const res = await fetch(`/api/v1/rules/${encodeURIComponent(ruleId)}/toggle`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: nextEnabled }),
    });
    if (res.ok) {
      await loadRules();
    }
  }

  async function loadAudit() {
    const res = await fetch("/api/v1/audit?limit=100");
    if (res.ok) {
      const data = await res.json();
      setAuditLogs((data.logs || []) as AuditItem[]);
    }
  }

  function openAuditModal() {
    setMenuOpen(false);
    setShowAudit(true);
    loadAudit().catch(() => {});
  }

  async function loadThreatIps() {
    const res = await fetch("/api/v1/intel/ips");
    if (res.ok) {
      const data = await res.json();
      setThreatIps((data.ips || []) as ThreatIpItem[]);
    }
  }

  function openIntelModal() {
    setMenuOpen(false);
    setIntelMsg("");
    setLookupRes(null);
    setShowIntel(true);
    loadThreatIps().catch(() => {});
  }

  async function handleLookupIp(e: FormEvent) {
    e.preventDefault();
    setIntelMsg("");
    const res = await fetch(`/api/v1/intel/lookup?ip=${encodeURIComponent(lookupIp)}`);
    if (res.ok) {
      setLookupRes((await res.json()) as LookupResult);
    }
  }

  async function handleAddThreatIp(e: FormEvent) {
    e.preventDefault();
    setIntelMsg("");
    const res = await fetch("/api/v1/intel/ips", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip: newIp, label: newIpLabel, severity: newIpSev }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setIntelMsg(data.detail || "Failed to add IP");
      return;
    }
    setNewIp("");
    setNewIpLabel("");
    setIntelMsg(`Added ${data.item.ip} to watchlist.`);
    await loadThreatIps();
  }

  async function handleDeleteThreatIp(ip: string) {
    const res = await fetch(`/api/v1/intel/ips/${encodeURIComponent(ip)}`, { method: "DELETE" });
    if (res.ok) {
      await loadThreatIps();
    }
  }

  async function loadMitre() {
    const res = await fetch("/api/v1/mitre/matrix");
    if (res.ok) {
      const data = await res.json();
      setMitreTechs((data.techniques || []) as MitreTech[]);
      setMitreStats({
        covered: Number(data.covered_count || 0),
        total: Number(data.total_count || 0),
        hits: Number(data.active_incident_hits || 0),
      });
    }
  }

  function openMitreModal() {
    setMenuOpen(false);
    setShowMitre(true);
    loadMitre().catch(() => {});
  }

  function openSearchesModal() {
    setMenuOpen(false);
    setShowSearches(true);
    setPreviewEvents([]);
    setActiveSearchLabel("");
    loadSearches().catch(() => {});
  }

  async function runSavedSearch(item: SavedSearchItem) {
    setActiveSearchLabel(`${item.name} (${item.query})`);
    const params = new URLSearchParams({ q: item.query, size: "15" });
    if (item.platform !== "all") {
      params.set("platform", item.platform);
    }
    const res = await fetch(`/api/v1/events?${params.toString()}`);
    if (res.ok) {
      const data = await res.json();
      setPreviewEvents((data.events || []) as PreviewEvent[]);
    }
  }

  async function handleCreateSearch(e: FormEvent) {
    e.preventDefault();
    setSearchMsg("");
    const res = await fetch("/api/v1/searches", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: searchName, query: searchQuery, platform: searchPlatform }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setSearchMsg(data.detail || "Failed to save search");
      return;
    }
    setSearchName("");
    setSearchQuery("");
    setSearchMsg(`Saved "${data.search.name}".`);
    await loadSearches();
  }

  async function handleDeleteSearch(id: number) {
    const res = await fetch(`/api/v1/searches/${id}`, { method: "DELETE" });
    if (res.ok) {
      await loadSearches();
    }
  }

  async function saveTriage(incidentKey: string) {
    const edit = triageEdits[incidentKey] || { status: "open", note: "" };
    setTriageMsg("");
    const res = await fetch(`/api/v1/incidents/${encodeURIComponent(incidentKey)}/triage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(edit),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      setTriageMsg(err.detail || "Failed to save triage");
      return;
    }
    setTriageMsg(`Saved triage for "${incidentKey}".`);
    await loadIncidents();
  }

  async function handleLogin(e: FormEvent) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const res = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        setError(err.detail || "Invalid credentials");
        setLoginShake((c) => c + 1);
        return;
      }
      const data = await res.json();
      localStorage.setItem(TOKEN_KEY, data.access_token);
      localStorage.setItem(USER_KEY, JSON.stringify(data.user));
      setUser(data.user as UserInfo);
      setPassword("");
    } catch {
      setError("Network error while signing in");
    } finally {
      setLoading(false);
    }
  }

  async function handleChangePassword(e: FormEvent) {
    e.preventDefault();
    setPwMsg("");
    const res = await fetch("/api/v1/auth/password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ current_password: curPw, new_password: newPw }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setPwMsg(data.detail || "Failed to update password");
      return;
    }
    setCurPw("");
    setNewPw("");
    setPwMsg("Password updated.");
  }

  async function handleCreateUser(e: FormEvent) {
    e.preventDefault();
    setUserMsg("");
    const res = await fetch("/api/v1/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: newUsername, password: newUserPw, role: newUserRole }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setUserMsg(data.detail || "Failed to create user");
      return;
    }
    setNewUsername("");
    setNewUserPw("");
    setUserMsg(`Created ${data.user.username} (${data.user.role}).`);
    await loadUsers();
  }

  async function handleDeleteUser(uname: string) {
    setUserMsg("");
    const res = await fetch(`/api/v1/users/${encodeURIComponent(uname)}`, { method: "DELETE" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setUserMsg(data.detail || "Failed to delete user");
      return;
    }
    await loadUsers();
  }

  function handleLogout() {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    setShowAccount(false);
    setShowTriage(false);
    setShowSearches(false);
    setShowAgents(false);
    setShowRules(false);
    setShowAudit(false);
    setShowIntel(false);
    setShowMitre(false);
    setMenuOpen(false);
    setUser(null);
  }

  if (checking) {
    return (
      <div style={{ minHeight: "100vh", background: "#0b0f17", color: "#94a3b8", display: "grid", placeItems: "center", fontFamily: "system-ui, sans-serif" }}>
        Loading LogSentinel SIEM...
      </div>
    );
  }

  if (authRequired && !user) {
    return (
      <div style={{ minHeight: "100vh", background: "#0b0f17", color: "#e2e8f0", display: "grid", placeItems: "center", fontFamily: "system-ui, sans-serif", padding: "16px" }}>
        <motion.form key={loginShake} initial={loginShake > 0 ? { x: -6 } : { opacity: 0, scale: 0.96, y: 8 }} animate={loginShake > 0 ? { x: [-6, 6, -4, 4, 0] } : { opacity: 1, scale: 1, y: 0 }} transition={{ duration: loginShake > 0 ? 0.24 : 0.2, ease: EASE_OUT }} onSubmit={handleLogin} style={{ width: "100%", maxWidth: "380px", background: "#111827", border: "1px solid #1e293b", borderRadius: "12px", padding: "28px", boxShadow: "0 20px 50px rgba(0,0,0,0.5)" }}>
          <div style={{ fontSize: "18px", fontWeight: 700, marginBottom: "4px", color: "#f8fafc" }}>LogSentinel SIEM</div>
          <div style={{ fontSize: "13px", color: "#94a3b8", marginBottom: "20px" }}>Sign in to access the security console</div>
          {error && (
            <div style={{ background: "rgba(239,68,68,0.12)", border: "1px solid rgba(239,68,68,0.35)", color: "#fca5a5", padding: "8px 10px", borderRadius: "6px", fontSize: "13px", marginBottom: "14px" }}>
              {error}
            </div>
          )}
          <label style={{ display: "block", fontSize: "12px", color: "#94a3b8", marginBottom: "6px" }}>Username</label>
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            required
            style={{ width: "100%", boxSizing: "border-box", background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "9px 11px", color: "#f8fafc", marginBottom: "14px", fontSize: "14px" }}
          />
          <label style={{ display: "block", fontSize: "12px", color: "#94a3b8", marginBottom: "6px" }}>Password</label>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
            placeholder="Enter your password"
            style={{ width: "100%", boxSizing: "border-box", background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "9px 11px", color: "#f8fafc", marginBottom: "18px", fontSize: "14px" }}
          />
          <button
            type="submit"
            disabled={loading}
            style={{ width: "100%", background: "#3b82f6", color: "#ffffff", border: "none", borderRadius: "6px", padding: "10px", fontWeight: 600, fontSize: "14px", cursor: "pointer" }}
          >
            {loading ? "Signing in..." : "Sign In"}
          </button>
          <div style={{ marginTop: "14px", fontSize: "11px", color: "#64748b", textAlign: "center" }}>
            Roles: admin (full access) | analyst (read-only rules/webhooks)
          </div>
        </motion.form>
      </div>
    );
  }

  return (
    <MotionConfig reducedMotion="user">
      {(!authRequired || user) && (
        <>
          <AnimatePresence>
            {menuOpen && (
              <motion.div
                initial={{ opacity: 0, scale: 0.94, y: 6 }}
                animate={{ opacity: 1, scale: 1, y: 0 }}
                exit={{ opacity: 0, scale: 0.94, y: 6 }}
                transition={{ duration: 0.16, ease: EASE_OUT }}
                style={{ transformOrigin: "bottom right", position: "fixed", bottom: "54px", right: "14px", zIndex: 9999, width: "148px", display: "flex", flexDirection: "column", gap: "4px", background: "rgba(17,24,39,0.96)", border: "1px solid #334155", borderRadius: "12px", padding: "8px", boxShadow: "0 14px 36px rgba(0,0,0,0.55)", backdropFilter: "blur(8px)", fontFamily: "system-ui, sans-serif" }}
              >
              <motion.button whileHover={{ x: 2 }} whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={openTriageModal} style={{ textAlign: "left", background: "#0b0f17", border: "1px solid #1e293b", borderRadius: "6px", color: "#fbbf24", cursor: "pointer", padding: "6px 10px", fontSize: "12px", fontWeight: 600 }}>Triage</motion.button>
              <motion.button whileHover={{ x: 2 }} whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={openAgentsModal} style={{ textAlign: "left", background: "#0b0f17", border: "1px solid #1e293b", borderRadius: "6px", color: "#34d399", cursor: "pointer", padding: "6px 10px", fontSize: "12px", fontWeight: 600 }}>Agents</motion.button>
              <motion.button whileHover={{ x: 2 }} whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={openSearchesModal} style={{ textAlign: "left", background: "#0b0f17", border: "1px solid #1e293b", borderRadius: "6px", color: "#38bdf8", cursor: "pointer", padding: "6px 10px", fontSize: "12px", fontWeight: 600 }}>Searches</motion.button>
              <motion.button whileHover={{ x: 2 }} whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={openRulesModal} style={{ textAlign: "left", background: "#0b0f17", border: "1px solid #1e293b", borderRadius: "6px", color: "#f472b6", cursor: "pointer", padding: "6px 10px", fontSize: "12px", fontWeight: 600 }}>Rules</motion.button>
              <motion.button whileHover={{ x: 2 }} whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={openIntelModal} style={{ textAlign: "left", background: "#0b0f17", border: "1px solid #1e293b", borderRadius: "6px", color: "#f87171", cursor: "pointer", padding: "6px 10px", fontSize: "12px", fontWeight: 600 }}>Intel</motion.button>
              <motion.button whileHover={{ x: 2 }} whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={openMitreModal} style={{ textAlign: "left", background: "#0b0f17", border: "1px solid #1e293b", borderRadius: "6px", color: "#c084fc", cursor: "pointer", padding: "6px 10px", fontSize: "12px", fontWeight: 600 }}>MITRE</motion.button>
              </motion.div>
            )}
          </AnimatePresence>

          <div style={{ position: "fixed", bottom: "12px", right: "14px", zIndex: 9999, display: "flex", alignItems: "center", gap: "10px", background: "rgba(17,24,39,0.95)", border: "1px solid #334155", borderRadius: "999px", padding: "6px 14px", fontSize: "12px", color: "#e2e8f0", backdropFilter: "blur(6px)", boxShadow: "0 8px 24px rgba(0,0,0,0.4)" }}>
            <AnimatePresence>
              {menuOpen && (
                <motion.div
                  initial={{ opacity: 0, x: 12 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: 12 }}
                  transition={{ duration: 0.16, ease: EASE_OUT }}
                  style={{ display: "flex", alignItems: "center", gap: "10px", overflow: "hidden", whiteSpace: "nowrap" }}
                >
                  <button onClick={() => { setMenuOpen(false); downloadReport().catch(() => {}); }} style={{ background: "transparent", border: "none", color: "#a78bfa", cursor: "pointer", fontSize: "12px", fontWeight: 600, padding: 0 }}>Report</button>
                  {authRequired && user && (
                    <>
                      {user.role === "admin" && (
                        <button onClick={openAuditModal} style={{ background: "transparent", border: "none", color: "#fb923c", cursor: "pointer", fontSize: "12px", fontWeight: 600, padding: 0 }}>Audit</button>
                      )}
                      <button onClick={openAccountModal} style={{ background: "transparent", border: "none", color: "#cbd5e1", cursor: "pointer", fontSize: "12px", padding: 0 }}>Account</button>
                      <button onClick={handleLogout} style={{ background: "transparent", border: "none", color: "#94a3b8", cursor: "pointer", fontSize: "12px", padding: 0 }}>Sign Out</button>
                    </>
                  )}
                  <span style={{ color: "#334155" }}>|</span>
                </motion.div>
              )}
            </AnimatePresence>
            {user && (
              <span style={{ color: user.role === "admin" ? "#60a5fa" : "#34d399", fontWeight: 600 }}>
                {user.username} ({user.role})
              </span>
            )}
            <motion.button
              whileTap={{ scale: 0.94 }}
              transition={{ duration: 0.12, ease: EASE_OUT }}
              onClick={() => setMenuOpen((prev) => !prev)}
              style={{ background: "#1e293b", border: "1px solid #334155", borderRadius: "999px", color: "#f8fafc", cursor: "pointer", fontSize: "12px", fontWeight: 700, padding: "2px 9px" }}
            >
              {menuOpen ? "v" : "^"}
            </motion.button>
          </div>
        </>
      )}

      <AnimatePresence>
        {showMitre && (
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.14 }} style={{ position: "fixed", inset: 0, zIndex: 10000, background: "rgba(0,0,0,0.65)", display: "grid", placeItems: "center", padding: "16px", fontFamily: "system-ui, sans-serif" }}>
            <motion.div initial={{ opacity: 0, scale: 0.96, y: 8 }} animate={{ opacity: 1, scale: 1, y: 0 }} exit={{ opacity: 0, scale: 0.96, y: 8 }} transition={{ duration: 0.16, ease: EASE_OUT }} style={{ width: "100%", maxWidth: "660px", maxHeight: "88vh", overflowY: "auto", background: "#111827", border: "1px solid #1e293b", borderRadius: "12px", padding: "22px", color: "#e2e8f0" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px" }}>
              <div>
                <div style={{ fontWeight: 700, fontSize: "16px" }}>MITRE ATT&CK Coverage</div>
                <div style={{ fontSize: "12px", color: "#94a3b8" }}>
                  Covered: {mitreStats.covered}/{mitreStats.total} techniques | Incident Hits: {mitreStats.hits}
                </div>
              </div>
              <button onClick={() => setShowMitre(false)} style={{ background: "transparent", border: "none", color: "#94a3b8", cursor: "pointer", fontSize: "18px", lineHeight: 1 }}>&times;</button>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px" }}>
              {mitreTechs.map((t) => (
                <div key={t.id} style={{ background: "#0b0f17", border: "1px solid #1e293b", borderRadius: "8px", padding: "10px 12px", fontSize: "12px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "4px" }}>
                    <strong style={{ color: "#c084fc" }}>{t.id}</strong>
                    <span style={{ fontSize: "11px", color: "#64748b" }}>{t.tactic}</span>
                  </div>
                  <div style={{ color: "#f8fafc", fontWeight: 600, marginBottom: "4px" }}>{t.name}</div>
                  <div style={{ fontSize: "11px", color: "#94a3b8" }}>
                    Rules: <strong style={{ color: t.active_rules > 0 ? "#34d399" : "#64748b" }}>{t.active_rules}</strong> | Hits: <strong style={{ color: t.incident_hits > 0 ? "#f87171" : "#64748b" }}>{t.incident_hits}</strong>
                  </div>
                </div>
              ))}
            </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      <AnimatePresence>
        {showIntel && (
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.14 }} style={{ position: "fixed", inset: 0, zIndex: 10000, background: "rgba(0,0,0,0.65)", display: "grid", placeItems: "center", padding: "16px", fontFamily: "system-ui, sans-serif" }}>
            <motion.div initial={{ opacity: 0, scale: 0.96, y: 8 }} animate={{ opacity: 1, scale: 1, y: 0 }} exit={{ opacity: 0, scale: 0.96, y: 8 }} transition={{ duration: 0.16, ease: EASE_OUT }} style={{ width: "100%", maxWidth: "620px", maxHeight: "88vh", overflowY: "auto", background: "#111827", border: "1px solid #1e293b", borderRadius: "12px", padding: "22px", color: "#e2e8f0" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "14px" }}>
              <div style={{ fontWeight: 700, fontSize: "16px" }}>Threat Intel & IP Lookup</div>
              <button onClick={() => setShowIntel(false)} style={{ background: "transparent", border: "none", color: "#94a3b8", cursor: "pointer", fontSize: "18px", lineHeight: 1 }}>&times;</button>
            </div>

            <form onSubmit={handleLookupIp} style={{ display: "flex", gap: "8px", marginBottom: "12px" }}>
              <input
                value={lookupIp}
                onChange={(e) => setLookupIp(e.target.value)}
                placeholder="Enter IPv4/IPv6 (e.g. 185.220.101.5)"
                required
                style={{ flex: 1, background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "7px 10px", color: "#f8fafc", fontSize: "12px", fontFamily: "monospace" }}
              />
              <button type="submit" style={{ background: "#3b82f6", color: "#fff", border: "none", borderRadius: "6px", padding: "7px 14px", fontSize: "12px", fontWeight: 600, cursor: "pointer" }}>
                Lookup IP
              </button>
            </form>

            {lookupRes && (
              <div style={{ background: "#0b0f17", border: "1px solid #1e293b", borderRadius: "8px", padding: "10px 12px", marginBottom: "14px", fontSize: "12px", display: "flex", flexDirection: "column", gap: "4px" }}>
                <div>
                  <strong>{lookupRes.ip}</strong> | Scope: <span style={{ color: "#38bdf8" }}>{lookupRes.scope}</span> |{" "}
                  {lookupRes.is_malicious ? (
                    <span style={{ color: "#f87171", fontWeight: 700 }}>
                      MALICIOUS ({lookupRes.threat_severity}: {lookupRes.threat_label})
                    </span>
                  ) : (
                    <span style={{ color: "#34d399" }}>No watchlist hit</span>
                  )}
                </div>
                <div style={{ fontSize: "11px", color: "#94a3b8" }}>
                  ASN: <span style={{ color: "#cbd5e1" }}>{lookupRes.asn || "-"}</span> | Org: <span style={{ color: "#cbd5e1" }}>{lookupRes.org || "-"}</span> | Region: <span style={{ color: "#cbd5e1" }}>{lookupRes.region || "-"}</span>
                </div>
              </div>
            )}

            {(!authRequired || user?.role === "admin") && (
              <form onSubmit={handleAddThreatIp} style={{ display: "grid", gridTemplateColumns: "1fr 1fr auto auto", gap: "6px", marginBottom: "12px" }}>
                <input
                  value={newIp}
                  onChange={(e) => setNewIp(e.target.value)}
                  placeholder="Malicious IP"
                  required
                  style={{ background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "7px 8px", color: "#f8fafc", fontSize: "12px" }}
                />
                <input
                  value={newIpLabel}
                  onChange={(e) => setNewIpLabel(e.target.value)}
                  placeholder="Threat label"
                  required
                  style={{ background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "7px 8px", color: "#f8fafc", fontSize: "12px" }}
                />
                <select
                  value={newIpSev}
                  onChange={(e) => setNewIpSev(e.target.value)}
                  style={{ background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "7px 6px", color: "#f8fafc", fontSize: "12px" }}
                >
                  <option value="HIGH">HIGH</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="MEDIUM">MEDIUM</option>
                </select>
                <button type="submit" style={{ background: "#ef4444", color: "#fff", border: "none", borderRadius: "6px", padding: "7px 12px", fontSize: "12px", fontWeight: 600, cursor: "pointer" }}>
                  Add
                </button>
              </form>
            )}
            {intelMsg && <div style={{ fontSize: "12px", color: "#93c5fd", marginBottom: "8px" }}>{intelMsg}</div>}

            <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
              {threatIps.map((item) => (
                <div key={item.ip} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", background: "#0b0f17", border: "1px solid #1e293b", borderRadius: "6px", padding: "7px 10px", fontSize: "12px" }}>
                  <span>
                    <code style={{ color: "#f87171", fontWeight: 600 }}>{item.ip}</code>{" "}
                    <span style={{ color: "#fbbf24" }}>[{item.severity}]</span>{" "}
                    <span style={{ color: "#cbd5e1" }}>{item.label}</span>
                  </span>
                  {(!authRequired || user?.role === "admin") && (
                    <button onClick={() => handleDeleteThreatIp(item.ip)} style={{ background: "transparent", border: "none", color: "#f87171", cursor: "pointer", fontSize: "12px" }}>
                      Delete
                    </button>
                  )}
                </div>
              ))}
            </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      <AnimatePresence>
        {showSearches && (
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.14 }} style={{ position: "fixed", inset: 0, zIndex: 10000, background: "rgba(0,0,0,0.65)", display: "grid", placeItems: "center", padding: "16px", fontFamily: "system-ui, sans-serif" }}>
            <motion.div initial={{ opacity: 0, scale: 0.96, y: 8 }} animate={{ opacity: 1, scale: 1, y: 0 }} exit={{ opacity: 0, scale: 0.96, y: 8 }} transition={{ duration: 0.16, ease: EASE_OUT }} style={{ width: "100%", maxWidth: "640px", maxHeight: "88vh", overflowY: "auto", background: "#111827", border: "1px solid #1e293b", borderRadius: "12px", padding: "22px", color: "#e2e8f0" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "14px" }}>
              <div style={{ fontWeight: 700, fontSize: "16px" }}>Saved Investigation Searches</div>
              <button onClick={() => setShowSearches(false)} style={{ background: "transparent", border: "none", color: "#94a3b8", cursor: "pointer", fontSize: "18px", lineHeight: 1 }}>&times;</button>
            </div>

            <form onSubmit={handleCreateSearch} style={{ display: "grid", gridTemplateColumns: "1fr 1fr auto auto", gap: "6px", marginBottom: "12px" }}>
              <input
                placeholder="Name (e.g. Sudo Abuse)"
                value={searchName}
                onChange={(e) => setSearchName(e.target.value)}
                required
                style={{ background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "7px 9px", color: "#f8fafc", fontSize: "12px" }}
              />
              <input
                placeholder="Query (e.g. sudo)"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                required
                style={{ background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "7px 9px", color: "#f8fafc", fontSize: "12px" }}
              />
              <select
                value={searchPlatform}
                onChange={(e) => setSearchPlatform(e.target.value as "all" | "windows" | "linux")}
                style={{ background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "7px 6px", color: "#f8fafc", fontSize: "12px" }}
              >
                <option value="all">all</option>
                <option value="windows">windows</option>
                <option value="linux">linux</option>
              </select>
              <button type="submit" style={{ background: "#3b82f6", color: "#fff", border: "none", borderRadius: "6px", padding: "7px 12px", fontSize: "12px", fontWeight: 600, cursor: "pointer" }}>
                Save
              </button>
            </form>
            {searchMsg && <div style={{ fontSize: "12px", color: "#93c5fd", marginBottom: "10px" }}>{searchMsg}</div>}

            <div style={{ display: "flex", flexDirection: "column", gap: "8px", marginBottom: "14px" }}>
              {searches.map((s) => (
                <div key={s.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", background: "#0b0f17", border: "1px solid #1e293b", borderRadius: "8px", padding: "8px 12px", fontSize: "12px" }}>
                  <div>
                    <strong style={{ color: "#f8fafc" }}>{s.name}</strong>{" "}
                    <span style={{ color: "#38bdf8" }}>[{s.platform}]</span>{" "}
                    <code style={{ color: "#94a3b8" }}>{s.query}</code>
                  </div>
                  <div style={{ display: "flex", gap: "10px" }}>
                    <button onClick={() => runSavedSearch(s)} style={{ background: "#1e293b", border: "1px solid #334155", borderRadius: "5px", color: "#e2e8f0", cursor: "pointer", padding: "4px 10px", fontSize: "11px" }}>
                      Run
                    </button>
                    <button onClick={() => handleDeleteSearch(s.id)} style={{ background: "transparent", border: "none", color: "#f87171", cursor: "pointer", fontSize: "12px" }}>
                      Delete
                    </button>
                  </div>
                </div>
              ))}
            </div>

            {activeSearchLabel && (
              <div style={{ borderTop: "1px solid #1e293b", paddingTop: "12px" }}>
                <div style={{ fontSize: "12px", fontWeight: 600, color: "#cbd5e1", marginBottom: "8px" }}>
                  Results for {activeSearchLabel} ({previewEvents.length} shown)
                </div>
                {previewEvents.length === 0 ? (
                  <div style={{ fontSize: "12px", color: "#64748b" }}>No matching events found.</div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: "6px", maxHeight: "220px", overflowY: "auto" }}>
                    {previewEvents.map((ev, i) => (
                      <div key={i} style={{ background: "#0b0f17", border: "1px solid #1e293b", borderRadius: "6px", padding: "6px 8px", fontSize: "11px", fontFamily: "monospace" }}>
                        <span style={{ color: "#fbbf24" }}>[{ev.level || "INFO"}]</span>{" "}
                        <span style={{ color: "#38bdf8" }}>{ev.service || "system"}</span>: {ev.message}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      <AnimatePresence>
        {showTriage && (
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.14 }} style={{ position: "fixed", inset: 0, zIndex: 10000, background: "rgba(0,0,0,0.65)", display: "grid", placeItems: "center", padding: "16px", fontFamily: "system-ui, sans-serif" }}>
            <motion.div initial={{ opacity: 0, scale: 0.96, y: 8 }} animate={{ opacity: 1, scale: 1, y: 0 }} exit={{ opacity: 0, scale: 0.96, y: 8 }} transition={{ duration: 0.16, ease: EASE_OUT }} style={{ width: "100%", maxWidth: "640px", maxHeight: "88vh", overflowY: "auto", background: "#111827", border: "1px solid #1e293b", borderRadius: "12px", padding: "22px", color: "#e2e8f0" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "14px" }}>
              <div style={{ fontWeight: 700, fontSize: "16px" }}>SOC Incident Triage</div>
              <button onClick={() => setShowTriage(false)} style={{ background: "transparent", border: "none", color: "#94a3b8", cursor: "pointer", fontSize: "18px", lineHeight: 1 }}>&times;</button>
            </div>
            {triageMsg && <div style={{ fontSize: "12px", color: "#93c5fd", marginBottom: "10px" }}>{triageMsg}</div>}
            {incidents.length === 0 ? (
              <div style={{ fontSize: "13px", color: "#94a3b8", padding: "12px 0" }}>No correlated incidents detected yet.</div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                {incidents.map((inc, idx) => {
                  const key = String(inc.id || inc.title || idx);
                  const edit = triageEdits[key] || { status: inc.status || "open", note: inc.note || "" };
                  return (
                    <div key={key} style={{ background: "#0b0f17", border: "1px solid #1e293b", borderRadius: "8px", padding: "12px" }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "6px" }}>
                        <div style={{ fontWeight: 600, fontSize: "13px", color: "#f8fafc" }}>{inc.title || key}</div>
                        <span style={{ fontSize: "11px", color: "#fbbf24" }}>
                          {inc.severity || "HIGH"} {inc.mitre_id ? `| ${inc.mitre_id}` : ""}
                        </span>
                      </div>
                      <div style={{ display: "grid", gridTemplateColumns: "125px 1fr auto auto auto", gap: "6px", alignItems: "center" }}>
                        <select
                          value={edit.status}
                          onChange={(e) => setTriageEdits({ ...triageEdits, [key]: { ...edit, status: e.target.value } })}
                          style={{ background: "#111827", border: "1px solid #334155", borderRadius: "6px", padding: "6px 8px", color: "#f8fafc", fontSize: "12px" }}
                        >
                          <option value="open">open</option>
                          <option value="investigating">investigating</option>
                          <option value="resolved">resolved</option>
                        </select>
                        <input
                          placeholder="Analyst investigation note..."
                          value={edit.note}
                          onChange={(e) => setTriageEdits({ ...triageEdits, [key]: { ...edit, note: e.target.value } })}
                          style={{ background: "#111827", border: "1px solid #334155", borderRadius: "6px", padding: "6px 9px", color: "#f8fafc", fontSize: "12px" }}
                        />
                        <button
                          type="button"
                          onClick={async () => {
                            if (activePlaybook?.key === key) { setActivePlaybook(null); return; }
                            const mid = encodeURIComponent(String(inc.mitre_id || ""));
                            const r = await fetch(`/api/v1/playbooks?mitre_id=${mid}`);
                            if (r.ok) { const d = await r.json(); setActivePlaybook({ key, data: d.playbook }); }
                          }}
                          style={{ background: "#1e293b", color: "#c084fc", border: "1px solid #334155", borderRadius: "6px", padding: "6px 10px", fontSize: "11px", fontWeight: 600, cursor: "pointer" }}
                        >
                          {activePlaybook?.key === key ? "Hide Playbook" : "Playbook"}
                        </button>
                        <a
                          href={`/api/v1/incidents/${encodeURIComponent(key)}/bundle`}
                          download={`incident-${key}-bundle.json`}
                          style={{ background: "#1e293b", color: "#38bdf8", border: "1px solid #334155", borderRadius: "6px", padding: "6px 10px", fontSize: "11px", fontWeight: 600, textDecoration: "none" }}
                        >
                          Bundle
                        </a>
                        <button
                          onClick={() => saveTriage(key)}
                          style={{ background: "#3b82f6", color: "#fff", border: "none", borderRadius: "6px", padding: "6px 12px", fontSize: "12px", fontWeight: 600, cursor: "pointer" }}
                        >
                          Save
                        </button>
                      </div>
                      {activePlaybook?.key === key && activePlaybook.data && (
                        <div style={{ marginTop: "8px", padding: "8px 10px", background: "#111827", border: "1px solid #334155", borderRadius: "6px", fontSize: "11.5px", color: "#cbd5e1" }}>
                          <div style={{ fontWeight: 700, color: "#c084fc", marginBottom: "4px" }}>{activePlaybook.data.title} ({activePlaybook.data.mitre_id})</div>
                          <div><b>Containment:</b> {(activePlaybook.data.containment || []).join(" | ")}</div>
                          <div><b>Investigation:</b> {(activePlaybook.data.investigation || []).join(" | ")}</div>
                          <div><b>Remediation:</b> {(activePlaybook.data.remediation || []).join(" | ")}</div>
                        </div>
                      )}
                      {inc.updated_by && (
                        <div style={{ marginTop: "6px", fontSize: "11px", color: "#64748b" }}>
                          Last updated by {inc.updated_by}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      <AnimatePresence>
        {showAccount && user && (
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.14 }} style={{ position: "fixed", inset: 0, zIndex: 10000, background: "rgba(0,0,0,0.65)", display: "grid", placeItems: "center", padding: "16px", fontFamily: "system-ui, sans-serif" }}>
            <motion.div initial={{ opacity: 0, scale: 0.96, y: 8 }} animate={{ opacity: 1, scale: 1, y: 0 }} exit={{ opacity: 0, scale: 0.96, y: 8 }} transition={{ duration: 0.16, ease: EASE_OUT }} style={{ width: "100%", maxWidth: "460px", maxHeight: "88vh", overflowY: "auto", background: "#111827", border: "1px solid #1e293b", borderRadius: "12px", padding: "22px", color: "#e2e8f0" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" }}>
              <div style={{ fontWeight: 700, fontSize: "16px" }}>Account & Access ({user.username})</div>
              <button onClick={() => setShowAccount(false)} style={{ background: "transparent", border: "none", color: "#94a3b8", cursor: "pointer", fontSize: "18px", lineHeight: 1 }}>&times;</button>
            </div>

            <form onSubmit={handleChangePassword} style={{ marginBottom: "20px", paddingBottom: "16px", borderBottom: "1px solid #1e293b" }}>
              <div style={{ fontSize: "13px", fontWeight: 600, marginBottom: "10px", color: "#cbd5e1" }}>Change Password</div>
              <input
                type="password"
                placeholder="Current password"
                value={curPw}
                onChange={(e) => setCurPw(e.target.value)}
                required
                style={{ width: "100%", boxSizing: "border-box", background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "8px 10px", color: "#f8fafc", marginBottom: "8px", fontSize: "13px" }}
              />
              <input
                type="password"
                placeholder="New password (min 6 chars)"
                value={newPw}
                onChange={(e) => setNewPw(e.target.value)}
                required
                minLength={6}
                style={{ width: "100%", boxSizing: "border-box", background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "8px 10px", color: "#f8fafc", marginBottom: "10px", fontSize: "13px" }}
              />
              <button type="submit" style={{ background: "#3b82f6", color: "#fff", border: "none", borderRadius: "6px", padding: "7px 14px", fontSize: "13px", cursor: "pointer", fontWeight: 600 }}>
                Update Password
              </button>
              {pwMsg && <span style={{ marginLeft: "10px", fontSize: "12px", color: "#93c5fd" }}>{pwMsg}</span>}
            </form>

            {user.role === "admin" && (
              <div>
                <div style={{ fontSize: "13px", fontWeight: 600, marginBottom: "10px", color: "#cbd5e1" }}>Manage Users (Admin)</div>
                <form onSubmit={handleCreateUser} style={{ display: "grid", gridTemplateColumns: "1fr 1fr auto auto", gap: "6px", marginBottom: "12px" }}>
                  <input
                    placeholder="Username"
                    value={newUsername}
                    onChange={(e) => setNewUsername(e.target.value)}
                    required
                    style={{ background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "7px 8px", color: "#f8fafc", fontSize: "12px" }}
                  />
                  <input
                    type="password"
                    placeholder="Password"
                    value={newUserPw}
                    onChange={(e) => setNewUserPw(e.target.value)}
                    required
                    minLength={6}
                    style={{ background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "7px 8px", color: "#f8fafc", fontSize: "12px" }}
                  />
                  <select
                    value={newUserRole}
                    onChange={(e) => setNewUserRole(e.target.value as "analyst" | "admin")}
                    style={{ background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "7px 6px", color: "#f8fafc", fontSize: "12px" }}
                  >
                    <option value="analyst">analyst</option>
                    <option value="admin">admin</option>
                  </select>
                  <button type="submit" style={{ background: "#10b981", color: "#052e16", border: "none", borderRadius: "6px", padding: "7px 10px", fontSize: "12px", fontWeight: 700, cursor: "pointer" }}>
                    Add
                  </button>
                </form>
                {userMsg && <div style={{ fontSize: "12px", color: "#93c5fd", marginBottom: "8px" }}>{userMsg}</div>}
                <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                  {users.map((u) => (
                    <div key={u.username} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", background: "#0b0f17", border: "1px solid #1e293b", borderRadius: "6px", padding: "7px 10px", fontSize: "12px" }}>
                      <span>
                        <strong>{u.username}</strong> <span style={{ color: "#94a3b8" }}>({u.role})</span>
                      </span>
                      {u.username !== user.username && (
                        <button
                          onClick={() => handleDeleteUser(u.username)}
                          style={{ background: "transparent", border: "none", color: "#f87171", cursor: "pointer", fontSize: "12px" }}
                        >
                          Delete
                        </button>
                      )}
                    </div>
                  ))}
                </div>
                <div style={{ marginTop: "14px", paddingTop: "12px", borderTop: "1px solid #1e293b" }}>
                  <div style={{ fontSize: "12px", fontWeight: 600, color: "#cbd5e1", marginBottom: "8px" }}>Operations: Retention & Shift Digest</div>
                  <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center" }}>
                    <input type="number" min={1} value={keepDays} onChange={(e) => setKeepDays(Number(e.target.value) || 30)} style={{ width: "68px", background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "5px 8px", color: "#f8fafc", fontSize: "12px" }} />
                    <button type="button" onClick={async () => { const r = await fetch("/api/v1/retention/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ keep_days: keepDays, dry_run: true }) }); const d = await r.json(); setOpsMsg(`Dry run: ${d.expired?.length || 0} expired index(es).`); }} style={{ background: "#1e293b", color: "#cbd5e1", border: "1px solid #334155", borderRadius: "6px", padding: "5px 10px", fontSize: "11px", cursor: "pointer" }}>Dry Run</button>
                    <button type="button" onClick={async () => { const r = await fetch("/api/v1/retention/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ keep_days: keepDays, dry_run: false }) }); const d = await r.json(); setOpsMsg(`Pruned ${d.deleted?.length || 0} expired index(es).`); }} style={{ background: "#ef4444", color: "#fff", border: "none", borderRadius: "6px", padding: "5px 10px", fontSize: "11px", fontWeight: 600, cursor: "pointer" }}>Prune Old</button>
                    <button type="button" onClick={async () => { const r = await fetch("/api/v1/reports/digest", { method: "POST" }); const d = await r.json(); setOpsMsg(`Digest sent to ${d.sent}/${d.configured} webhook(s).`); }} style={{ background: "#3b82f6", color: "#fff", border: "none", borderRadius: "6px", padding: "5px 10px", fontSize: "11px", fontWeight: 600, cursor: "pointer" }}>Send Digest</button>
                  </div>
                  <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center", marginTop: "8px" }}>
                    <a href="/api/v1/admin/backup" download="logsentinel-backup.json" style={{ background: "#1e293b", color: "#38bdf8", border: "1px solid #334155", borderRadius: "6px", padding: "5px 10px", fontSize: "11px", fontWeight: 600, textDecoration: "none" }}>Export Backup</a>
                    <label style={{ background: "#1e293b", color: "#cbd5e1", border: "1px solid #334155", borderRadius: "6px", padding: "5px 10px", fontSize: "11px", cursor: "pointer" }}>
                      Restore JSON
                      <input type="file" accept=".json" style={{ display: "none" }} onChange={async (e) => {
                        const f = e.target.files?.[0]; if (!f) return;
                        try {
                          const body = await f.text();
                          const r = await fetch("/api/v1/admin/backup/restore", { method: "POST", headers: { "Content-Type": "application/json" }, body });
                          const d = await r.json();
                          setOpsMsg(r.ok ? `Restored: ${JSON.stringify(d.restored)}` : (d.detail || "Restore failed"));
                        } catch { setOpsMsg("Invalid JSON backup file"); }
                        e.target.value = "";
                      }} />
                    </label>
                  </div>
                  <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center", marginTop: "8px", fontSize: "11.5px", color: "#cbd5e1" }}>
                    <label><input type="checkbox" checked={schedRet} onChange={(e) => setSchedRet(e.target.checked)} /> Auto-Retain</label>
                    <label><input type="checkbox" checked={schedDig} onChange={(e) => setSchedDig(e.target.checked)} /> Auto-Digest (h)</label>
                    <input type="number" min={1} value={schedHours} onChange={(e) => setSchedHours(Number(e.target.value) || 24)} style={{ width: "54px", background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "3px 6px", color: "#f8fafc", fontSize: "11.5px" }} />
                    <button type="button" onClick={async () => {
                      const r = await fetch("/api/v1/admin/scheduler", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ retention_enabled: schedRet, keep_days: keepDays, digest_enabled: schedDig, digest_interval_hours: schedHours }) });
                      setOpsMsg(r.ok ? "Schedule saved." : "Failed to save schedule.");
                    }} style={{ background: "#10b981", color: "#052e16", border: "none", borderRadius: "6px", padding: "4px 9px", fontSize: "11px", fontWeight: 700, cursor: "pointer" }}>Save</button>
                    <button type="button" onClick={async () => {
                      const r = await fetch("/api/v1/admin/scheduler/run", { method: "POST" });
                      const d = await r.json();
                      setOpsMsg(r.ok ? `Ran: ${(d.ran || []).join(", ") || "none enabled"}` : "Run failed");
                    }} style={{ background: "#1e293b", color: "#cbd5e1", border: "1px solid #334155", borderRadius: "6px", padding: "4px 9px", fontSize: "11px", cursor: "pointer" }}>Run Now</button>
                  </div>
                  <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center", marginTop: "8px" }}>
                    <a href="/api/v1/reports/html" download="logsentinel-soc-report.html" style={{ background: "#1e293b", color: "#34d399", border: "1px solid #334155", borderRadius: "6px", padding: "4px 9px", fontSize: "11px", fontWeight: 600, textDecoration: "none" }}>HTML Report</a>
                    <button type="button" onClick={async () => {
                      const r = await fetch("/api/v1/admin/metrics");
                      if (r.ok) { const d = await r.json(); setMetricsText(`Uptime: ${d.uptime_sec}s | DB: ${d.meta_db_kb}KB | Rules: ${d.rules_count} | Agents: ${d.agents_count} | Suppressions: ${d.suppressions_count}`); }
                    }} style={{ background: "#1e293b", color: "#cbd5e1", border: "1px solid #334155", borderRadius: "6px", padding: "4px 9px", fontSize: "11px", cursor: "pointer" }}>Metrics</button>
                    <button type="button" onClick={async () => {
                      const r = await fetch("/api/v1/webhooks/deliveries?limit=5");
                      if (r.ok) { const d = await r.json(); setDeliveries(d.deliveries || []); }
                    }} style={{ background: "#1e293b", color: "#cbd5e1", border: "1px solid #334155", borderRadius: "6px", padding: "4px 9px", fontSize: "11px", cursor: "pointer" }}>Deliveries</button>
                  </div>
                  <div style={{ display: "flex", gap: "6px", alignItems: "center", marginTop: "8px" }}>
                    <select value={supScope} onChange={(e) => setSupScope(e.target.value)} style={{ background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "4px 6px", color: "#f8fafc", fontSize: "11px" }}>
                      <option value="host">host</option>
                      <option value="ip">ip</option>
                      <option value="rule">rule</option>
                      <option value="keyword">keyword</option>
                    </select>
                    <input value={supVal} onChange={(e) => setSupVal(e.target.value)} placeholder="Suppress value..." style={{ flex: 1, background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "4px 8px", color: "#f8fafc", fontSize: "11px" }} />
                    <button type="button" onClick={async () => {
                      if (!supVal.trim()) return;
                      const r = await fetch("/api/v1/suppressions", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ scope: supScope, value: supVal.trim() }) });
                      if (r.ok) {
                        setSupVal("");
                        const lr = await fetch("/api/v1/suppressions");
                        if (lr.ok) { const ld = await lr.json(); setSupList(ld.suppressions || []); }
                        setOpsMsg("Suppression added.");
                      }
                    }} style={{ background: "#f59e0b", color: "#0b0f17", border: "none", borderRadius: "6px", padding: "4px 9px", fontSize: "11px", fontWeight: 700, cursor: "pointer" }}>Silence</button>
                  </div>
                  {metricsText && <div style={{ fontSize: "11px", color: "#34d399", marginTop: "6px" }}>{metricsText}</div>}
                  {deliveries.length > 0 && (
                    <div style={{ fontSize: "11px", color: "#94a3b8", marginTop: "6px" }}>
                      {deliveries.map((d) => <div key={d.delivery_id}>{d.ok ? "OK" : "FAIL"} ({d.status_code}) - {d.title}</div>)}
                    </div>
                  )}
                  {supList.length > 0 && (
                    <div style={{ display: "flex", gap: "4px", flexWrap: "wrap", marginTop: "6px" }}>
                      {supList.map((s) => (
                        <span key={s.suppression_id} style={{ fontSize: "10.5px", padding: "2px 6px", borderRadius: "4px", background: "#0b0f17", border: "1px solid #334155", color: "#fbbf24" }}>
                          {s.scope}:{s.value} <button type="button" onClick={async () => { await fetch(`/api/v1/suppressions/${s.suppression_id}`, { method: "DELETE" }); setSupList((prev) => prev.filter((x) => x.suppression_id !== s.suppression_id)); }} style={{ background: "transparent", border: "none", color: "#f87171", cursor: "pointer", padding: 0 }}>x</button>
                        </span>
                      ))}
                    </div>
                  )}
                  <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center", marginTop: "8px", paddingTop: "8px", borderTop: "1px solid #1e293b" }}>
                    <input value={tenantName} onChange={(e) => setTenantName(e.target.value)} placeholder="New tenant name" style={{ background: "#0b0f17", color: "#e2e8f0", border: "1px solid #334155", borderRadius: "6px", padding: "4px 8px", fontSize: "11px" }} />
                    <button type="button" onClick={async () => {
                      if (!tenantName.trim()) return;
                      const r = await fetch("/api/v1/tenants", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: tenantName.trim() }) });
                      if (r.ok) {
                        const d = await r.json();
                        setTenantName("");
                        setOpsMsg(`Tenant created: ${d.tenant_id} | Key: ${d.api_key}`);
                        const lr = await fetch("/api/v1/tenants");
                        if (lr.ok) { const ld = await lr.json(); setTenantList(ld.tenants || []); }
                      }
                    }} style={{ background: "#1e293b", color: "#cbd5e1", border: "1px solid #334155", borderRadius: "6px", padding: "4px 9px", fontSize: "11px", cursor: "pointer" }}>Add Tenant</button>
                    <button type="button" onClick={async () => {
                      const lr = await fetch("/api/v1/tenants");
                      if (lr.ok) { const ld = await lr.json(); setTenantList(ld.tenants || []); }
                    }} style={{ background: "#1e293b", color: "#94a3b8", border: "1px solid #334155", borderRadius: "6px", padding: "4px 9px", fontSize: "11px", cursor: "pointer" }}>Load Tenants</button>
                  </div>
                  {tenantList.length > 0 && (
                    <div style={{ display: "flex", gap: "4px", flexWrap: "wrap", marginTop: "6px" }}>
                      {tenantList.map((tn) => (
                        <span key={tn.tenant_id} style={{ fontSize: "10.5px", padding: "2px 6px", borderRadius: "4px", background: "#0b0f17", border: "1px solid #334155", color: "#38bdf8" }}>{tn.tenant_id} ({tn.name})</span>
                      ))}
                    </div>
                  )}
                  {opsMsg && <div style={{ fontSize: "11.5px", color: "#93c5fd", marginTop: "6px" }}>{opsMsg}</div>}
                </div>
              </div>
            )}
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      <AnimatePresence>
        {showRules && (
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.14 }} style={{ position: "fixed", inset: 0, zIndex: 10000, background: "rgba(0,0,0,0.65)", display: "grid", placeItems: "center", padding: "16px", fontFamily: "system-ui, sans-serif" }}>
            <motion.div initial={{ opacity: 0, scale: 0.96, y: 8 }} animate={{ opacity: 1, scale: 1, y: 0 }} exit={{ opacity: 0, scale: 0.96, y: 8 }} transition={{ duration: 0.16, ease: EASE_OUT }} style={{ width: "100%", maxWidth: "660px", maxHeight: "88vh", overflowY: "auto", background: "#111827", border: "1px solid #1e293b", borderRadius: "12px", padding: "22px", color: "#e2e8f0" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "14px" }}>
                <div style={{ fontWeight: 700, fontSize: "16px" }}>Detection Rules & Sigma Import/Export</div>
                <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
                  <a href="/api/v1/rules/export?fmt=yaml" download="logsentinel-rules.yml" style={{ background: "#1e293b", border: "1px solid #334155", borderRadius: "6px", padding: "4px 10px", color: "#38bdf8", fontSize: "11px", fontWeight: 600, textDecoration: "none" }}>Export YAML</a>
                  <a href="/api/v1/rules/export?fmt=json" download="logsentinel-rules.json" style={{ background: "#1e293b", border: "1px solid #334155", borderRadius: "6px", padding: "4px 10px", color: "#cbd5e1", fontSize: "11px", fontWeight: 600, textDecoration: "none" }}>Export JSON</a>
                  <button onClick={() => setShowRules(false)} style={{ background: "transparent", border: "none", color: "#94a3b8", cursor: "pointer", fontSize: "18px", lineHeight: 1 }}>&times;</button>
                </div>
              </div>

              <form onSubmit={handleTestPattern} style={{ display: "flex", flexDirection: "column", gap: "6px", marginBottom: "14px", paddingBottom: "12px", borderBottom: "1px solid #1e293b" }}>
                <div style={{ fontSize: "12px", fontWeight: 600, color: "#94a3b8" }}>Regex Tester</div>
                <input value={testPattern} onChange={(e) => setTestPattern(e.target.value)} placeholder="Regex pattern" required style={{ background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "7px 9px", color: "#f8fafc", fontSize: "12px", fontFamily: "monospace" }} />
                <textarea rows={2} value={testSamples} onChange={(e) => setTestSamples(e.target.value)} placeholder="Sample log lines..." style={{ background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "7px 9px", color: "#f8fafc", fontSize: "11px", fontFamily: "monospace" }} />
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span style={{ fontSize: "12px", color: "#93c5fd" }}>{testResult}</span>
                  <button type="submit" style={{ background: "#3b82f6", color: "#fff", border: "none", borderRadius: "6px", padding: "6px 12px", fontSize: "12px", fontWeight: 600, cursor: "pointer" }}>Test Regex</button>
                </div>
              </form>

              {(!authRequired || user?.role === "admin") && (
                <form onSubmit={handleImportSigma} style={{ display: "flex", flexDirection: "column", gap: "6px", marginBottom: "14px", paddingBottom: "12px", borderBottom: "1px solid #1e293b" }}>
                  <div style={{ fontSize: "12px", fontWeight: 600, color: "#f472b6" }}>Import Sigma Rule (YAML / JSON)</div>
                  <textarea rows={4} value={sigmaText} onChange={(e) => setSigmaText(e.target.value)} placeholder={"title: Suspicious Encoded PowerShell\nlevel: critical\ntags:\n  - attack.t1059\ndetection:\n  selection:\n    CommandLine|contains: [-enc, DownloadString]"} required style={{ background: "#0b0f17", border: "1px solid #334155", borderRadius: "6px", padding: "7px 9px", color: "#f8fafc", fontSize: "11px", fontFamily: "monospace" }} />
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span style={{ fontSize: "12px", color: "#34d399" }}>{sigmaMsg}</span>
                    <button type="submit" style={{ background: "#ec4899", color: "#fff", border: "none", borderRadius: "6px", padding: "6px 12px", fontSize: "12px", fontWeight: 600, cursor: "pointer" }}>Import Sigma</button>
                  </div>
                </form>
              )}

              <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                {rulesList.map((r: any) => (
                  <div key={r.rule_id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", background: "#0b0f17", border: "1px solid #1e293b", borderRadius: "6px", padding: "7px 10px", fontSize: "12px", opacity: r.enabled === false ? 0.55 : 1 }}>
                    <div>
                      <strong>{r.title}</strong>{" "}
                      <span style={{ fontSize: "10px", color: "#fbbf24" }}>[{String(r.severity || "high").toUpperCase()}]</span>{" "}
                      {r.mitre_id && <span style={{ fontSize: "10px", padding: "1px 5px", borderRadius: "4px", background: "rgba(192,132,252,0.16)", color: "#c084fc" }}>{r.mitre_id}</span>}
                    </div>
                    {(!authRequired || user?.role === "admin") && (
                      <button onClick={() => handleToggleRule(r.rule_id, r.enabled === false)} style={{ background: "#1e293b", border: "1px solid #334155", borderRadius: "5px", color: r.enabled === false ? "#34d399" : "#94a3b8", cursor: "pointer", padding: "3px 8px", fontSize: "11px" }}>
                        {r.enabled === false ? "Enable" : "Disable"}
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
      {children}
    </MotionConfig>
  );
}
