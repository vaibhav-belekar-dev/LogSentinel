import { AnimatePresence, motion } from "framer-motion";
import { useEffect, useMemo, useRef, useState } from "react";

type Lvl = "FATAL" | "ERROR" | "WARN" | "INFO" | "DEBUG";
type PlatMode = "all" | "windows" | "linux";
interface LogEvent {
  event_id?: string; timestamp: string; severity?: string; level?: string;
  source?: string; service?: string; source_ip?: string; hostname?: string;
  platform?: string; status_code?: number; original_event_id?: number | string; message: string; _ts: number; _lvl: Lvl; _svc: string;
}
interface Incident {
  incident_id: string; title: string; severity: string; stages: string[];
  mitre?: string[]; event_count: number; evidence?: string[];
}
interface RuleItem { rule_id: string; title: string; severity: string; pattern: string; mitre_id?: string; mitre_tactic?: string; enabled?: boolean; }
interface WebhookItem { webhook_id: string; name: string; url: string; }
interface AgentItem { agent_id: string; hostname: string; platform: string; revoked?: boolean; }

const LVLS: Lvl[] = ["FATAL", "ERROR", "WARN", "INFO", "DEBUG"];
const COL: Record<Lvl, string> = { FATAL: "#F43F5E", ERROR: "#EF4444", WARN: "#F59E0B", INFO: "#10B981", DEBUG: "#64748B" };
const BG: Record<Lvl, string> = {
  FATAL: "rgba(244,63,94,0.18)", ERROR: "rgba(239,68,68,0.15)",
  WARN: "rgba(245,158,11,0.15)", INFO: "rgba(16,185,129,0.15)", DEBUG: "rgba(100,116,139,0.15)",
};

function normLvl(e: Partial<LogEvent>): Lvl {
  const s = String(e.level || e.severity || "INFO").toUpperCase();
  if (s === "CRITICAL" || s === "FATAL") return "FATAL";
  if (s === "HIGH" || s === "ERROR") return "ERROR";
  if (s === "MEDIUM" || s === "WARN" || s === "WARNING") return "WARN";
  if (s === "DEBUG") return "DEBUG";
  return "INFO";
}

const EASE_OUT: [number, number, number, number] = [0.16, 1, 0.3, 1];

function AnimatedNumber({ value, decimals = 0, suffix = "" }: { value: number; decimals?: number; suffix?: string }) {
  const [display, setDisplay] = useState(value);
  const prevRef = useRef(value);

  useEffect(() => {
    const start = prevRef.current;
    const diff = value - start;
    if (Math.abs(diff) < 0.001) {
      setDisplay(value);
      return;
    }
    const reduced = typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced) {
      prevRef.current = value;
      setDisplay(value);
      return;
    }
    let raf = 0;
    const t0 = performance.now();
    const dur = 280;
    const step = (now: number) => {
      const p = Math.min(1, (now - t0) / dur);
      const eased = 1 - Math.pow(1 - p, 3);
      setDisplay(start + diff * eased);
      if (p < 1) {
        raf = requestAnimationFrame(step);
      } else {
        prevRef.current = value;
      }
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [value]);

  return <>{decimals > 0 ? display.toFixed(decimals) : Math.round(display)}{suffix}</>;
}

export default function App() {
  const [raw, setRaw] = useState<LogEvent[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [suppressedCount, setSuppressedCount] = useState(0);
  const [alertsOn, setAlertsOn] = useState(() => localStorage.getItem('ls_alerts') === 'true');
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [explainRes, setExplainRes] = useState<any>(null);
  const [explainLoading, setExplainLoading] = useState(false);
  const [simLoading, setSimLoading] = useState(false);
  const [auditdOpen, setAuditdOpen] = useState(false);
  const [auditdHost, setAuditdHost] = useState('linux-host');
  const [auditdRaw, setAuditdRaw] = useState('');
  const [auditdMsg, setAuditdMsg] = useState('');
  const [dedupBadge, setDedupBadge] = useState("");
  const [uploadFindings, setUploadFindings] = useState<Array<{rule_id:string;title:string;severity:string;count:number;mitre_id?:string|null}> | null>(null);
  const [whDeliveries, setWhDeliveries] = useState<Array<{ id?: number; url?: string; title?: string; status_code?: number; created_at?: string }> | null>(null);
  const [agentMsg, setAgentMsg] = useState<{ text: string; isErr?: boolean } | null>(null);
  const [explainErr, setExplainErr] = useState('');
  const seenIncRef = useRef<Set<string>>(new Set());
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [webhooks, setWebhooks] = useState<WebhookItem[]>([]);
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [hosts, setHosts] = useState<{ hostname: string; platform: string; status: string; risk_score: number; risk_level: string; event_count: number; malicious_ip_hits: number }[]>([]);
  const [dedupOn, setDedupOn] = useState(false);
  const [osStatus, setOsStatus] = useState("checking...");
  const [platMode, setPlatMode] = useState<PlatMode>("all");
  const [query, setQuery] = useState("");
  const [facetQ, setFacetQ] = useState("");
  const [range, setRange] = useState("all");
  const [selLvls, setSelLvls] = useState<Set<Lvl>>(new Set());
  const [selSvcs, setSelSvcs] = useState<Set<string>>(new Set());
  const [selCodes, setSelCodes] = useState<Set<string>>(new Set());
  const [hiddenLvls, setHiddenLvls] = useState<Set<Lvl>>(new Set());
  const [chartType, setChartType] = useState<"bar" | "line" | "donut">(() => {
    try { const v = localStorage.getItem("ls_chart"); return (v === "line" || v === "donut") ? v : "bar"; } catch { return "bar"; }
  });
  const [useRate, setUseRate] = useState(false);
  const [zoom, setZoom] = useState<[number, number] | null>(null);
  const [drag, setDrag] = useState<[number, number] | null>(null);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [live, setLive] = useState(false);
  const [sideOpen, setSideOpen] = useState(() => { try { return localStorage.getItem("ls_side_open") !== "0"; } catch { return true; } });
  const [sideW, setSideW] = useState(() => { try { return Number(localStorage.getItem("ls_side_w")) || 248; } catch { return 248; } });
  const [leftPct, setLeftPct] = useState(() => { try { return Number(localStorage.getItem("ls_left_pct")) || 70; } catch { return 70; } });
  const [theme, setTheme] = useState<"dark" | "light">(() => { try { return localStorage.getItem("ls_theme") === "light" ? "light" : "dark"; } catch { return "dark"; } });
  const [rMode, setRMode] = useState<"side" | "grid" | null>(null);
  const [selected, setSelected] = useState<LogEvent | Incident | null>(null);
  const [upPlat, setUpPlat] = useState("linux");
  const [rTitle, setRTitle] = useState("");
  const [rSev, setRSev] = useState("high");
  const [rPat, setRPat] = useState("");
  const [rMitre, setRMitre] = useState("");
  const [whName, setWhName] = useState("");
  const [whUrl, setWhUrl] = useState("");
  const [demoLoading, setDemoLoading] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [copiedJson, setCopiedJson] = useState(false);
  const [exportedFmt, setExportedFmt] = useState<"json" | "csv" | null>(null);
  const [liveAlert, setLiveAlert] = useState<{ title: string; lvl: Lvl } | null>(null);
  const [ipIntel, setIpIntel] = useState<{ ip: string; scope?: string; asn?: string; org?: string; region?: string; is_malicious?: boolean; threat_label?: string; threat_severity?: string } | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const queryRef = useRef<HTMLInputElement>(null);
  const gridRef = useRef<HTMLDivElement>(null);

  async function fetchAll() {
    try {
      const h = await (await fetch("/api/v1/health")).json();
      setOsStatus(h.opensearch);
      const ev = await (await fetch("/api/v1/events?limit=500")).json();
      setRaw((ev.events || []).map((e: LogEvent) => ({ ...e, _ts: Date.parse(e.timestamp) || Date.now(), _lvl: normLvl(e), _svc: e.service || e.source || "system" })));
      const incData = await (await fetch("/api/v1/incidents")).json();
      setIncidents(incData.incidents || []);
      setSuppressedCount(incData.suppressed_count || 0);
      const fresh: Incident[] = incData.incidents || [];
      if (seenIncRef.current.size > 0 && alertsOn && typeof Notification !== 'undefined' && Notification.permission === 'granted') {
        fresh.filter((x) => !seenIncRef.current.has(x.incident_id)).forEach((x) => {
          new Notification('LogSentinel Incident', { body: x.title });
        });
      }
      fresh.forEach((x) => seenIncRef.current.add(x.incident_id));
      setRules((await (await fetch("/api/v1/rules")).json()).rules || []);
      setWebhooks((await (await fetch("/api/v1/webhooks")).json()).webhooks || []);
      setAgents((await (await fetch("/api/v1/agents")).json()).agents || []);
      fetch("/api/v1/hosts").then((r) => (r.ok ? r.json() : { hosts: [] })).then((d) => setHosts(d.hosts || [])).catch(() => {});
    } catch { setOsStatus("unreachable"); }
  }

  useEffect(() => {
    fetch("/api/v1/config").then(r => r.json()).then(c => { if (c.default_mode === "windows" || c.default_mode === "linux") { setPlatMode(c.default_mode); setUpPlat(c.default_mode); } }).catch(() => {});
    fetchAll();
  }, []);
  useEffect(() => {
    const ip = selected && "source_ip" in selected ? selected.source_ip : "";
    setExplainRes(null);
    setExplainErr('');
    if (!ip) { setIpIntel(null); return; }
    let cancelled = false;
    fetch(`/api/v1/intel/lookup?ip=${encodeURIComponent(ip)}`)
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => { if (!cancelled) setIpIntel(d); })
      .catch(() => { if (!cancelled) setIpIntel(null); });
    return () => { cancelled = true; };
  }, [selected]);
  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try { localStorage.setItem("ls_theme", theme); } catch {}
  }, [theme]);
  useEffect(() => {
    try {
      localStorage.setItem("ls_chart", chartType);
      localStorage.setItem("ls_side_open", sideOpen ? "1" : "0");
      localStorage.setItem("ls_side_w", String(Math.round(sideW)));
      localStorage.setItem("ls_left_pct", String(Math.round(leftPct)));
    } catch {}
  }, [chartType, sideOpen, sideW, leftPct]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { setSelected(null); return; }
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || e.ctrlKey || e.metaKey || e.altKey) return;
      if (e.key === "/") { e.preventDefault(); queryRef.current?.focus(); }
      else if (e.key.toLowerCase() === "l") { setLive((v) => !v); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  useEffect(() => {
    if (!live) return;
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws/events`);
    ws.onmessage = (m) => {
      try {
        const msg = JSON.parse(m.data);
        if (msg.events) {
          const inc: LogEvent[] = msg.events.map((e: LogEvent) => ({ ...e, _ts: Date.parse(e.timestamp) || Date.now(), _lvl: normLvl(e), _svc: e.service || e.source || "system" }));
          setRaw((prev) => [...inc, ...prev].slice(0, 1000));
          const crit = inc.find((e) => e._lvl === "FATAL" || e._lvl === "ERROR");
          if (crit) {
            setLiveAlert({ title: `${crit._lvl}: ${(crit.message || "").slice(0, 72)}`, lvl: crit._lvl });
            setTimeout(() => setLiveAlert(null), 4000);
          }
          fetch('/api/v1/incidents').then((r) => r.json()).then((d) => {
            setIncidents(d.incidents || []);
            setSuppressedCount(d.suppressed_count || 0);
          }).catch(() => {});
        }
      } catch {}
    };
    const id = setInterval(fetchAll, 10000);
    return () => { ws.close(); clearInterval(id); };
  }, [live]);

  useEffect(() => {
    const onMove = (e: MouseEvent) => {
      if (rMode === "side") setSideW(Math.min(420, Math.max(170, e.clientX)));
      else if (rMode === "grid" && gridRef.current) {
        const r = gridRef.current.getBoundingClientRect();
        setLeftPct(Math.min(82, Math.max(40, ((e.clientX - r.left) / r.width) * 100)));
      }
    };
    const onUp = () => setRMode(null);
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => { window.removeEventListener("mousemove", onMove); window.removeEventListener("mouseup", onUp); };
  }, [rMode]);

  function loadDemo() {
    const now = Date.now(), svcs = ["auth-service", "payment-gateway", "api-edge", "worker-node"], ips = ["203.0.113.42", "198.51.100.77", "10.0.0.14", "172.16.0.8"];
    const msgs: [Lvl, number, string][] = [
      ["INFO", 200, "GET /api/v1/health 200 OK"], ["DEBUG", 200, "Cache lookup hit"],
      ["WARN", 429, "Rate limit approaching"], ["WARN", 401, "Failed password for invalid user admin"],
      ["ERROR", 500, "Upstream payment timeout 3000ms"], ["FATAL", 503, "Redis connection pool exhausted"],
    ];
    setRaw(Array.from({ length: 170 }, (_, i) => {
      const gap = i > 60 && i < 76 ? 450000 : 0, ts = now - (170 - i) * 18000 - gap;
      const p = msgs[i % 19 === 0 ? 5 : i % 7 === 0 ? 4 : i % 4 === 0 ? 2 : i % 6 === 0 ? 3 : i % 5 === 0 ? 1 : 0];
      return { event_id: `demo-${i}`, timestamp: new Date(ts).toISOString(), _ts: ts, _lvl: p[0], _svc: svcs[i % svcs.length], status_code: p[1], source_ip: ips[i % ips.length], hostname: "prod-node-01", platform: i % 2 ? "linux" : "windows", message: p[2] };
    }));
    setZoom(null);
  }

  const visible = useMemo(() => {
    const now = Date.now(), rms = ({ "15m": 900e3, "1h": 3600e3, "6h": 21600e3, "24h": 86400e3, "7d": 7 * 86400e3 } as Record<string, number>)[range];
    const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const base = platMode === "all" ? raw : raw.filter((e) => (e.platform || "linux").toLowerCase() === platMode);
    return base.filter((e) => {
      if (hiddenLvls.has(e._lvl)) return false;
      if (selLvls.size && !selLvls.has(e._lvl)) return false;
      if (selSvcs.size && !selSvcs.has(e._svc)) return false;
      if (selCodes.size && !selCodes.has(String(e.status_code || ""))) return false;
      if (rms && now - e._ts > rms) return false;
      if (zoom && (e._ts < zoom[0] || e._ts > zoom[1])) return false;
      for (const t of terms) {
        if (t === "and") continue;
        if (t.startsWith("level:") && e._lvl.toLowerCase() !== t.slice(6)) return false;
        else if (t.startsWith("service:") && !e._svc.toLowerCase().includes(t.slice(8))) return false;
        else if (t.startsWith("ip:") && !(e.source_ip || "").includes(t.slice(3))) return false;
        else if (t.startsWith("status:") && String(e.status_code || "") !== t.slice(7)) return false;
        else if (!t.includes(":") && !`${e.message} ${e._svc} ${e.source_ip || ""}`.toLowerCase().includes(t)) return false;
      }
      return true;
    });
  }, [raw, platMode, query, range, selLvls, selSvcs, selCodes, hiddenLvls, zoom]);

  const { buckets, maxVal, stepSec } = useMemo(() => {
    if (!visible.length) return { buckets: [], maxVal: 1, stepSec: 1 };
    const ts = visible.map((e) => e._ts), minT = zoom ? zoom[0] : Math.min(...ts), maxT = zoom ? zoom[1] : Math.max(...ts);
    const n = 50, step = Math.max(10000, maxT - minT) / n, sSec = Math.max(1, step / 1000);
    const b = Array.from({ length: n }, (_, i) => ({ start: minT + i * step, end: minT + (i + 1) * step, total: 0, cnt: { FATAL: 0, ERROR: 0, WARN: 0, INFO: 0, DEBUG: 0 } as Record<Lvl, number> }));
    for (const e of visible) {
      const idx = Math.min(n - 1, Math.max(0, Math.floor((e._ts - minT) / step)));
      b[idx].total++; b[idx].cnt[e._lvl]++;
    }
    const mv = Math.max(1, ...b.map((x) => (useRate ? x.total / sSec : x.total)));
    return { buckets: b, maxVal: mv, stepSec: sSec };
  }, [visible, zoom, useRate]);

  const lvlCounts = useMemo(() => {
    const c: Record<Lvl, number> = { FATAL: 0, ERROR: 0, WARN: 0, INFO: 0, DEBUG: 0 };
    raw.forEach((e) => c[e._lvl]++);
    return c;
  }, [raw]);
  const svcCounts = useMemo(() => {
    const c: Record<string, number> = {};
    raw.forEach((e) => { c[e._svc] = (c[e._svc] || 0) + 1; });
    return Object.entries(c).sort((a, b) => b[1] - a[1]).slice(0, 8);
  }, [raw]);
  const codeCounts = useMemo(() => {
    const c: Record<string, number> = {};
    raw.forEach((e) => { if (e.status_code) c[String(e.status_code)] = (c[String(e.status_code)] || 0) + 1; });
    return Object.entries(c).sort((a, b) => b[1] - a[1]);
  }, [raw]);
  const topIps = useMemo(() => {
    const c: Record<string, number> = {};
    visible.forEach((e) => { if (e.source_ip) c[e.source_ip] = (c[e.source_ip] || 0) + 1; });
    return Object.entries(c).sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [visible]);

  const errCount = visible.filter((e) => e._lvl === "ERROR" || e._lvl === "FATAL").length;
  const times = visible.map((e) => e._ts);
  const spanSec = times.length > 1 ? Math.max(1, (Math.max(...times) - Math.min(...times)) / 1000) : 1;
  const maxLvl = Math.max(1, ...Object.values(lvlCounts));

  function exportFile(fmt: "json" | "csv") {
    if (!visible.length) return;
    const text = fmt === "json" ? JSON.stringify(visible, null, 2) :
      [["timestamp", "_lvl", "_svc", "source_ip", "status_code", "message"].join(","), ...visible.map((e) => [e.timestamp, e._lvl, e._svc, e.source_ip || "", e.status_code || "", `"${e.message.replaceAll('"', '""')}"`].join(","))].join("\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: fmt === "json" ? "application/json" : "text/csv" }));
    a.download = `logsentinel-events.${fmt}`; a.click();
    setExportedFmt(fmt);
    setTimeout(() => setExportedFmt((cur) => (cur === fmt ? null : cur)), 1400);
  }

  return (
    <div style={{ minHeight: "100vh", background: "var(--bg-canvas)", color: "var(--text-primary)" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "10px 20px", background: "var(--bg-surface)", borderBottom: "1px solid var(--border-subtle)", flexWrap: "wrap", gap: 10 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <button onClick={() => setSideOpen(!sideOpen)} style={{ background: "var(--bg-elevated)", color: "var(--text-primary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "6px 10px", cursor: "pointer" }}>&#9776;</button>
          <strong style={{ fontSize: 17 }}>LogSentinel SIEM (React)</strong>
          <span style={{ fontSize: 11, padding: "3px 9px", borderRadius: 999, background: "rgba(16,185,129,0.15)", color: "#10B981", border: "1px solid rgba(16,185,129,0.3)" }}>OpenSearch: {osStatus}</span>
          <div style={{ display: "flex", gap: 4, background: "var(--bg-canvas)", padding: 3, borderRadius: 8, border: "1px solid var(--border-subtle)" }}>{([["all","All SIEM"],["windows","Windows"],["linux","Linux"]] as const).map(([m,lbl])=>(<button key={m} onClick={()=>{setPlatMode(m);if(m!=="all")setUpPlat(m);}} style={{position:"relative",padding:"5px 10px",fontSize:12,fontWeight:700,borderRadius:6,cursor:"pointer",border:"none",background:"transparent",color:platMode===m?"var(--bg-canvas)":"var(--text-secondary)"}}>{platMode===m&&<motion.span layoutId="platPill" transition={{duration:0.18,ease:EASE_OUT}} style={{position:"absolute",inset:0,borderRadius:6,background:"var(--accent-primary)",zIndex:0}}/>}<span style={{position:"relative",zIndex:1}}>{lbl}</span></button>))}</div>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <motion.button whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))} title="Toggle Dark/Light Theme" style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "7px 10px", cursor: "pointer", fontSize: 12 }}>{theme === "dark" ? "Light" : "Dark"}</motion.button>
          <motion.button whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} disabled={demoLoading} onClick={async () => { setDemoLoading(true); try { await loadDemo(); } finally { setDemoLoading(false); } }} style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "7px 10px", cursor: demoLoading ? "wait" : "pointer", opacity: demoLoading ? 0.75 : 1 }}>{demoLoading ? "Loading..." : "Load Demo Stream"}</motion.button>
          <motion.button whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} disabled={simLoading} onClick={async () => {
            setSimLoading(true);
            try {
              const r = await fetch("/api/v1/demo/simulate-attack", { method: "POST" });
              if (!r.ok) { const d = await r.json().catch(() => ({})); alert(d.detail || `Simulation failed (${r.status})`); return; }
              await fetchAll();
            } finally { setSimLoading(false); }
          }} style={{ background: "rgba(239,68,68,0.14)", color: "#f87171", border: "1px solid rgba(239,68,68,0.4)", borderRadius: 6, padding: "7px 10px", cursor: simLoading ? "wait" : "pointer", fontWeight: 600 }}>{simLoading ? "Simulating..." : "Simulate Attack"}</motion.button>
          <motion.button whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={() => window.open("/api/v1/reports/html", "_blank", "noopener,noreferrer")} style={{ background: "rgba(16,185,129,0.14)", color: "#34d399", border: "1px solid rgba(16,185,129,0.4)", borderRadius: 6, padding: "7px 10px", cursor: "pointer", fontWeight: 600 }}>Shift Report</motion.button>
          <motion.button onClick={() => setAuditdOpen(v => !v)} style={{ background: 'rgba(168,85,247,0.14)', color: '#c084fc', border: '1px solid rgba(168,85,247,0.4)', borderRadius: 6, padding: '7px 10px', cursor: 'pointer', fontWeight: 600 }}>Paste auditd</motion.button>
          <motion.button onClick={async () => { const r = await fetch('/api/v1/events/dedup?limit=500'); if (!r.ok) return; const j = await r.json(); const c = j.unique_count ?? (j.events ? j.events.length : 0); setDedupBadge(c + ' unique'); }} style={{ background: 'var(--bg-elevated)', color: 'var(--text-secondary)', border: '1px solid var(--border-strong)', borderRadius: 6, padding: '7px 10px', cursor: 'pointer', fontWeight: 600 }}>{dedupBadge || 'Dedup Check'}</motion.button>
          <form onSubmit={async (e) => { e.preventDefault(); const f = fileRef.current?.files?.[0]; if (!f || uploading) return; setUploading(true); try { const fd = new FormData(); fd.append("file", f); fd.append("platform", upPlat); const ur = await fetch("/api/v1/logs/upload", { method: "POST", body: fd }); const ud = await ur.json().catch(() => ({})); if (ur.ok) setUploadFindings(ud.findings || []); await fetchAll(); } finally { setUploading(false); } }} style={{ display: "flex", gap: 6, alignItems: "center" }}>
            <select value={upPlat} onChange={(e) => setUpPlat(e.target.value)} style={{ background: "var(--bg-input)", color: "var(--text-primary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "6px 8px" }}><option value="linux">Linux</option><option value="windows">Windows</option></select>
            <input ref={fileRef} type="file" required style={{ background: "var(--bg-input)", color: "var(--text-primary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: 4, fontSize: 12 }} />
            <motion.button whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} type="submit" disabled={uploading} style={{ background: "var(--accent-primary)", color: "var(--bg-canvas)", fontWeight: 700, border: "none", borderRadius: 6, padding: "7px 11px", cursor: uploading ? "wait" : "pointer", opacity: uploading ? 0.8 : 1 }}>{uploading ? "Analyzing..." : "Upload & Analyze"}</motion.button>
          </form>
        </div>
      </header>
      {uploadFindings !== null && (
        <div style={{ padding: "8px 16px", background: "var(--bg-surface)", borderBottom: "1px solid var(--border-subtle)", display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center", fontSize: 12 }}>
          <b>Upload Findings:</b>
          {uploadFindings.length === 0 ? <span style={{ color: "var(--text-muted)" }}>No threats detected</span> : uploadFindings.map((f, i) => (
            <span key={f.rule_id + i} style={{ padding: "2px 8px", borderRadius: 5, fontWeight: 600, background: f.severity === "CRITICAL" ? "rgba(244,63,94,0.18)" : f.severity === "HIGH" ? "rgba(239,68,68,0.15)" : f.severity === "MEDIUM" ? "rgba(245,158,11,0.15)" : "rgba(16,185,129,0.15)", color: f.severity === "CRITICAL" ? "#fb7185" : f.severity === "HIGH" ? "#f87171" : f.severity === "MEDIUM" ? "#fbbf24" : "#34d399" }}>
              {f.severity}: {f.title}{f.mitre_id ? ` [${f.mitre_id}]` : ""} (x{f.count})
            </span>
          ))}
          <button type="button" onClick={() => setUploadFindings(null)} style={{ marginLeft: "auto", background: "transparent", color: "var(--text-muted)", border: "1px solid var(--border-strong)", borderRadius: 4, padding: "2px 6px", cursor: "pointer", fontSize: 11 }}>Dismiss</button>
        </div>
      )}
      {auditdOpen && (<div style={{ padding: '10px 16px', background: 'var(--bg-surface)', borderBottom: '1px solid var(--border-subtle)', display: 'flex', flexDirection: 'column', gap: 6 }}><div style={{ display: 'flex', gap: 8, alignItems: 'center' }}><b style={{ fontSize: 12.5 }}>Ingest Raw Linux auditd Lines</b><input value={auditdHost} onChange={(e) => setAuditdHost(e.target.value)} placeholder='Hostname' style={{ background: 'var(--bg-input)', color: 'var(--text-primary)', border: '1px solid var(--border-strong)', borderRadius: 6, padding: '4px 8px', fontSize: 12 }} /><button type='button' onClick={async () => { const r = await fetch('/api/v1/logs/auditd', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ hostname: auditdHost, raw: auditdRaw }) }); const j = await r.json().catch(() => ({})); setAuditdMsg(r.ok ? 'Parsed ' + (j.parsed ?? 0) + ' / Indexed ' + (j.indexed ?? 0) : (j.detail || 'Failed')); if (r.ok && (j.indexed ?? 0) > 0) fetchAll(); }} style={{ background: 'var(--accent-primary)', color: 'var(--bg-canvas)', fontWeight: 700, border: 'none', borderRadius: 6, padding: '5px 12px', cursor: 'pointer', fontSize: 12 }}>Ingest</button><button type='button' onClick={() => setAuditdOpen(false)} style={{ background: 'transparent', color: 'var(--text-muted)', border: '1px solid var(--border-strong)', borderRadius: 6, padding: '4px 8px', cursor: 'pointer', fontSize: 12 }}>Close</button>{auditdMsg && <span style={{ fontSize: 12, color: '#6ee7b7' }}>{auditdMsg}</span>}</div><textarea value={auditdRaw} onChange={(e) => setAuditdRaw(e.target.value)} rows={3} placeholder='type=USER_AUTH msg=audit(...) ...' style={{ background: 'var(--bg-input)', color: 'var(--text-primary)', border: '1px solid var(--border-strong)', borderRadius: 6, padding: 8, fontSize: 12, fontFamily: 'monospace' }} /></div>)}

      <div style={{ display: "flex", minHeight: "calc(100vh - 54px)" }}>
        <AnimatePresence initial={false}>
        {sideOpen && (
          <motion.div initial={{ opacity: 0, width: 0 }} animate={{ opacity: 1, width: sideW + 10 }} exit={{ opacity: 0, width: 0 }} transition={{ duration: 0.22, ease: EASE_OUT }} style={{ display: "flex", flexShrink: 0, overflow: "hidden" }}>
            <aside style={{ width: sideW, flexShrink: 0, background: "var(--bg-surface)", borderRight: "1px solid var(--border-subtle)", padding: 14 }}>
              <input value={facetQ} onChange={(e) => setFacetQ(e.target.value)} placeholder="Filter facets..." style={{ width: "100%", marginBottom: 12, background: "var(--bg-input)", color: "var(--text-primary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "6px 8px" }} />
              <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-muted)", marginBottom: 8 }}>LOG LEVEL (CLICK TO FILTER)</div>
              {LVLS.filter((l) => lvlCounts[l] > 0 && (!facetQ || l.toLowerCase().includes(facetQ.toLowerCase()))).map((l) => {
                const next = new Set(selLvls);
                return (
                  <motion.div key={l} whileHover={{ x: 3 }} transition={{ duration: 0.14, ease: EASE_OUT }} onClick={() => { if (next.has(l)) next.delete(l); else next.add(l); setSelLvls(next); }} style={{ padding: 6, borderRadius: 6, cursor: "pointer", marginBottom: 5, border: `1px solid ${selLvls.has(l) ? COL[l] : "transparent"}`, background: selLvls.has(l) ? "var(--bg-elevated)" : "transparent" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <span style={{ background: BG[l], color: COL[l], padding: "2px 7px", borderRadius: 4, fontSize: 10.5, fontWeight: 700 }}>{l}</span>
                      <span className="mono" style={{ color: "var(--text-muted)", fontSize: 11 }}>{lvlCounts[l]}</span>
                    </div>
                    <div style={{ height: 5, background: "var(--bg-canvas)", borderRadius: 3, marginTop: 5 }}><div style={{ height: "100%", width: `${Math.round((lvlCounts[l] / maxLvl) * 100)}%`, background: COL[l], borderRadius: 3, transition: "width 300ms cubic-bezier(0.16, 1, 0.3, 1)" }} /></div>
                  </motion.div>
                );
              })}
              <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-muted)", margin: "14px 0 6px" }}>SERVICE / SOURCE</div>
              {svcCounts.filter(([s]) => !facetQ || s.toLowerCase().includes(facetQ.toLowerCase())).map(([svc, cnt]) => (
                <motion.label key={svc} whileHover={{ x: 2 }} transition={{ duration: 0.14, ease: EASE_OUT }} style={{ display: "flex", justifyContent: "space-between", padding: "3px 4px", cursor: "pointer", color: "var(--text-secondary)", fontSize: 12.5, opacity: selSvcs.size > 0 && !selSvcs.has(svc) ? 0.55 : 1 }}>
                  <span><input type="checkbox" checked={selSvcs.has(svc)} onChange={() => { const n = new Set(selSvcs); if (n.has(svc)) n.delete(svc); else n.add(svc); setSelSvcs(n); }} /> {svc}</span>
                  <span className="mono" style={{ color: "var(--text-muted)", fontSize: 11 }}>{cnt}</span>
                </motion.label>
              ))}
              {codeCounts.length > 0 && <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-muted)", margin: "14px 0 6px" }}>STATUS CODE</div>}
              {codeCounts.map(([code, cnt]) => (
                <motion.label key={code} whileHover={{ x: 2 }} transition={{ duration: 0.14, ease: EASE_OUT }} style={{ display: "flex", justifyContent: "space-between", padding: "3px 4px", cursor: "pointer", color: "var(--text-secondary)", fontSize: 12.5, opacity: selCodes.size > 0 && !selCodes.has(code) ? 0.55 : 1 }}>
                  <span><input type="checkbox" checked={selCodes.has(code)} onChange={() => { const n = new Set(selCodes); if (n.has(code)) n.delete(code); else n.add(code); setSelCodes(n); }} /> {code}</span>
                  <span className="mono" style={{ color: "var(--text-muted)", fontSize: 11 }}>{cnt}</span>
                </motion.label>
              ))}
            </aside>
            <div onMouseDown={(e) => { e.preventDefault(); setRMode("side"); }} style={{ width: 10, cursor: "col-resize", display: "flex", alignItems: "center", justifyContent: "center", color: "var(--text-dim)", background: "var(--bg-canvas)", borderLeft: "1px solid var(--border-subtle)", borderRight: "1px solid var(--border-subtle)", userSelect: "none" }}>&harr;</div>
          </motion.div>
        )}
        </AnimatePresence>

        <main style={{ flex: 1, minWidth: 0, padding: "16px 20px", display: "flex", flexDirection: "column", gap: 14 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4,1fr)", gap: 12 }}>
            <div className="kpi-card" style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 8, padding: "12px 14px" }}><div style={{ color: "var(--text-muted)", fontSize: 11.5 }}>Total Events</div><strong className="mono" style={{ fontSize: 20 }}><AnimatedNumber value={visible.length} /></strong></div>
            <div className="kpi-card" style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 8, padding: "12px 14px" }}><div style={{ color: "var(--text-muted)", fontSize: 11.5 }}>Error Rate (%)</div><strong className="mono" style={{ fontSize: 20, color: "var(--level-error)" }}><AnimatedNumber value={visible.length ? (errCount / visible.length) * 100 : 0} decimals={1} suffix="%" /></strong></div>
            <div className="kpi-card" style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 8, padding: "12px 14px" }}><div style={{ color: "var(--text-muted)", fontSize: 11.5 }}>Events / sec</div><strong className="mono" style={{ fontSize: 20, color: "var(--accent-primary)" }}><AnimatedNumber value={visible.length / spanSec} decimals={2} /></strong></div>
            <div className={`kpi-card ${incidents.length > 0 ? "kpi-alert-pulse" : ""}`} style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 8, padding: "12px 14px" }}><div style={{ color: "var(--text-muted)", fontSize: 11.5 }}>Correlated Incidents</div><strong className="mono" style={{ fontSize: 20, color: incidents.length > 0 ? "#fbbf24" : undefined }}><AnimatedNumber value={incidents.length} /></strong></div>
          </div>

          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 8, padding: "10px 12px" }}>
            <input ref={queryRef} className="mono" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Press / to search: level:ERROR AND service:auth-service..." style={{ flex: 1, minWidth: 180, background: "var(--bg-input)", color: "var(--text-primary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "7px 10px" }} />
            {query.trim().length > 0 && /\b(host|hostname|ip|severity|level|service|platform):\S+/i.test(query) && (
              <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', alignItems: 'center', width: '100%' }}>
                {(query.match(/\b(host|hostname|ip|severity|level|service|platform):\S+/gi) || []).map((tok) => (
                  <span key={tok} className='mono' style={{ fontSize: 11, padding: '2px 6px', borderRadius: 999, background: 'var(--bg-elevated)', border: '1px solid var(--border-strong)', color: 'var(--accent-primary)', display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                    {tok}
                    <button onClick={() => setQuery(query.replace(tok, '').replace(/\bAND\b\s*/gi, '').replace(/\s+/g, ' ').trim())} style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', padding: 0, lineHeight: 1 }}>&times;</button>
                  </span>
                ))}
              </div>
            )}
            <select value={range} onChange={(e) => { setRange(e.target.value); setZoom(null); }} style={{ background: "var(--bg-input)", color: "var(--text-primary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "7px 10px" }}>
              <option value="all">All Time</option><option value="15m">Last 15m</option><option value="1h">Last 1h</option><option value="6h">Last 6h</option><option value="24h">Last 24h</option><option value="7d">Last 7d</option>
            </select>
            <button onClick={() => setUseRate(!useRate)} style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "7px 10px", cursor: "pointer" }}>{useRate ? "Y: Rate (ev/s)" : "Y: Count"}</button>
            {zoom && <button onClick={() => setZoom(null)} style={{ background: "var(--bg-elevated)", color: "var(--text-primary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "7px 10px", cursor: "pointer" }}>Reset Zoom</button>}
            <button onClick={() => { setQuery(""); setSelLvls(new Set()); setSelSvcs(new Set()); setSelCodes(new Set()); setHiddenLvls(new Set()); setZoom(null); }} style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "7px 10px", cursor: "pointer" }}>Reset</button>
            <button onClick={() => setLive(!live)} style={{ background: live ? "rgba(16,185,129,0.18)" : "var(--bg-elevated)", color: live ? "#10B981" : "var(--text-secondary)", border: `1px solid ${live ? "#10B981" : "var(--border-strong)"}`, borderRadius: 6, padding: "7px 10px", cursor: "pointer", display: "inline-flex", alignItems: "center", gap: 6 }}>
              {live && <span className="pulse" />}{live ? "Live Tail: WS ON" : "Live Tail: OFF"}
            </button>
            <span title={`OpenSearch: ${osStatus || 'checking'}`} style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 11, padding: '4px 8px', borderRadius: 999, border: '1px solid var(--border-strong)', background: 'var(--bg-elevated)', color: osStatus === 'reachable' || osStatus === 'green' || osStatus === 'yellow' ? '#10B981' : '#f87171' }}>
              <span style={{ width: 6, height: 6, borderRadius: '50%', background: 'currentColor' }} />
              {osStatus && osStatus !== 'unreachable' ? 'API Online' : 'API Offline'}
            </span>
            <button onClick={async () => {
              const next = !alertsOn;
              if (next && typeof Notification !== 'undefined' && Notification.permission === 'default') {
                await Notification.requestPermission();
              }
              setAlertsOn(next);
              localStorage.setItem('ls_alerts', String(next));
            }} style={{ background: alertsOn ? 'rgba(251,191,36,0.18)' : 'var(--bg-elevated)', color: alertsOn ? '#fbbf24' : 'var(--text-secondary)', border: `1px solid ${alertsOn ? '#fbbf24' : 'var(--border-strong)'}`, borderRadius: 6, padding: '7px 10px', cursor: 'pointer', fontSize: 12 }}>{alertsOn ? 'Alerts: ON' : 'Alerts: OFF'}</button>
            <button onClick={() => exportFile("json")} style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "7px 10px", cursor: "pointer" }}>JSON</button>
            <button onClick={() => exportFile("csv")} style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "7px 10px", cursor: "pointer" }}>CSV</button>
          </div>

          <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 8, padding: "12px 14px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
              <div><strong>Event Timeline</strong> <span className="mono" style={{ color: "var(--text-muted)", fontSize: 11.5, marginLeft: 8 }}>Drag across bars to zoom</span></div>
              <div style={{ display: "flex", gap: 6 }}>
                {(["bar", "line", "donut"] as const).map((t) => (
                  <button key={t} onClick={() => setChartType(t)} style={{ position: "relative", padding: "4px 9px", fontSize: 11.5, borderRadius: 6, cursor: "pointer", background: "var(--bg-elevated)", color: chartType === t ? "var(--accent-primary)" : "var(--text-secondary)", border: `1px solid ${chartType === t ? "var(--accent-primary)" : "var(--border-strong)"}` }}>
                    {chartType === t && <motion.span layoutId="chartPill" transition={{ duration: 0.18, ease: EASE_OUT }} style={{ position: "absolute", inset: 0, borderRadius: 5, background: "var(--accent-tint)", zIndex: 0 }} />}
                    <span style={{ position: "relative", zIndex: 1 }}>{t === "bar" ? "Stacked Bar" : t === "line" ? "Line / Area" : "Donut"}</span>
                  </button>
                ))}
              </div>
            </div>
            <AnimatePresence mode="wait">
              <motion.div
                key={chartType}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.15, ease: EASE_OUT }}
              >
            {chartType === "donut" ? (
              <svg viewBox="0 0 900 165" style={{ width: "100%", height: 165 }}>
                {(() => {
                  const cnt: Record<Lvl, number> = { FATAL: 0, ERROR: 0, WARN: 0, INFO: 0, DEBUG: 0 };
                  visible.forEach((e) => cnt[e._lvl]++);
                  const total = Math.max(1, visible.length), r = 52, circ = 2 * Math.PI * r;
                  let off = 0;
                  return LVLS.filter((l) => cnt[l] > 0).map((l) => {
                    const len = (cnt[l] / total) * circ;
                    const el = <circle key={l} cx={450} cy={82} r={r} fill="none" stroke={COL[l]} strokeWidth={22} strokeDasharray={`${len} ${circ - len}`} strokeDashoffset={-off} transform="rotate(-90 450 82)" />;
                    off += len; return el;
                  });
                })()}
                <text x={450} y={80} textAnchor="middle" fill="#F1F5F9" fontSize={19} fontWeight={700}>{visible.length}</text>
                <text x={450} y={96} textAnchor="middle" fill="#94A3B8" fontSize={11}>events</text>
              </svg>
            ) : (
              <svg
                viewBox="0 0 900 165"
                style={{ width: "100%", height: 165, display: "block", userSelect: "none" }}
                onMouseDown={(e) => { const r = e.currentTarget.getBoundingClientRect(); const x = ((e.clientX - r.left) / r.width) * 900; setDrag([x, x]); }}
                onMouseMove={(e) => { if (!drag) return; const r = e.currentTarget.getBoundingClientRect(); setDrag([drag[0], ((e.clientX - r.left) / r.width) * 900]); }}
                onMouseUp={() => {
                  if (drag && Math.abs(drag[1] - drag[0]) > 14 && buckets.length) {
                    const minT = buckets[0].start, maxT = buckets[buckets.length - 1].end;
                    const x1 = Math.max(0, Math.min(drag[0], drag[1]) - 38) / 850, x2 = Math.min(1, Math.max(drag[0], drag[1]) - 38) / 850;
                    if (x2 > x1) setZoom([minT + x1 * (maxT - minT), minT + x2 * (maxT - minT)]);
                  }
                  setDrag(null);
                }}
              >
                <line x1="38" y1="140" x2="888" y2="140" stroke="#1F2937" />
                <text x="32" y="24" textAnchor="end" fill="#94A3B8" fontSize="10">{useRate ? maxVal.toFixed(2) + "/s" : maxVal}</text>
                <text x="32" y="140" textAnchor="end" fill="#94A3B8" fontSize="10">0</text>
                {chartType === "line" && buckets.length > 0 && (() => {
                  const pts = buckets.map((b, i) => `${38 + (i / Math.max(1, buckets.length - 1)) * 850},${140 - ((useRate ? b.total / stepSec : b.total) / maxVal) * 120}`).join(" ");
                  return <><polygon points={`38,140 ${pts} 888,140`} fill="rgba(56,189,248,0.16)" /><polyline points={pts} fill="none" stroke="#38BDF8" strokeWidth="2" /></>;
                })()}
                {chartType === "bar" && buckets.map((b, i) => {
                  const x = 38 + i * (850 / buckets.length), bw = Math.max(4, 850 / buckets.length - 2);
                  let y = 140;
                  return (
                    <g key={i} onMouseEnter={() => setHoverIdx(i)} onMouseLeave={() => setHoverIdx(null)}>
                      {b.total === 0 ? <rect x={x} y={139} width={bw} height={1} fill="#1F2937" /> :
                        (["DEBUG", "INFO", "WARN", "ERROR", "FATAL"] as Lvl[]).map((l) => {
                          const c = b.cnt[l]; if (!c) return null;
                          const h = Math.max(2, ((useRate ? c / stepSec : c) / maxVal) * 120); y -= h;
                          return <rect key={l} x={x} y={y} width={bw} height={h} fill={COL[l]} />;
                        })}
                      <rect x={x} y={18} width={bw} height={122} fill="transparent" />
                      {(i % 10 === 0 || i === buckets.length - 1) && <text x={x + bw / 2} y={157} textAnchor="middle" fill="#94A3B8" fontSize="10">{new Date(b.start).toISOString().slice(11, 19)}</text>}
                    </g>
                  );
                })}
                {drag && <rect x={Math.min(drag[0], drag[1])} y={18} width={Math.abs(drag[1] - drag[0])} height={122} fill="rgba(56,189,248,0.2)" stroke="#38BDF8" />}
              </svg>
            )}

              </motion.div>
            </AnimatePresence>            {hoverIdx !== null && buckets[hoverIdx] && (
              <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 4 }}>
                {new Date(buckets[hoverIdx].start).toISOString().slice(11, 19)} &ndash; {new Date(buckets[hoverIdx].end).toISOString().slice(11, 19)} UTC | Total: <b style={{ color: "var(--text-primary)" }}>{buckets[hoverIdx].total}</b> (FATAL:{buckets[hoverIdx].cnt.FATAL} ERR:{buckets[hoverIdx].cnt.ERROR} WARN:{buckets[hoverIdx].cnt.WARN} INFO:{buckets[hoverIdx].cnt.INFO})
              </div>
            )}
            <div style={{ display: "flex", gap: 12, marginTop: 6 }}>
              {LVLS.map((l) => (
                <span key={l} onClick={() => { const n = new Set(hiddenLvls); if (n.has(l)) n.delete(l); else n.add(l); setHiddenLvls(n); }} style={{ fontSize: 11.5, cursor: "pointer", opacity: hiddenLvls.has(l) ? 0.35 : 1, display: "inline-flex", alignItems: "center", gap: 5 }}>
                  <span style={{ width: 9, height: 9, background: COL[l], display: "inline-block", borderRadius: 2 }} />{l}
                </span>
              ))}
            </div>
          </div>

          <div ref={gridRef} style={{ display: "grid", gridTemplateColumns: `${leftPct}% 10px ${100 - leftPct - 2}%`, gap: 8, minWidth: 0 }}>
            <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 8, padding: 12, overflow: "auto", maxHeight: 500 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}><div style={{ fontWeight: 700 }}>Log Stream <span className="mono" style={{ color: "var(--text-muted)", fontSize: 11.5, fontWeight: 400 }}>({visible.length} events)</span></div><button type="button" onClick={() => setDedupOn((v) => !v)} style={{ background: dedupOn ? "var(--accent-primary)" : "var(--bg-elevated)", color: dedupOn ? "var(--bg-canvas)" : "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "3px 8px", fontSize: 11, fontWeight: 700, cursor: "pointer" }}>{dedupOn ? "Dedup: ON" : "Dedup: OFF"}</button></div>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5 }}>
                <thead><tr style={{ color: "var(--text-muted)", borderBottom: "1px solid var(--border-subtle)" }}><th style={{ padding: 6, textAlign: "left" }}>Timestamp</th><th style={{ padding: 6, textAlign: "left" }}>Level</th><th style={{ padding: 6, textAlign: "left" }}>Service</th><th style={{ padding: 6, textAlign: "left" }}>Host / IP</th><th style={{ padding: 6, textAlign: "left" }}>Message</th></tr></thead>
                <tbody>
                  {(() => {
                    const base = visible.slice(0, 300);
                    if (!dedupOn) return base.slice(0, 150).map((e) => ({ e, cnt: 1 }));
                    const m = new Map<string, { e: LogEvent; cnt: number }>();
                    for (const e of base) {
                      const k = `${e.hostname || ""}|${e._svc}|${e._lvl}|${(e.message || "").slice(0, 120)}`;
                      const cur = m.get(k);
                      if (cur) cur.cnt += 1; else m.set(k, { e, cnt: 1 });
                    }
                    return Array.from(m.values()).slice(0, 150);
                  })().map(({ e, cnt }, i) => (
                    <tr key={e.event_id || i} onClick={() => setSelected(e)} style={{ borderBottom: "1px solid var(--border-subtle)", borderLeft: `3px solid ${e._lvl === "ERROR" || e._lvl === "FATAL" ? COL[e._lvl] : e._lvl === "WARN" ? COL.WARN : "transparent"}`, cursor: "pointer" }}>
                      <td className="mono" style={{ padding: 6, color: "var(--text-muted)", whiteSpace: "nowrap" }}>{(e.timestamp || "").slice(0, 19)}</td>
                      <td style={{ padding: 6 }}><span style={{ background: BG[e._lvl], color: COL[e._lvl], padding: "2px 6px", borderRadius: 4, fontSize: 10.5, fontWeight: 700 }}>{e._lvl}</span></td>
                      <td style={{ padding: 6, whiteSpace: "nowrap" }}>{e._svc}</td>
                      <td className="mono" style={{ padding: 6, whiteSpace: "nowrap" }}>{e.source_ip || e.hostname || "-"}</td>
                      <td className="mono" style={{ padding: 6 }}>{cnt > 1 && <span style={{ fontSize: 10, padding: "1px 5px", borderRadius: 4, background: "rgba(56,189,248,0.18)", color: "var(--accent-primary)", marginRight: 6, fontWeight: 700 }}>x{cnt}</span>}{e.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div onMouseDown={(e) => { e.preventDefault(); setRMode("grid"); }} style={{ width: 10, cursor: "col-resize", display: "flex", alignItems: "center", justifyContent: "center", color: "var(--text-dim)", background: "var(--bg-canvas)", borderRadius: 4, userSelect: "none" }}>&harr;</div>

            <div style={{ display: "flex", flexDirection: "column", gap: 12, minWidth: 0 }}>
              <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 8, padding: 12 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6, marginBottom: 6, flexWrap: "wrap" }}>
                  <div style={{ fontWeight: 700 }}>
                    Correlated Incidents{suppressedCount > 0 && <span style={{ marginLeft: 6, fontSize: 10.5, padding: "1px 6px", borderRadius: 999, background: "rgba(251,191,36,0.16)", color: "#fbbf24" }}>{suppressedCount} silenced</span>}
                  </div>
                  <div style={{ display: "flex", gap: 4 }}>
                    <a href="/api/v1/incidents/export?fmt=csv" download style={{ fontSize: 10.5, padding: "2px 6px", borderRadius: 4, border: "1px solid var(--border-subtle)", color: "var(--text-secondary)", textDecoration: "none" }}>CSV</a>
                    <a href="/api/v1/events/export?fmt=csv" download style={{ fontSize: 10.5, padding: "2px 6px", borderRadius: 4, border: "1px solid var(--border-subtle)", color: "var(--text-secondary)", textDecoration: "none" }}>Events CSV</a>
                  </div>
                </div>
                {incidents.length === 0 ? <div style={{ color: "var(--text-muted)", fontSize: 12 }}>No correlated incidents.</div> : incidents.map((inc) => (
                  <div key={inc.incident_id} onClick={() => setSelected(inc)} style={{ padding: 6, borderBottom: "1px solid var(--border-subtle)", cursor: "pointer", display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
                    <div>
                      <strong>{inc.title}</strong>
                      <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{inc.stages.join(" -> ")} ({inc.event_count})</div>
                    </div>
                    <button
                      onClick={async (e) => {
                        e.stopPropagation();
                        await fetch("/api/v1/suppressions", {
                          method: "POST",
                          headers: { "Content-Type": "application/json" },
                          body: JSON.stringify({ match_text: inc.title, reason: "Silenced from console", minutes: 60 }),
                        });
                        const d = await (await fetch("/api/v1/incidents")).json();
                        setIncidents(d.incidents || []);
                        setSuppressedCount(d.suppressed_count || 0);
                      }}
                      style={{ fontSize: 10.5, padding: "2px 6px", borderRadius: 4, border: "1px solid var(--border-subtle)", background: "transparent", color: "var(--text-muted)", cursor: "pointer", flexShrink: 0 }}
                    >Silence</button>
                  </div>
                ))}
              </div>
              <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 8, padding: 12 }}>
                <div style={{ fontWeight: 700, marginBottom: 6 }}>Top Source IPs</div>
                {topIps.length === 0 ? <div style={{ color: "var(--text-muted)", fontSize: 12 }}>No IPs in view</div> : topIps.map(([ip, c]) => (
                  <div key={ip} onClick={() => setQuery(`ip:${ip}`)} style={{ display: "flex", justifyContent: "space-between", padding: "3px 4px", cursor: "pointer", fontSize: 12 }}><span className="mono">{ip}</span><b>{c}</b></div>
                ))}
              </div>
              <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 8, padding: 12 }}>
                <div style={{ fontWeight: 700, marginBottom: 6 }}>Registered Agents</div>
                {agentMsg && (
                  <div style={{ fontSize: 11.5, marginBottom: 6, padding: "5px 8px", borderRadius: 6, wordBreak: "break-all", background: agentMsg.isErr ? "rgba(239,68,68,0.14)" : "rgba(16,185,129,0.14)", color: agentMsg.isErr ? "#fca5a5" : "#6ee7b7", border: `1px solid ${agentMsg.isErr ? "rgba(239,68,68,0.35)" : "rgba(16,185,129,0.35)"}` }}>
                    {agentMsg.text}
                  </div>
                )}
                {agents.length === 0 ? <div style={{ color: "var(--text-muted)", fontSize: 12 }}>No agents registered</div> : agents.map((a) => {
                  const isRevoked = Boolean((a as { revoked?: boolean }).revoked);
                  return (
                    <div key={a.agent_id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6, fontSize: 12, padding: "4px 0", borderBottom: "1px solid var(--border-subtle)" }}>
                      <span>
                        <b>{a.hostname}</b> <span style={{ color: "var(--text-muted)" }}>({a.platform})</span>
                        {isRevoked && <span style={{ marginLeft: 6, fontSize: 10, fontWeight: 700, padding: "1px 5px", borderRadius: 4, background: "rgba(239,68,68,0.18)", color: "#f87171" }}>REVOKED</span>}
                      </span>
                      <span style={{ display: "flex", gap: 4 }}>
                        <button type="button" onClick={async () => {
                          setAgentMsg(null);
                          try {
                            const r = await fetch(`/api/v1/agents/${encodeURIComponent(a.agent_id)}/rotate-key`, { method: "POST" });
                            const d = await r.json().catch(() => ({}));
                            if (!r.ok) { setAgentMsg({ text: d.detail || `Rotate failed (${r.status})`, isErr: true }); return; }
                            const nk = d.api_key || d.key || "";
                            setAgentMsg({ text: nk ? `New key for ${a.hostname}: ${nk}` : `Rotated key for ${a.hostname}` });
                            fetchAll();
                          } catch { setAgentMsg({ text: "Could not reach API to rotate key", isErr: true }); }
                        }} style={{ fontSize: 10.5, padding: "2px 6px", borderRadius: 4, cursor: "pointer", background: "rgba(14,165,233,0.15)", color: "#38bdf8", border: "1px solid rgba(56,189,248,0.4)" }}>Rotate Key</button>
                        {!isRevoked && (
                          <button type="button" onClick={async () => {
                            setAgentMsg(null);
                            try {
                              const r = await fetch(`/api/v1/agents/${encodeURIComponent(a.agent_id)}/revoke`, { method: "POST" });
                              const d = await r.json().catch(() => ({}));
                              if (!r.ok) { setAgentMsg({ text: d.detail || `Revoke failed (${r.status})`, isErr: true }); return; }
                              setAgentMsg({ text: `Revoked agent ${a.hostname}` });
                              fetchAll();
                            } catch { setAgentMsg({ text: "Could not reach API to revoke agent", isErr: true }); }
                          }} style={{ fontSize: 10.5, padding: "2px 6px", borderRadius: 4, cursor: "pointer", background: "rgba(239,68,68,0.14)", color: "#f87171", border: "1px solid rgba(239,68,68,0.35)" }}>Revoke</button>
                        )}
                      </span>
                    </div>
                  );
                })}
              </div>
              <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 8, padding: 12 }}>
                <div style={{ fontWeight: 700, marginBottom: 6 }}>Host Risk Inventory</div>
                {hosts.length === 0 ? <div style={{ color: "var(--text-muted)", fontSize: 12 }}>No hosts indexed yet</div> : hosts.slice(0, 6).map((h) => (
                  <div key={h.hostname} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 12, padding: "3px 0" }}>
                    <span><b>{h.hostname}</b> <span style={{ color: "var(--text-muted)", fontSize: 10.5 }}>({h.event_count})</span></span>
                    <span style={{ fontSize: 10.5, fontWeight: 700, padding: "1px 6px", borderRadius: 4, background: h.risk_level === "CRITICAL" ? "rgba(244,63,94,0.18)" : h.risk_level === "HIGH" ? "rgba(239,68,68,0.15)" : h.risk_level === "MEDIUM" ? "rgba(245,158,11,0.15)" : "rgba(16,185,129,0.15)", color: h.risk_level === "CRITICAL" ? "#F43F5E" : h.risk_level === "HIGH" ? "#EF4444" : h.risk_level === "MEDIUM" ? "#F59E0B" : "#10B981" }}>{h.risk_score} {h.risk_level}</span>
                  </div>
                ))}
              </div>
              <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 8, padding: 12 }}>
                <div style={{ fontWeight: 700, marginBottom: 6 }}>Custom Detection Rules</div>
                <form onSubmit={async (e) => { e.preventDefault(); await fetch("/api/v1/rules", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ title: rTitle, severity: rSev, pattern: rPat, mitre_id: rMitre }) }); setRTitle(""); setRPat(""); setRMitre(""); fetchAll(); }} style={{ display: "flex", flexDirection: "column", gap: 6, marginBottom: 8 }}>
                  <input value={rTitle} onChange={(e) => setRTitle(e.target.value)} placeholder="Rule title" required style={{ background: "var(--bg-input)", color: "var(--text-primary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "6px 8px" }} />
                  <div style={{ display: "flex", gap: 6 }}>
                    <select value={rSev} onChange={(e) => setRSev(e.target.value)} style={{ background: "var(--bg-input)", color: "var(--text-primary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "6px 8px" }}><option value="critical">CRITICAL</option><option value="high">ERROR</option><option value="medium">WARN</option><option value="low">INFO</option></select>
                    <input value={rPat} onChange={(e) => setRPat(e.target.value)} placeholder="Regex" required style={{ flex: 1, background: "var(--bg-input)", color: "var(--text-primary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "6px 8px" }} />
                  </div>
                  <select value={rMitre} onChange={(e) => setRMitre(e.target.value)} style={{ background: "var(--bg-input)", color: "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "5px 8px", fontSize: 11.5 }}>
                    <option value="">MITRE: Auto-detect from rule</option>
                    <option value="T1059">T1059 - Command & Scripting</option>
                    <option value="T1003">T1003 - Credential Dumping</option>
                    <option value="T1110">T1110 - Brute Force</option>
                    <option value="T1548">T1548 - Privilege Escalation</option>
                    <option value="T1078">T1078 - Valid Accounts</option>
                    <option value="T1595">T1595 - Active Scanning</option>
                    <option value="T1053">T1053 - Scheduled Task/Job</option>
                    <option value="T1021">T1021 - Remote Services</option>
                    <option value="T1098">T1098 - Account Manipulation</option>
                    <option value="T1562">T1562 - Impair Defenses</option>
                    <option value="T1190">T1190 - Exploit Public App</option>
                    <option value="T1071">T1071 - App Layer C2</option>
                  </select>
                  <button type="submit" style={{ background: "var(--accent-primary)", color: "var(--bg-canvas)", fontWeight: 700, border: "none", borderRadius: 6, padding: "6px 10px", cursor: "pointer" }}>Add Rule</button>
                </form>
                {rules.map((r) => (
                  <div key={r.rule_id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6, fontSize: 12, padding: "3px 0" }}>
                    <span title={r.title} style={{ flex: 1, minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{r.title}</span>{r.mitre_id && <span style={{ flexShrink: 0, fontSize: 10, padding: "1px 5px", borderRadius: 4, background: "rgba(192,132,252,0.16)", color: "#c084fc" }}>{r.mitre_id}</span>}
                    <button onClick={async () => { await fetch(`/api/v1/rules/${r.rule_id}`, { method: "DELETE" }); fetchAll(); }} style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 4, cursor: "pointer" }}>x</button>
                  </div>
                ))}
              </div>
              <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 8, padding: 12 }}>
                <div style={{ fontWeight: 700, marginBottom: 6 }}>Alert Webhooks</div>
                <form onSubmit={async (e) => { e.preventDefault(); await fetch("/api/v1/webhooks", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: whName, url: whUrl }) }); setWhName(""); setWhUrl(""); fetchAll(); }} style={{ display: "flex", flexDirection: "column", gap: 6, marginBottom: 8 }}>
                  <input value={whName} onChange={(e) => setWhName(e.target.value)} placeholder="Name" required style={{ background: "var(--bg-input)", color: "var(--text-primary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "6px 8px" }} />
                  <input value={whUrl} onChange={(e) => setWhUrl(e.target.value)} placeholder="Webhook URL" required style={{ background: "var(--bg-input)", color: "var(--text-primary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "6px 8px" }} />
                  <div style={{ display: "flex", gap: 6 }}>
                    <button type="submit" style={{ flex: 1, background: "var(--accent-primary)", color: "var(--bg-canvas)", fontWeight: 700, border: "none", borderRadius: 6, padding: "6px 10px", cursor: "pointer" }}>Add</button>
                    <button type="button" onClick={async () => { const r = await (await fetch("/api/v1/webhooks/test", { method: "POST" })).json(); alert(`Sent ${r.sent} of ${r.configured}`); }} style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "6px 10px", cursor: "pointer" }}>Test</button>
                    <button type="button" onClick={async () => {
                      if (whDeliveries !== null) { setWhDeliveries(null); return; }
                      const r = await fetch("/api/v1/webhooks/deliveries?limit=5");
                      if (r.ok) { const d = await r.json(); setWhDeliveries(d.deliveries || []); }
                    }} style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "6px 10px", cursor: "pointer" }}>{whDeliveries === null ? "History" : "Hide"}</button>
                  </div>
                </form>
                {webhooks.map((w) => (
                  <div key={w.webhook_id} style={{ display: "flex", justifyContent: "space-between", fontSize: 12, padding: "3px 0" }}><span>{w.name}</span><button onClick={async () => { await fetch(`/api/v1/webhooks/${w.webhook_id}`, { method: "DELETE" }); fetchAll(); }} style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 4, cursor: "pointer" }}>x</button></div>
                ))}
                {whDeliveries !== null && (
                  <div style={{ marginTop: 8, paddingTop: 6, borderTop: "1px solid var(--border-subtle)", fontSize: 11 }}>
                    {whDeliveries.length === 0 ? <div style={{ color: "var(--text-muted)" }}>No deliveries yet</div> : whDeliveries.map((d, i) => (
                      <div key={d.id ?? i} style={{ display: "flex", justifyContent: "space-between", padding: "2px 0", gap: 6 }}>
                        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{d.title || d.url || "Webhook"}</span>
                        <b style={{ color: (d.status_code ?? 0) >= 200 && (d.status_code ?? 0) < 300 ? "#34d399" : "#f87171" }}>{d.status_code ?? "ERR"}</b>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        </main>
      </div>

      <AnimatePresence>
        {liveAlert && (
          <motion.div
            key="live-alert-toast"
            initial={{ opacity: 0, y: 12, scale: 0.96 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 8, scale: 0.96 }}
            transition={{ duration: 0.18, ease: EASE_OUT }}
            style={{ position: "fixed", bottom: exportedFmt ? 56 : 18, left: 18, zIndex: 60, maxWidth: 420, background: "var(--bg-elevated)", color: COL[liveAlert.lvl], border: `1px solid ${COL[liveAlert.lvl]}`, borderRadius: 8, padding: "8px 12px", fontSize: 12, fontWeight: 700, display: "flex", alignItems: "center", gap: 10, boxShadow: "0 8px 24px rgba(0,0,0,0.45)" }}
          >
            <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{liveAlert.title}</span>
            <button onClick={() => setLiveAlert(null)} style={{ background: "transparent", border: "none", color: "var(--text-muted)", cursor: "pointer", fontSize: 14, lineHeight: 1 }}>&times;</button>
          </motion.div>
        )}
      </AnimatePresence>

      <AnimatePresence>
        {exportedFmt && (
          <motion.div
            key="export-toast"
            initial={{ opacity: 0, y: 10, scale: 0.96 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 6, scale: 0.96 }}
            transition={{ duration: 0.16, ease: EASE_OUT }}
            style={{ position: "fixed", bottom: 18, left: 18, zIndex: 60, background: "var(--bg-elevated)", color: "#10B981", border: "1px solid rgba(16,185,129,0.4)", borderRadius: 8, padding: "7px 12px", fontSize: 12, fontWeight: 700, boxShadow: "0 8px 24px rgba(0,0,0,0.4)" }}
          >
            Exported {exportedFmt.toUpperCase()}!
          </motion.div>
        )}
      </AnimatePresence>

      <AnimatePresence>
        {selected && (
          <>
            <motion.div
              key="inspector-backdrop"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.18, ease: EASE_OUT }}
              onClick={() => setSelected(null)}
              style={{ position: "fixed", inset: 0, background: "rgba(2, 6, 23, 0.55)", backdropFilter: "blur(2px)", zIndex: 40 }}
            />
            <motion.aside
              key="inspector-drawer"
              initial={{ opacity: 0, x: 28 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0, x: 28 }}
              transition={{ duration: 0.2, ease: EASE_OUT }}
              style={{ position: "fixed", top: 0, right: 0, bottom: 0, width: "min(520px, 92vw)", background: "var(--bg-surface)", borderLeft: "1px solid var(--border-strong)", padding: 18, zIndex: 50, display: "flex", flexDirection: "column", gap: 12, boxShadow: "-12px 0 32px rgba(0,0,0,0.45)" }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <strong>Log Detail Inspector</strong>
                <motion.button whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={() => setSelected(null)} style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "5px 10px", cursor: "pointer" }}>Close &times;</motion.button>
              </div>
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                <motion.button whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={() => { navigator.clipboard.writeText(JSON.stringify(selected, null, 2)); setCopiedJson(true); setTimeout(() => setCopiedJson(false), 1400); }} style={{ background: "var(--bg-elevated)", color: copiedJson ? "#10B981" : "var(--text-secondary)", border: `1px solid ${copiedJson ? "rgba(16,185,129,0.45)" : "var(--border-strong)"}`, borderRadius: 6, padding: "5px 10px", cursor: "pointer" }}>{copiedJson ? "Copied!" : "Copy JSON"}</motion.button>
                {"_svc" in selected && <motion.button whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={() => { setQuery(`service:${selected._svc}`); setSelected(null); }} style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "5px 10px", cursor: "pointer" }}>Filter Service: {selected._svc}</motion.button>}
                {"source_ip" in selected && selected.source_ip && <motion.button whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={() => { setQuery(`ip:${selected.source_ip}`); setSelected(null); }} style={{ background: "var(--bg-elevated)", color: "var(--text-secondary)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "5px 10px", cursor: "pointer" }}>Filter IP: {selected.source_ip}</motion.button>}
                {'hostname' in selected && selected.hostname && <motion.button whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={() => { setQuery(`host:${selected.hostname}`); setSelected(null); }} style={{ background: 'var(--bg-elevated)', color: 'var(--text-secondary)', border: '1px solid var(--border-strong)', borderRadius: 6, padding: '5px 10px', cursor: 'pointer' }}>Filter Host: {selected.hostname}</motion.button>}
                <motion.button whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={() => { const ip = 'source_ip' in selected && selected.source_ip ? `&source_ip=${encodeURIComponent(String(selected.source_ip))}` : ''; navigator.clipboard.writeText(`curl -s "${location.origin}/api/v1/events/export?fmt=json${ip}"`); setCopiedCurl(true); setTimeout(() => setCopiedCurl(false), 1400); }} style={{ background: 'var(--bg-elevated)', color: copiedCurl ? '#10B981' : 'var(--text-secondary)', border: `1px solid ${copiedCurl ? 'rgba(16,185,129,0.45)' : 'var(--border-strong)'}`, borderRadius: 6, padding: '5px 10px', cursor: 'pointer' }}>{copiedCurl ? 'Copied cURL!' : 'Copy cURL'}</motion.button>
                <motion.button whileTap={{ scale: 0.97 }} transition={{ duration: 0.12, ease: EASE_OUT }} onClick={async () => {
                  setExplainLoading(true); setExplainErr('');
                  try {
                    const r = await fetch('/api/v1/assistant/explain', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(selected) });
                    if (r.ok) { setExplainRes(await r.json()); } else { setExplainErr(`Backend returned HTTP ${r.status}`); }
                  } catch { setExplainErr('Cannot reach LogSentinel API. Check that Docker is running.'); }
                  finally { setExplainLoading(false); }
                }} style={{ background: 'rgba(14,165,233,0.16)', color: '#38bdf8', border: '1px solid rgba(56,189,248,0.45)', borderRadius: 6, padding: '5px 10px', cursor: 'pointer', fontWeight: 600 }}>{explainLoading ? 'Analyzing...' : 'Explain Incident'}</motion.button>
              </div>
              {explainErr && <div style={{ background: 'rgba(239,68,68,0.14)', border: '1px solid rgba(239,68,68,0.4)', borderRadius: 6, padding: '6px 10px', fontSize: 11.5, color: '#fca5a5' }}>{explainErr}</div>}
              {explainRes && (
                <div style={{ background: 'var(--bg-elevated)', border: '1px solid rgba(56,189,248,0.35)', borderRadius: 8, padding: 10, fontSize: 12, display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <strong style={{ color: '#38bdf8' }}>SOC Assistant Explanation</strong>
                    <span style={{ fontSize: 10.5, padding: '1px 6px', borderRadius: 999, background: 'rgba(251,191,36,0.18)', color: '#fbbf24' }}>{String(explainRes.risk_level || '').toUpperCase()} ({explainRes.risk_score}/100)</span>
                  </div>
                  <div style={{ color: 'var(--text-secondary)' }}>{explainRes.summary}</div>
                  {Array.isArray(explainRes.recommended_actions) && explainRes.recommended_actions.length > 0 && (
                    <ul style={{ margin: '2px 0 0 16px', padding: 0, color: 'var(--text-secondary)' }}>
                      {explainRes.recommended_actions.slice(0, 4).map((a: string, idx: number) => <li key={idx}>{a}</li>)}
                    </ul>
                  )}
                  {Array.isArray(explainRes.false_positive_checks) && explainRes.false_positive_checks.length > 0 && (
                    <div style={{ marginTop: 2, paddingTop: 6, borderTop: '1px solid var(--border-subtle)', color: 'var(--text-muted)', fontSize: 11 }}>
                      <strong style={{ color: 'var(--text-secondary)' }}>Could this be normal?</strong>
                      <ul style={{ margin: '2px 0 0 16px', padding: 0 }}>{explainRes.false_positive_checks.map((fp: string, idx: number) => <li key={idx}>{fp}</li>)}</ul>
                    </div>
                  )}
                  {Array.isArray(explainRes.pivot_queries) && explainRes.pivot_queries.length > 0 && (
                    <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                      {explainRes.pivot_queries.map((pq: string) => (
                        <button key={pq} onClick={() => { setQuery(pq); setSelected(null); }} className='mono' style={{ fontSize: 10.5, padding: '2px 6px', borderRadius: 4, border: '1px solid var(--border-strong)', background: 'var(--bg-input)', color: 'var(--accent-primary)', cursor: 'pointer' }}>{pq}</button>
                      ))}
                    </div>
                  )}
                </div>
              )}
              {ipIntel && (
                <div style={{ background: "var(--bg-canvas)", border: `1px solid ${ipIntel.is_malicious ? "#ef4444" : "var(--border-subtle)"}`, borderRadius: 7, padding: "8px 10px", fontSize: 11.5, display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
                  <strong className="mono">{ipIntel.ip}</strong>
                  <span style={{ color: "var(--accent-primary)" }}>{ipIntel.scope}</span>
                  <span>ASN: {ipIntel.asn || "-"}</span>
                  <span>{ipIntel.org || "-"} ({ipIntel.region || "-"})</span>
                  {ipIntel.is_malicious && (
                    <span style={{ color: "#f87171", fontWeight: 700 }}>
                      MALICIOUS ({ipIntel.threat_severity}: {ipIntel.threat_label})
                    </span>
                  )}
                </div>
              )}
              <pre className="mono" style={{ flex: 1, margin: 0, padding: 12, background: "var(--bg-canvas)", border: "1px solid var(--border-subtle)", borderRadius: 7, overflow: "auto", fontSize: 12, color: "var(--text-secondary)" }}>
                {JSON.stringify(selected, null, 2)}
              </pre>
            </motion.aside>
          </>
        )}
      </AnimatePresence>
    </div>
  );
}