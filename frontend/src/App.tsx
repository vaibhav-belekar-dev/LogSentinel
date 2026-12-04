import { useEffect, useMemo, useState } from "react";

type Lvl = "FATAL" | "ERROR" | "WARN" | "INFO" | "DEBUG";
interface LogEvent {
  event_id?: string; timestamp: string; severity?: string; level?: string;
  source?: string; service?: string; source_ip?: string; hostname?: string;
  platform?: string; message: string; _ts: number; _lvl: Lvl; _svc: string;
}
interface Incident {
  incident_id: string; title: string; severity: string; stages: string[];
  mitre?: string[]; event_count: number; evidence?: string[];
}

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

export default function App() {
  const [raw, setRaw] = useState<LogEvent[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [osStatus, setOsStatus] = useState("checking...");
  const [query, setQuery] = useState("");
  const [range, setRange] = useState("all");
  const [selLvls, setSelLvls] = useState<Set<Lvl>>(new Set());
  const [selSvcs, setSelSvcs] = useState<Set<string>>(new Set());
  const [hiddenLvls, setHiddenLvls] = useState<Set<Lvl>>(new Set());
  const [zoom, setZoom] = useState<[number, number] | null>(null);
  const [drag, setDrag] = useState<[number, number] | null>(null);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [live, setLive] = useState(false);
  const [sideW, setSideW] = useState(248);
  const [resizing, setResizing] = useState(false);
  const [selected, setSelected] = useState<LogEvent | Incident | null>(null);

  async function fetchAll() {
    try {
      const h = await (await fetch("/api/v1/health")).json();
      setOsStatus(h.opensearch);
      const ev = await (await fetch("/api/v1/events?limit=500")).json();
      setRaw((ev.events || []).map((e: LogEvent) => ({ ...e, _ts: Date.parse(e.timestamp) || Date.now(), _lvl: normLvl(e), _svc: e.service || e.source || "system" })));
      const inc = await (await fetch("/api/v1/incidents")).json();
      setIncidents(inc.incidents || []);
    } catch { setOsStatus("unreachable"); }
  }

  useEffect(() => { fetchAll(); }, []);
  useEffect(() => {
    if (!live) return;
    const id = setInterval(fetchAll, 5000);
    return () => clearInterval(id);
  }, [live]);

  useEffect(() => {
    const onMove = (e: MouseEvent) => { if (resizing) setSideW(Math.min(400, Math.max(180, e.clientX))); };
    const onUp = () => setResizing(false);
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => { window.removeEventListener("mousemove", onMove); window.removeEventListener("mouseup", onUp); };
  }, [resizing]);

  function loadDemo() {
    const now = Date.now(), svcs = ["auth-service", "payment-gateway", "api-edge", "worker-node"], ips = ["203.0.113.42", "198.51.100.77", "10.0.0.14"];
    const msgs: [Lvl, string][] = [["INFO", "GET /api/v1/health 200 OK"], ["WARN", "Failed password for invalid user admin"], ["ERROR", "Upstream timeout after 3000ms"], ["FATAL", "Redis connection pool exhausted"]];
    setRaw(Array.from({ length: 160 }, (_, i) => {
      const gap = i > 60 && i < 76 ? 450000 : 0, ts = now - (160 - i) * 18000 - gap;
      const p = msgs[i % 19 === 0 ? 3 : i % 7 === 0 ? 2 : i % 4 === 0 ? 1 : 0];
      return { event_id: `demo-${i}`, timestamp: new Date(ts).toISOString(), _ts: ts, _lvl: p[0], _svc: svcs[i % svcs.length], source_ip: ips[i % ips.length], hostname: "prod-01", platform: "linux", message: p[1] };
    }));
    setZoom(null);
  }

  const visible = useMemo(() => {
    const now = Date.now(), rms = ({ "15m": 900e3, "1h": 3600e3, "6h": 21600e3, "24h": 86400e3, "7d": 7 * 86400e3 } as Record<string, number>)[range];
    const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return raw.filter((e) => {
      if (hiddenLvls.has(e._lvl)) return false;
      if (selLvls.size && !selLvls.has(e._lvl)) return false;
      if (selSvcs.size && !selSvcs.has(e._svc)) return false;
      if (rms && now - e._ts > rms) return false;
      if (zoom && (e._ts < zoom[0] || e._ts > zoom[1])) return false;
      for (const t of terms) {
        if (t === "and") continue;
        if (t.startsWith("level:") && e._lvl.toLowerCase() !== t.slice(6)) return false;
        else if (t.startsWith("service:") && !e._svc.toLowerCase().includes(t.slice(8))) return false;
        else if (t.startsWith("ip:") && !(e.source_ip || "").includes(t.slice(3))) return false;
        else if (!t.includes(":") && !`${e.message} ${e._svc} ${e.source_ip || ""}`.toLowerCase().includes(t)) return false;
      }
      return true;
    });
  }, [raw, query, range, selLvls, selSvcs, hiddenLvls, zoom]);

  const { buckets, maxB } = useMemo(() => {
    if (!visible.length) return { buckets: [], maxB: 1 };
    const ts = visible.map((e) => e._ts), minT = zoom ? zoom[0] : Math.min(...ts), maxT = zoom ? zoom[1] : Math.max(...ts);
    const n = 50, step = Math.max(10000, maxT - minT) / n;
    const b = Array.from({ length: n }, (_, i) => ({ start: minT + i * step, end: minT + (i + 1) * step, total: 0, cnt: { FATAL: 0, ERROR: 0, WARN: 0, INFO: 0, DEBUG: 0 } as Record<Lvl, number> }));
    for (const e of visible) {
      const idx = Math.min(n - 1, Math.max(0, Math.floor((e._ts - minT) / step)));
      b[idx].total++; b[idx].cnt[e._lvl]++;
    }
    return { buckets: b, maxB: Math.max(1, ...b.map((x) => x.total)) };
  }, [visible, zoom]);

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

  const errCount = visible.filter((e) => e._lvl === "ERROR" || e._lvl === "FATAL").length;
  const maxLvl = Math.max(1, ...Object.values(lvlCounts));

  return (
    <div style={{ minHeight: "100vh", background: "#0B0F19", color: "#F1F5F9", fontFamily: "Inter, system-ui, sans-serif", fontSize: 13 }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "10px 20px", background: "#111827", borderBottom: "1px solid #1F2937" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <strong style={{ fontSize: 17 }}>LogSentinel SIEM (React)</strong>
          <span style={{ fontSize: 11, padding: "2px 9px", borderRadius: 999, background: "rgba(16,185,129,0.15)", color: "#10B981" }}>OpenSearch: {osStatus}</span>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button onClick={loadDemo} style={{ background: "#1E293B", color: "#CBD5E1", border: "1px solid #334155", borderRadius: 6, padding: "6px 10px", cursor: "pointer" }}>Load Demo Stream</button>
          <button onClick={() => setLive(!live)} style={{ background: live ? "rgba(16,185,129,0.18)" : "#1E293B", color: live ? "#10B981" : "#CBD5E1", border: `1px solid ${live ? "#10B981" : "#334155"}`, borderRadius: 6, padding: "6px 10px", cursor: "pointer" }}>
            {live ? "Live Tail: ON" : "Live Tail: OFF"}
          </button>
        </div>
      </header>

      <div style={{ display: "flex", minHeight: "calc(100vh - 50px)" }}>
        <aside style={{ width: sideW, flexShrink: 0, background: "#111827", borderRight: "1px solid #1F2937", padding: 12 }}>
          <div style={{ fontSize: 11, fontWeight: 700, color: "#94A3B8", marginBottom: 8 }}>LOG LEVEL</div>
          {LVLS.filter((l) => lvlCounts[l] > 0).map((l) => {
            const next = new Set(selLvls);
            return (
              <div key={l} onClick={() => { if (next.has(l)) next.delete(l); else next.add(l); setSelLvls(next); }} style={{ padding: 6, borderRadius: 6, cursor: "pointer", marginBottom: 4, border: `1px solid ${selLvls.has(l) ? COL[l] : "transparent"}`, background: selLvls.has(l) ? "#1E293B" : "transparent" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span style={{ background: BG[l], color: COL[l], padding: "2px 7px", borderRadius: 4, fontSize: 10.5, fontWeight: 700 }}>{l}</span>
                  <span style={{ color: "#94A3B8", fontFamily: "monospace", fontSize: 11 }}>{lvlCounts[l]}</span>
                </div>
                <div style={{ height: 4, background: "#0B0F19", borderRadius: 3, marginTop: 5 }}>
                  <div style={{ height: "100%", width: `${Math.round((lvlCounts[l] / maxLvl) * 100)}%`, background: COL[l], borderRadius: 3 }} />
                </div>
              </div>
            );
          })}
          <div style={{ fontSize: 11, fontWeight: 700, color: "#94A3B8", margin: "14px 0 8px" }}>SERVICE</div>
          {svcCounts.map(([svc, cnt]) => (
            <label key={svc} style={{ display: "flex", justifyContent: "space-between", padding: "3px 4px", cursor: "pointer", color: "#CBD5E1" }}>
              <span><input type="checkbox" checked={selSvcs.has(svc)} onChange={() => { const n = new Set(selSvcs); if (n.has(svc)) n.delete(svc); else n.add(svc); setSelSvcs(n); }} /> {svc}</span>
              <span style={{ color: "#94A3B8", fontFamily: "monospace", fontSize: 11 }}>{cnt}</span>
            </label>
          ))}
        </aside>

        <div onMouseDown={(e) => { e.preventDefault(); setResizing(true); }} style={{ width: 10, cursor: "col-resize", display: "flex", alignItems: "center", justifyContent: "center", color: "#64748B", background: "#0B0F19", userSelect: "none" }}>&harr;</div>

        <main style={{ flex: 1, minWidth: 0, padding: 16, display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4,1fr)", gap: 10 }}>
            <div style={{ background: "#111827", border: "1px solid #1F2937", borderRadius: 8, padding: 10 }}><div style={{ color: "#94A3B8", fontSize: 11 }}>Total Events</div><strong style={{ fontSize: 20, fontFamily: "monospace" }}>{visible.length}</strong></div>
            <div style={{ background: "#111827", border: "1px solid #1F2937", borderRadius: 8, padding: 10 }}><div style={{ color: "#94A3B8", fontSize: 11 }}>Error Rate</div><strong style={{ fontSize: 20, fontFamily: "monospace", color: "#EF4444" }}>{visible.length ? ((errCount / visible.length) * 100).toFixed(1) : "0.0"}%</strong></div>
            <div style={{ background: "#111827", border: "1px solid #1F2937", borderRadius: 8, padding: 10 }}><div style={{ color: "#94A3B8", fontSize: 11 }}>Correlated Incidents</div><strong style={{ fontSize: 20, fontFamily: "monospace" }}>{incidents.length}</strong></div>
            <div style={{ background: "#111827", border: "1px solid #1F2937", borderRadius: 8, padding: 10 }}><div style={{ color: "#94A3B8", fontSize: 11 }}>Time Window</div><strong style={{ fontSize: 15, fontFamily: "monospace", color: "#38BDF8" }}>{zoom ? "Zoomed" : range.toUpperCase()}</strong></div>
          </div>

          <div style={{ display: "flex", gap: 8, background: "#111827", border: "1px solid #1F2937", borderRadius: 8, padding: 10 }}>
            <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="level:ERROR AND service:auth-service or keyword..." style={{ flex: 1, background: "#0F172A", color: "#F1F5F9", border: "1px solid #334155", borderRadius: 6, padding: "7px 10px", fontFamily: "monospace" }} />
            <select value={range} onChange={(e) => { setRange(e.target.value); setZoom(null); }} style={{ background: "#0F172A", color: "#F1F5F9", border: "1px solid #334155", borderRadius: 6, padding: "7px 10px" }}>
              <option value="all">All Time</option><option value="15m">Last 15m</option><option value="1h">Last 1h</option><option value="6h">Last 6h</option><option value="24h">Last 24h</option><option value="7d">Last 7d</option>
            </select>
            {zoom && <button onClick={() => setZoom(null)} style={{ background: "#1E293B", color: "#F1F5F9", border: "1px solid #334155", borderRadius: 6, padding: "7px 10px", cursor: "pointer" }}>Reset Zoom</button>}
            <button onClick={() => { setQuery(""); setSelLvls(new Set()); setSelSvcs(new Set()); setHiddenLvls(new Set()); setZoom(null); }} style={{ background: "#1E293B", color: "#CBD5E1", border: "1px solid #334155", borderRadius: 6, padding: "7px 10px", cursor: "pointer" }}>Reset</button>
          </div>

          <div style={{ background: "#111827", border: "1px solid #1F2937", borderRadius: 8, padding: 12, position: "relative" }}>
            <div style={{ fontWeight: 700, marginBottom: 6 }}>Event Timeline <span style={{ color: "#94A3B8", fontWeight: 400, fontSize: 11 }}>(drag across bars to zoom)</span></div>
            <svg
              viewBox="0 0 900 150"
              style={{ width: "100%", height: 150, display: "block", userSelect: "none" }}
              onMouseDown={(e) => { const r = e.currentTarget.getBoundingClientRect(); const x = ((e.clientX - r.left) / r.width) * 900; setDrag([x, x]); }}
              onMouseMove={(e) => { if (!drag) return; const r = e.currentTarget.getBoundingClientRect(); setDrag([drag[0], ((e.clientX - r.left) / r.width) * 900]); }}
              onMouseUp={() => {
                if (drag && Math.abs(drag[1] - drag[0]) > 14 && buckets.length) {
                  const minT = buckets[0].start, maxT = buckets[buckets.length - 1].end;
                  const x1 = Math.max(0, Math.min(drag[0], drag[1]) - 30) / 860, x2 = Math.min(1, Math.max(drag[0], drag[1]) - 30) / 860;
                  if (x2 > x1) setZoom([minT + x1 * (maxT - minT), minT + x2 * (maxT - minT)]);
                }
                setDrag(null);
              }}
            >
              <line x1="30" y1="128" x2="890" y2="128" stroke="#1F2937" />
              {buckets.map((b, i) => {
                const x = 30 + i * (860 / buckets.length), bw = Math.max(4, 860 / buckets.length - 2);
                let y = 128;
                return (
                  <g key={i} onMouseEnter={() => setHoverIdx(i)} onMouseLeave={() => setHoverIdx(null)}>
                    {b.total === 0 ? <rect x={x} y={127} width={bw} height={1} fill="#1F2937" /> :
                      (["DEBUG", "INFO", "WARN", "ERROR", "FATAL"] as Lvl[]).map((l) => {
                        const c = b.cnt[l]; if (!c) return null;
                        const h = Math.max(2, (c / maxB) * 112); y -= h;
                        return <rect key={l} x={x} y={y} width={bw} height={h} fill={COL[l]} />;
                      })}
                    <rect x={x} y={16} width={bw} height={112} fill="transparent" />
                  </g>
                );
              })}
              {drag && <rect x={Math.min(drag[0], drag[1])} y={16} width={Math.abs(drag[1] - drag[0])} height={112} fill="rgba(56,189,248,0.2)" stroke="#38BDF8" />}
            </svg>
            {hoverIdx !== null && buckets[hoverIdx] && (
              <div style={{ fontSize: 11, color: "#94A3B8", marginTop: 4, fontFamily: "monospace" }}>
                Bucket {new Date(buckets[hoverIdx].start).toISOString().slice(11, 19)} UTC — Total: <b style={{ color: "#F1F5F9" }}>{buckets[hoverIdx].total}</b> (FATAL:{buckets[hoverIdx].cnt.FATAL} ERR:{buckets[hoverIdx].cnt.ERROR} WARN:{buckets[hoverIdx].cnt.WARN} INFO:{buckets[hoverIdx].cnt.INFO})
              </div>
            )}
            <div style={{ display: "flex", gap: 12, marginTop: 6 }}>
              {LVLS.map((l) => (
                <span key={l} onClick={() => { const n = new Set(hiddenLvls); if (n.has(l)) n.delete(l); else n.add(l); setHiddenLvls(n); }} style={{ fontSize: 11, cursor: "pointer", opacity: hiddenLvls.has(l) ? 0.35 : 1, display: "inline-flex", alignItems: "center", gap: 4 }}>
                  <span style={{ width: 9, height: 9, background: COL[l], display: "inline-block", borderRadius: 2 }} />{l}
                </span>
              ))}
            </div>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "2.4fr 1fr", gap: 12 }}>
            <div style={{ background: "#111827", border: "1px solid #1F2937", borderRadius: 8, padding: 12, overflow: "auto", maxHeight: 440 }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5 }}>
                <thead><tr style={{ color: "#94A3B8", borderBottom: "1px solid #1F2937" }}><th style={{ padding: 6, textAlign: "left" }}>Timestamp</th><th style={{ padding: 6, textAlign: "left" }}>Level</th><th style={{ padding: 6, textAlign: "left" }}>Service</th><th style={{ padding: 6, textAlign: "left" }}>Host/IP</th><th style={{ padding: 6, textAlign: "left" }}>Message</th></tr></thead>
                <tbody>
                  {visible.slice(0, 150).map((e, i) => (
                    <tr key={e.event_id || i} onClick={() => setSelected(e)} style={{ borderBottom: "1px solid #1F2937", borderLeft: `3px solid ${e._lvl === "ERROR" || e._lvl === "FATAL" ? COL[e._lvl] : e._lvl === "WARN" ? COL.WARN : "transparent"}`, cursor: "pointer" }}>
                      <td style={{ padding: 6, color: "#94A3B8", fontFamily: "monospace", whiteSpace: "nowrap" }}>{(e.timestamp || "").slice(0, 19)}</td>
                      <td style={{ padding: 6 }}><span style={{ background: BG[e._lvl], color: COL[e._lvl], padding: "2px 6px", borderRadius: 4, fontSize: 10.5, fontWeight: 700 }}>{e._lvl}</span></td>
                      <td style={{ padding: 6, whiteSpace: "nowrap" }}>{e._svc}</td>
                      <td style={{ padding: 6, fontFamily: "monospace", whiteSpace: "nowrap" }}>{e.source_ip || e.hostname || "-"}</td>
                      <td style={{ padding: 6, fontFamily: "monospace" }}>{e.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div style={{ background: "#111827", border: "1px solid #1F2937", borderRadius: 8, padding: 12 }}>
              <div style={{ fontWeight: 700, marginBottom: 8 }}>Correlated Incidents</div>
              {incidents.length === 0 ? <div style={{ color: "#94A3B8", fontSize: 12 }}>No correlated incidents.</div> : incidents.map((inc) => (
                <div key={inc.incident_id} onClick={() => setSelected(inc)} style={{ padding: 8, borderBottom: "1px solid #1F2937", cursor: "pointer" }}>
                  <strong>{inc.title}</strong>
                  <div style={{ fontSize: 11, color: "#94A3B8" }}>{inc.stages.join(" -> ")} ({inc.event_count})</div>
                </div>
              ))}
            </div>
          </div>
        </main>
      </div>

      {selected && (
        <div onClick={() => setSelected(null)} style={{ position: "fixed", inset: 0, background: "rgba(11,15,25,0.7)", display: "flex", justifyContent: "flex-end", zIndex: 50 }}>
          <div onClick={(e) => e.stopPropagation()} style={{ width: 540, background: "#111827", borderLeft: "1px solid #334155", padding: 18, display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <strong>Detail Inspector</strong>
              <div style={{ display: "flex", gap: 6 }}>
                <button onClick={() => navigator.clipboard.writeText(JSON.stringify(selected, null, 2))} style={{ background: "#1E293B", color: "#CBD5E1", border: "1px solid #334155", borderRadius: 6, padding: "4px 10px", cursor: "pointer" }}>Copy JSON</button>
                <button onClick={() => setSelected(null)} style={{ background: "#1E293B", color: "#CBD5E1", border: "1px solid #334155", borderRadius: 6, padding: "4px 10px", cursor: "pointer" }}>Close</button>
              </div>
            </div>
            <pre style={{ flex: 1, margin: 0, padding: 12, background: "#0B0F19", borderRadius: 6, overflow: "auto", fontSize: 12, fontFamily: "monospace", color: "#CBD5E1" }}>{JSON.stringify(selected, null, 2)}</pre>
          </div>
        </div>
      )}
    </div>
  );
}