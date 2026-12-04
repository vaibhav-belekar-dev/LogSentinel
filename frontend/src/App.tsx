import { useEffect, useState } from "react";

interface LogEvent {
  event_id?: string;
  timestamp: string;
  severity: string;
  source: string;
  source_ip?: string;
  hostname?: string;
  message: string;
}

export default function App() {
  const [events, setEvents] = useState<LogEvent[]>([]);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("checking...");
  const [selected, setSelected] = useState<LogEvent | null>(null);

  async function load() {
    const h = await (await fetch("/api/v1/health")).json();
    setStatus(h.opensearch);
    const data = await (await fetch(`/api/v1/events?q=${encodeURIComponent(query)}&limit=100`)).json();
    setEvents(data.events || []);
  }

  useEffect(() => { load(); }, []);

  return (
    <div style={{ minHeight: "100vh", background: "#0B0F19", color: "#F1F5F9", padding: 20 }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16, paddingBottom: 12, borderBottom: "1px solid #1F2937" }}>
        <strong style={{ fontSize: 18 }}>LogSentinel SIEM (React + TypeScript)</strong>
        <span style={{ fontSize: 12, padding: "4px 10px", borderRadius: 999, background: "rgba(16,185,129,0.15)", color: "#10B981" }}>
          OpenSearch: {status}
        </span>
      </header>
      <div style={{ display: "flex", gap: 8, marginBottom: 16 }}>
        <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search events..." style={{ flex: 1, padding: "8px 12px", background: "#0F172A", color: "#F1F5F9", border: "1px solid #334155", borderRadius: 6 }} />
        <button onClick={load} style={{ padding: "8px 14px", background: "#38BDF8", color: "#0B0F19", fontWeight: 700, border: "none", borderRadius: 6, cursor: "pointer" }}>Run Query</button>
      </div>
      <div style={{ background: "#111827", border: "1px solid #1F2937", borderRadius: 8, overflow: "auto" }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
          <thead><tr style={{ color: "#94A3B8", borderBottom: "1px solid #1F2937" }}><th style={{ padding: 10, textAlign: "left" }}>Timestamp</th><th style={{ padding: 10, textAlign: "left" }}>Severity</th><th style={{ padding: 10, textAlign: "left" }}>Source</th><th style={{ padding: 10, textAlign: "left" }}>IP</th><th style={{ padding: 10, textAlign: "left" }}>Message</th></tr></thead>
          <tbody>
            {events.map((ev, i) => (
              <tr key={ev.event_id || i} onClick={() => setSelected(ev)} style={{ borderBottom: "1px solid #1F2937", cursor: "pointer" }}>
                <td style={{ padding: 8, color: "#94A3B8", whiteSpace: "nowrap" }}>{(ev.timestamp || "").slice(0, 19)}</td>
                <td style={{ padding: 8, fontWeight: 700 }}>{ev.severity.toUpperCase()}</td>
                <td style={{ padding: 8 }}>{ev.source}</td>
                <td style={{ padding: 8 }}>{ev.source_ip || "-"}</td>
                <td style={{ padding: 8, fontFamily: "monospace" }}>{ev.message}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {selected && (
        <div onClick={() => setSelected(null)} style={{ position: "fixed", inset: 0, background: "rgba(11,15,25,0.7)", display: "flex", justifyContent: "flex-end" }}>
          <pre onClick={(e) => e.stopPropagation()} style={{ width: 520, margin: 0, padding: 20, background: "#111827", borderLeft: "1px solid #334155", overflow: "auto", fontSize: 12 }}>
            {JSON.stringify(selected, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}