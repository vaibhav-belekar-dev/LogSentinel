import { useEffect, useState, type FormEvent, type ReactNode } from "react";

interface UserInfo {
  username: string;
  role: string;
}

const TOKEN_KEY = "logsentinel_token";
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

  function handleLogout() {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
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
        <form onSubmit={handleLogin} style={{ width: "100%", maxWidth: "380px", background: "#111827", border: "1px solid #1e293b", borderRadius: "12px", padding: "28px", boxShadow: "0 20px 50px rgba(0,0,0,0.5)" }}>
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
            placeholder="Default: admin123 or analyst123"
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
            Roles: admin (full access) ? analyst (read-only rules/webhooks)
          </div>
        </form>
      </div>
    );
  }

  return (
    <>
      {authRequired && user && (
        <div style={{ position: "fixed", bottom: "12px", right: "14px", zIndex: 9999, display: "flex", alignItems: "center", gap: "8px", background: "rgba(17,24,39,0.92)", border: "1px solid #334155", borderRadius: "999px", padding: "5px 12px", fontSize: "12px", color: "#e2e8f0", backdropFilter: "blur(6px)" }}>
          <span style={{ color: user.role === "admin" ? "#60a5fa" : "#34d399", fontWeight: 600 }}>
            {user.username} ({user.role})
          </span>
          <button
            onClick={handleLogout}
            style={{ background: "transparent", border: "none", color: "#94a3b8", cursor: "pointer", fontSize: "12px", padding: "0 2px" }}
          >
            Sign Out
          </button>
        </div>
      )}
      {children}
    </>
  );
}
