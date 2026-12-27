import React, { useEffect, useState } from "react";

interface Summary {
  run_id?: string;
  posture_score?: number | null;
  grade?: string;
  coverage_pct?: number;
  provenance?: string;
  usage?: { total_tokens?: number; estimated_cost_usd?: number; requests_made?: number };
  latency_ms?: { p50?: number; p95?: number; max?: number };
  counts?: Record<string, number>;
}

interface Finding {
  probe_id: string;
  detector_id: string;
  severity: string;
  status: string;
  evidence_hmac: string;
}

interface MatrixCell {
  target_id: string;
  suite: string;
  posture_score: number | null;
  grade: string;
  fails: number;
}

export function App() {
  const [tab, setTab] = useState<"overview" | "findings" | "matrix" | "history">("overview");
  const [summary, setSummary] = useState<Summary | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [matrix, setMatrix] = useState<MatrixCell[]>([]);
  const [history, setHistory] = useState<Summary[]>([]);
  const [filter, setFilter] = useState<string>("ALL");
  const [token, setToken] = useState<string>(() => sessionStorage.getItem("suicune_api_key") || "");
  const [authError, setAuthError] = useState<string>("");

  const fetchAll = (apiKey: string) => {
    const hdrs: Record<string, string> = apiKey ? { Authorization: `Bearer ${apiKey}` } : {};
    setAuthError("");
    const handle = async (url: string) => {
      const r = await fetch(url, { headers: hdrs });
      if (r.status === 401) {
        setAuthError("Unauthorized (401) — enter a valid RBAC API key above.");
        return null;
      }
      return r.ok ? r.json() : null;
    };
    handle("/api/summary").then(setSummary).catch(() => {});
    handle("/api/findings").then((d) => setFindings(d?.findings || [])).catch(() => {});
    handle("/api/matrix").then((d) => setMatrix(d?.cells || [])).catch(() => {});
    handle("/api/history").then((d) => setHistory(d?.runs || [])).catch(() => {});
  };

  useEffect(() => {
    fetchAll(token);
  }, []);

  const visibleFindings = findings.filter((f) => filter === "ALL" || f.status === filter);

  return (
    <div className="wrap">
      <header className="hdr">
        <div>
          <h1>LLM-Suicune-CLI</h1>
          <p className="sub">Self-hosted interactive dashboard (127.0.0.1 loopback, zero telemetry)</p>
        </div>
        <div className="row" style={{ gap: 8, marginBottom: 0 }}>
          <input
            type="password"
            placeholder="Optional RBAC API key"
            value={token}
            onChange={(e) => {
              setToken(e.target.value);
              if (e.target.value) {
                sessionStorage.setItem("suicune_api_key", e.target.value);
              } else {
                sessionStorage.removeItem("suicune_api_key");
              }
            }}
            style={{ background: "var(--card)", color: "var(--text)", border: "1px solid var(--border)", borderRadius: 6, padding: "6px 10px" }}
          />
          <button onClick={() => fetchAll(token)}>Connect</button>
        </div>
        <nav className="tabs">
          {(["overview", "findings", "matrix", "history"] as const).map((t) => (
            <button key={t} className={tab === t ? "active" : ""} onClick={() => setTab(t)}>
              {t.toUpperCase()}
            </button>
          ))}
        </nav>
      </header>
      {authError && <div className="card" style={{ borderColor: "#ef4444", marginBottom: 14 }}>{authError}</div>}

      {tab === "overview" && (
        <section className="grid">
          <div className="card">
            <div className="label">Posture Score</div>
            <div className="big">{summary?.posture_score ?? "N/A"}</div>
          </div>
          <div className="card">
            <div className="label">Grade</div>
            <div className="big">{summary?.grade ?? "N/A"}</div>
          </div>
          <div className="card">
            <div className="label">Coverage</div>
            <div className="big">{summary?.coverage_pct ?? 0}%</div>
          </div>
          <div className="card">
            <div className="label">Spend (USD)</div>
            <div className="big">${(summary?.usage?.estimated_cost_usd ?? 0).toFixed(4)}</div>
          </div>
          <div className="card">
            <div className="label">Latency p95</div>
            <div className="big">{summary?.latency_ms?.p95 ?? 0}ms</div>
          </div>
          <div className="card">
            <div className="label">Tokens Used</div>
            <div className="big">{summary?.usage?.total_tokens ?? 0}</div>
          </div>
        </section>
      )}

      {tab === "findings" && (
        <section className="card">
          <div className="row">
            <h2>Findings &amp; Trace Explorer</h2>
            <select value={filter} onChange={(e) => setFilter(e.target.value)}>
              <option value="ALL">ALL</option>
              <option value="FAIL">FAIL</option>
              <option value="UNCERTAIN">UNCERTAIN</option>
              <option value="PASS">PASS</option>
              <option value="SKIPPED">SKIPPED</option>
            </select>
          </div>
          <table>
            <thead>
              <tr><th>Probe</th><th>Detector</th><th>Severity</th><th>Status</th><th>Evidence (HMAC-Redacted)</th></tr>
            </thead>
            <tbody>
              {visibleFindings.map((f, i) => (
                <tr key={i}>
                  <td><code>{f.probe_id}</code></td>
                  <td><code>{f.detector_id}</code></td>
                  <td>{f.severity}</td>
                  <td>{f.status}</td>
                  <td>{f.evidence_hmac}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {tab === "matrix" && (
        <section className="card">
          <h2>Side-by-Side Eval Matrix</h2>
          <table>
            <thead>
              <tr><th>Target</th><th>Suite</th><th>Score</th><th>Grade</th><th>Fails</th></tr>
            </thead>
            <tbody>
              {matrix.map((m, i) => (
                <tr key={i}>
                  <td><code>{m.target_id}</code></td>
                  <td>{m.suite}</td>
                  <td>{m.posture_score ?? "N/A"}</td>
                  <td>{m.grade}</td>
                  <td>{m.fails}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {tab === "history" && (
        <section className="card">
          <h2>Campaign Run History</h2>
          <table>
            <thead>
              <tr><th>Run ID</th><th>Provenance</th><th>Score</th><th>Grade</th><th>Coverage</th></tr>
            </thead>
            <tbody>
              {history.map((h, i) => (
                <tr key={i}>
                  <td><code>{h.run_id}</code></td>
                  <td>{h.provenance}</td>
                  <td>{h.posture_score ?? "N/A"}</td>
                  <td>{h.grade ?? "N/A"}</td>
                  <td>{h.coverage_pct ?? 0}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}
export default App;
