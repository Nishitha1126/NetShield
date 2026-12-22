import React, { useState, useEffect } from "react";

export default function App() {
  const [stats, setStats] = useState({ total_queries: 0, blocked_queries: 0, allowed_queries: 0, avg_latency_ms: 0 });
  const [logs, setLogs] = useState([]);
  const [domainInput, setDomainInput] = useState("");
  const [queryResult, setQueryResult] = useState(null);

  const fetchDashboardData = async () => {
    try {
      const statsRes = await fetch("http://localhost:8000/api/v1/stats");
      const logsRes = await fetch("http://localhost:8000/api/v1/dns/logs");
      setStats(await statsRes.json());
      setLogs(await logsRes.json());
    } catch (err) {
      console.error("API Error:", err);
    }
  };

  useEffect(() => {
    fetchDashboardData();
    const interval = setInterval(fetchDashboardData, 3000);
    return () => clearInterval(interval);
  }, []);

  const handleTestQuery = async (e) => {
    e.preventDefault();
    if (!domainInput) return;
    const res = await fetch("http://localhost:8000/api/v1/dns/resolve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain: domainInput, qtype: "A", transport: "HTTPS" })
    });
    setQueryResult(await res.json());
    setDomainInput("");
    fetchDashboardData();
  };

  return (
    <div className="min-h-screen bg-slate-900 text-slate-100 p-8 font-sans">
      <header className="mb-8 flex justify-between items-center border-b border-slate-700 pb-4">
        <div>
          <h1 className="text-3xl font-bold text-sky-400">NetShield DNS</h1>
          <p className="text-slate-400 text-sm">ISRO Secure DNS Resolver & Threat Intelligence Gateway</p>
        </div>
        <span className="bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 px-3 py-1 rounded-full text-sm font-semibold">
          ● System Active
        </span>
      </header>

      {/* Metrics Row */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-8">
        <div className="bg-slate-800 p-5 rounded-xl border border-slate-700">
          <p className="text-slate-400 text-xs font-semibold uppercase">Total Queries</p>
          <p className="text-3xl font-bold mt-2">{stats.total_queries}</p>
        </div>
        <div className="bg-slate-800 p-5 rounded-xl border border-slate-700">
          <p className="text-slate-400 text-xs font-semibold uppercase">Blocked Threats</p>
          <p className="text-3xl font-bold text-rose-400 mt-2">{stats.blocked_queries}</p>
        </div>
        <div className="bg-slate-800 p-5 rounded-xl border border-slate-700">
          <p className="text-slate-400 text-xs font-semibold uppercase">Allowed Traffic</p>
          <p className="text-3xl font-bold text-emerald-400 mt-2">{stats.allowed_queries}</p>
        </div>
        <div className="bg-slate-800 p-5 rounded-xl border border-slate-700">
          <p className="text-slate-400 text-xs font-semibold uppercase">Avg Latency</p>
          <p className="text-3xl font-bold text-sky-400 mt-2">{stats.avg_latency_ms} ms</p>
        </div>
      </div>

      {/* Test Resolver Form */}
      <div className="bg-slate-800 p-6 rounded-xl border border-slate-700 mb-8">
        <h2 className="text-lg font-semibold mb-4">Live DNS Inspector Test</h2>
        <form onSubmit={handleTestQuery} className="flex gap-4">
          <input
            type="text"
            placeholder="Enter domain (e.g., isro.gov.in or x98fka1002z.com)"
            value={domainInput}
            onChange={(e) => setDomainInput(e.target.value)}
            className="flex-1 bg-slate-900 border border-slate-700 rounded-lg px-4 py-2 text-slate-100 focus:outline-none focus:border-sky-500"
          />
          <button type="submit" className="bg-sky-500 hover:bg-sky-600 text-white font-medium px-6 py-2 rounded-lg transition">
            Inspect Domain
          </button>
        </form>

        {queryResult && (
          <div className={`mt-4 p-4 rounded-lg border ${queryResult.action === 'BLOCK' ? 'bg-rose-950/30 border-rose-800 text-rose-300' : 'bg-emerald-950/30 border-emerald-800 text-emerald-300'}`}>
            <p><strong>Status:</strong> {queryResult.action} | <strong>IP:</strong> {queryResult.resolved_ip} | <strong>Latency:</strong> {queryResult.latency_ms}ms</p>
            <p className="text-sm mt-1"><strong>Diagnostic:</strong> {queryResult.reason}</p>
          </div>
        )}
      </div>

      {/* Live Logs Table */}
      <div className="bg-slate-800 rounded-xl border border-slate-700 overflow-hidden">
        <div className="p-4 border-b border-slate-700 font-semibold">Real-Time Threat & Query Logs</div>
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="bg-slate-900 text-slate-400 text-xs uppercase border-b border-slate-700">
              <th className="p-3">Domain</th>
              <th className="p-3">Action</th>
              <th className="p-3">Resolved IP</th>
              <th className="p-3">Reason</th>
              <th className="p-3">Latency</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-700 text-sm">
            {logs.map((log, idx) => (
              <tr key={idx} className="hover:bg-slate-700/50 transition">
                <td className="p-3 font-mono text-slate-200">{log.domain}</td>
                <td className="p-3">
                  <span className={`px-2 py-1 rounded text-xs font-bold ${log.action === 'BLOCK' ? 'bg-rose-500/20 text-rose-400' : 'bg-emerald-500/20 text-emerald-400'}`}>
                    {log.action}
                  </span>
                </td>
                <td className="p-3 font-mono text-slate-400">{log.resolved_ip}</td>
                <td className="p-3 text-slate-300">{log.reason}</td>
                <td className="p-3 font-mono text-sky-400">{log.latency_ms} ms</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}