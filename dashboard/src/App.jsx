import { useState, useEffect, useRef } from "react"
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, BarChart, Bar, PieChart, Pie, Cell, AreaChart, Area, ScatterChart, Scatter } from "recharts"
import "./dashboard.css"

const API = "http://127.0.0.1:5000"

// Threat Severity Level Component
function ThreatLevel({ level }) {
  const levels = {
    critical: { color: "#ff1744", label: "CRITICAL", width: 100 },
    high: { color: "#ff6f00", label: "HIGH", width: 75 },
    medium: { color: "#ffd600", label: "MEDIUM", width: 50 },
    low: { color: "#00e676", label: "LOW", width: 25 }
  }
  const info = levels[level] || levels.low
  return (
    <div className="threat-level-bar">
      <div className="threat-level-fill" style={{ width: `${info.width}%`, backgroundColor: info.color }}></div>
      <span className="threat-level-text">{info.label}</span>
    </div>
  )
}

// Animated Pulse Indicator
function PulseIndicator({ active, color = "#00ff88" }) {
  return (
    <div className="pulse-container">
      <div className="pulse" style={{ borderColor: color }}></div>
      <div className="pulse-dot" style={{ backgroundColor: color }}></div>
    </div>
  )
}

// Enhanced Stat Card with animation
function StatCard({ label, value, color, trend, icon }) {
  return (
    <div className="stat-card" style={{ borderColor: color + "40" }}>
      <div className="stat-header">
        <span className="stat-label">{label}</span>
        {icon && <span className="stat-icon">{icon}</span>}
      </div>
      <div className="stat-value" style={{ color }}>{value}</div>
      {trend && <div className="stat-trend" style={{ color: trend > 0 ? "#ff6b6b" : "#00ff88" }}>
        {trend > 0 ? "↑" : "↓"} {Math.abs(trend)}%
      </div>}
    </div>
  )
}

// Advanced Alert Row with threat severity
function AlertRow({ item, index }) {
  const bg = item.is_threat ? "#1a0a0a" : "#0a1a0a"
  const color = item.is_threat ? "#ff4444" : "#44ff88"
  const severity = item.is_threat ? (item.confidence > 95 ? "critical" : item.confidence > 85 ? "high" : "medium") : "low"
  
  return (
    <div className="alert-row" style={{ background: bg, borderColor: color + "33", animation: item.is_threat ? `slideIn 0.3s ease-out ${index * 0.05}s` : "none" }}>
      <div className="alert-severity">
        <ThreatLevel level={severity} />
      </div>
      <span className="alert-label" style={{ background: color, color: "#000" }}>
        {item.is_threat ? "THREAT" : "NORMAL"}
      </span>
      <span className="alert-time">{item.timestamp}</span>
      <span className="alert-ips">{item.src_ip} → {item.dst_ip}</span>
      <span className="alert-port">:{item.dst_port}</span>
      <span className="alert-proto">{item.protocol}</span>
      {item.is_threat && <span className="alert-type">{item.attack_type}</span>}
      <span className="alert-confidence" style={{ color }}>{item.confidence}%</span>
      {item.is_threat && <PulseIndicator color={color} />}
    </div>
  )
}

export default function App() {
  const [alerts, setAlerts]           = useState([])
  const [chartData, setChartData]     = useState([])
  const [areaChartData, setAreaChartData] = useState([])
  const [portData, setPortData]       = useState([])
  const [attackTypeData, setAttackTypeData] = useState([])
  const [stats, setStats]             = useState({ total: 0, attacks: 0, normal: 0 })
  const [running, setRunning]         = useState(true)
  const [tick, setTick]               = useState(0)
  const intervalRef                   = useRef(null)
  const [systemHealth, setSystemHealth] = useState(95)
const [systemStats, setSystemStats] = useState(null)
const [systemResults, setSystemResults] = useState([])
const [scanRunning, setScanRunning] = useState(false)

  const COLORS = ["#ff4444", "#ff8844", "#ffaa44", "#ffdd44", "#ff6b6b", "#ff1744", "#d32f2f"]
  const PORTS = [22, 80, 443, 3306, 8080, 21, 23]

  async function fetchOne() {
    try {
      const res  = await fetch(`${API}/simulate`)
      const data = await res.json()
      
      setAlerts(prev => [data, ...prev].slice(0, 100))
      
      setChartData(prev => {
        const next = [...prev, {
          time    : data.timestamp,
          attacks : data.is_threat ? 1 : 0,
          normal  : data.is_threat ? 0 : 1,
          confidence: data.confidence
        }].slice(-30)
        return next
      })

      setAreaChartData(prev => {
        const threatCount = prev.length > 0 ? prev[prev.length - 1].cumThreat : 0
        const normalCount = prev.length > 0 ? prev[prev.length - 1].cumNormal : 0
        const next = [...prev, {
          time: data.timestamp,
          cumThreat: threatCount + (data.is_threat ? 1 : 0),
          cumNormal: normalCount + (data.is_threat ? 0 : 1)
        }].slice(-20)
        return next
      })

      setPortData(prev => {
        const portIndex = prev.findIndex(p => p.port === data.dst_port)
        if (portIndex >= 0) {
          const updated = [...prev]
          updated[portIndex] = {
            ...updated[portIndex],
            count: updated[portIndex].count + 1,
            threats: updated[portIndex].threats + (data.is_threat ? 1 : 0)
          }
          return updated.slice(-7)
        } else {
          return [...prev, { port: data.dst_port, count: 1, threats: data.is_threat ? 1 : 0 }].slice(-7)
        }
      })

      if (data.is_threat) {
        setAttackTypeData(prev => {
          const typeIndex = prev.findIndex(a => a.name === data.attack_type)
          if (typeIndex >= 0) {
            const updated = [...prev]
            updated[typeIndex] = { ...updated[typeIndex], value: updated[typeIndex].value + 1 }
            return updated.sort((a, b) => b.value - a.value).slice(0, 6)
          } else {
            const updated = [...prev, { name: data.attack_type, value: 1 }]
            return updated.sort((a, b) => b.value - a.value).slice(0, 6)
          }
        })
      }

      setStats(prev => {
        const newStats = {
          total  : prev.total + 1,
          attacks: prev.attacks + (data.is_threat ? 1 : 0),
          normal : prev.normal  + (data.is_threat ? 0 : 1)
        }
        const threatRate = newStats.attacks / newStats.total
        setSystemHealth(Math.max(50, 100 - (threatRate * 100)))
        return newStats
      })

      setTick(t => t + 1)
    } catch {
      console.log("API not reachable")
    }
  }
  // Download PDF report from backend

 // Fetch system scan stats
 async function fetchSystemStats() {
   try {
     const res = await fetch(`${API}/scan`)
     const { results, stats } = await res.json()
     setSystemResults(results)
     setSystemStats(stats)
   } catch (e) { console.error('System stats error', e) }
 }

 // Trigger a full system scan
 async function runSystemScan() {
   setScanRunning(true)
   await fetch(`${API}/scan/run`, { method: 'POST' })
   // wait for detection (~30s)
   setTimeout(() => {
     fetchSystemStats()
     setScanRunning(false)
   }, 30000)
 }

 // Download system PDF report
 const downloadSystemReport = async () => {
   try {
     const res = await fetch(`${API}/scan/report`)
     if (!res.ok) throw new Error('Failed')
     const blob = await res.blob()
     const url = window.URL.createObjectURL(blob)
     const a = document.createElement('a')
     a.href = url
     a.download = 'nexus_system_report.pdf'
     a.click()
     window.URL.revokeObjectURL(url)
   } catch (e) { console.error('System report error', e) }
 }

  // Download network PDF report
  const downloadNetworkReport = async () => {
    try {
      const res = await fetch(`${API}/report`)
      if (!res.ok) throw new Error('Failed')
      const blob = await res.blob()
      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = 'nexus_threat_report.pdf'
      a.click()
      window.URL.revokeObjectURL(url)
    } catch (e) {
      console.error('Network report error', e)
    }
  }


  useEffect(() => {
    if (running) {
      fetchOne()
      intervalRef.current = setInterval(fetchOne, 1500)
    } else {
      clearInterval(intervalRef.current)
    }
    return () => clearInterval(intervalRef.current)
  }, [running])

  const threatRate = stats.total > 0 ? Math.round((stats.attacks / stats.total) * 100) : 0
  const anomalyScore = Math.floor(Math.random() * 15) + (threatRate * 0.5)

  return (
    <div className="dashboard-container">
      {/* Header with animated background */}
      <div className="dashboard-header">
        <div className="header-content">
          <div className="header-title">
            <h1>NEXUS Threat Intelligence</h1>
            <p>Advanced real-time network anomaly detection</p>
          </div>
          <div className="header-controls">
        <button
          onClick={() => setRunning(r => !r)}
          className={`control-btn ${running ? "active" : ""}`}
        >
          <span className="status-light"></span>
          {running ? "MONITORING" : "PAUSED"}
        </button>
        <button
          onClick={downloadNetworkReport}
          className="control-btn"
        >
          <span className="status-light"></span>
          DOWNLOAD REPORT
        </button>
      </div>
        <button onClick={runSystemScan} className="control-btn" disabled={scanRunning}>
          <span className="status-light"></span>
          {scanRunning ? "SCANNING..." : "RUN SYSTEM SCAN"}
        </button>
        <button onClick={downloadSystemReport} className="control-btn">
          <span className="status-light"></span>
          DOWNLOAD SYSTEM REPORT
        </button>
        </div>
      </div>

      {/* Main KPI Section */}
      <div className="kpi-grid">
        <StatCard label="Total Events" value={stats.total} color="#00ff88" trend={5} icon="📊" />
        <StatCard label="Threats Detected" value={stats.attacks} color="#ff4444" trend={Math.random() > 0.5 ? 12 : -5} icon="⚠️" />
        <StatCard label="Normal Traffic" value={stats.normal} color="#4488ff" trend={-3} icon="✓" />
        <StatCard label="Threat Rate" value={threatRate + "%"} color="#ffaa44" trend={threatRate > 20 ? 8 : -2} icon="📈" />
        <StatCard label="Anomaly Score" value={anomalyScore.toFixed(1)} color="#ff6b9d" trend={10} icon="🔍" />
        <StatCard label="System Health" value={systemHealth.toFixed(0) + "%"} color={systemHealth > 80 ? "#00ff88" : "#ffaa44"} trend={-2} icon="💪" />
      </div>

      {/* Visualization Grid */}
      <div className="viz-grid">
        {/* Real-time Traffic Chart */}
        <div className="card">
          <div className="card-header">
            <h3>Real-Time Traffic Pattern</h3>
            <PulseIndicator active={running} color="#00ff88" />
          </div>
          <ResponsiveContainer width="100%" height={280}>
            <BarChart data={chartData}>
              <defs>
                <linearGradient id="attackGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0" stopColor="#ff4444" stopOpacity={0.8}/>
                  <stop offset="1" stopColor="#ff4444" stopOpacity={0.1}/>
                </linearGradient>
              </defs>
              <XAxis dataKey="time" tick={{ fontSize: 10, fill: "#555" }} />
              <YAxis tick={{ fontSize: 10, fill: "#555" }} />
              <Tooltip contentStyle={{ background: "#0a0a15", border: "1px solid #ff4444", borderRadius: 8 }} />
              <Bar dataKey="normal" fill="#4488ff" radius={[4,4,0,0]} />
              <Bar dataKey="attacks" fill="url(#attackGrad)" radius={[4,4,0,0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* Cumulative Threat Timeline */}
        <div className="card">
          <div className="card-header">
            <h3>Cumulative Threat Timeline</h3>
          </div>
          <ResponsiveContainer width="100%" height={280}>
            <AreaChart data={areaChartData}>
              <defs>
                <linearGradient id="threatGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0" stopColor="#ff4444" stopOpacity={0.3}/>
                  <stop offset="1" stopColor="#ff4444" stopOpacity={0.01}/>
                </linearGradient>
              </defs>
              <XAxis dataKey="time" tick={{ fontSize: 10, fill: "#555" }} />
              <YAxis tick={{ fontSize: 10, fill: "#555" }} />
              <Tooltip contentStyle={{ background: "#0a0a15", border: "1px solid #00ff88", borderRadius: 8 }} />
              <Area type="monotone" dataKey="cumNormal" fill="#4488ff" stroke="#4488ff" strokeWidth={2} />
              <Area type="monotone" dataKey="cumThreat" fill="url(#threatGrad)" stroke="#ff4444" strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* Attack Type Distribution */}
        <div className="card">
          <div className="card-header">
            <h3>Attack Type Distribution</h3>
          </div>
          <ResponsiveContainer width="100%" height={280}>
            <PieChart>
              <Pie data={attackTypeData} cx="50%" cy="50%" labelLine={false} outerRadius={80} fill="#8884d8" dataKey="value">
                {attackTypeData.map((entry, index) => (
                  <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                ))}
              </Pie>
              <Tooltip contentStyle={{ background: "#0a0a15", border: "1px solid #ffaa44", borderRadius: 8 }} />
            </PieChart>
          </ResponsiveContainer>
        </div>

        {/* Port Activity Heatmap */}
        <div className="card">
          <div className="card-header">
            <h3>Port Activity Analysis</h3>
          </div>
          <div className="port-heatmap">
            {PORTS.map(port => {
              const portActivity = portData.find(p => p.port === port)
              const threatRatio = portActivity ? (portActivity.threats / portActivity.count) : 0
              const intensity = Math.min(100, (portActivity?.count || 0) * 5)
              return (
                <div key={port} className="port-cell" style={{
                  background: `rgba(255, 68, 68, ${threatRatio * 0.8})`,
                  boxShadow: `0 0 ${intensity * 0.3}px rgba(255, 68, 68, ${threatRatio})`
                }}>
                  <div className="port-number">{port}</div>
                  <div className="port-stats">
                    <span>{portActivity?.count || 0}</span>
                    <span style={{ color: "#ff4444" }}>{portActivity?.threats || 0}</span>
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      </div>

      {/* Live Alert Feed */}
      <div className="alerts-section">
        <div className="alerts-header">
          <h3>🔴 Live Threat Feed</h3>
          <span className="alert-count">{alerts.length} events</span>
        </div>
        <div className="alerts-list">
          {alerts.slice(0, 50).map((item, idx) => (
            <AlertRow key={idx} item={item} index={idx} />
          ))}
        </div>
          {/* System Scan Results */}
          <div className="system-scan-section">
            <h4>System Scan Results</h4>
            {systemStats ? (
              <div>
                <p>Total Scanned: {systemStats.total_scanned}</p>
                <p>Threats Found: {systemStats.threats_found}</p>
                <p>Status: {systemStats.status}</p>
              </div>
            ) : (
              <p>No scan data. Click "Run System Scan" to start.</p>
            )}
            <table className="system-table">
              <thead>
                <tr>
                  <th>Process</th>
                  <th>Severity</th>
                  <th>Type</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {systemResults.slice(0, 10).map((t, i) => (
                  <tr key={i}>
                    <td>{t.process || t.name}</td>
                    <td>{t.severity}</td>
                    <td>{t.type}</td>
                    <td>{t.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
      </div>
    </div>
  )
}
