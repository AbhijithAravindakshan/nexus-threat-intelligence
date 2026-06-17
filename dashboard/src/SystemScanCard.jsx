import React from 'react';

export default function SystemScanCard({
  systemStats,
  systemResults,
  scanRunning,
  runSystemScan,
  downloadSystemReport,
  downloadNetworkReport,
}) {
  return (
    <div className="card system-card">
      <div className="card-header">
        <h3>System Scan</h3>
      </div>
      <div className="card-body">
        <button
          onClick={runSystemScan}
          className="control-btn"
          disabled={scanRunning}
        >
          {scanRunning ? 'SCANNING...' : 'RUN SYSTEM SCAN'}
        </button>
        <button onClick={downloadSystemReport} className="control-btn">
          DOWNLOAD SYSTEM REPORT
        </button>
        <button onClick={downloadNetworkReport} className="control-btn">
          DOWNLOAD NETWORK REPORT
        </button>
        <div className="scan-stats">
          {systemStats ? (
            <div>
              <p>Total Scanned: {systemStats.total_scanned}</p>
              <p>Threats Found: {systemStats.threats_found}</p>
              <p>Status: {systemStats.status}</p>
            </div>
          ) : (
            <p>No scan data. Click "Run System Scan" to start.</p>
          )}
        </div>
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
  );
}
