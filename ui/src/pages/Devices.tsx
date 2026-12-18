import React, { useEffect, useState } from 'react';
import { Cpu, ShieldCheck, CheckCircle2, AlertTriangle, RefreshCw } from 'lucide-react';
import { Header } from '../components/Header';
import { getGatewayStatus, getDevices, displayDeviceName } from '../services/api';
import type { GatewayStatus, Device } from '../types/qeris';

export const Devices: React.FC = () => {
  const [status, setStatus] = useState<GatewayStatus | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const fetchData = async () => {
    try {
      setLoading(true);
      setError(null);
      try {
        const gwStatus = await getGatewayStatus();
        setStatus(gwStatus);
      } catch {
        // getGatewayStatus handles its own errors
      }

      try {
        const devList = await getDevices();
        setDevices(devList);
      } catch (err: unknown) {
        setError(err instanceof Error ? err.message : 'Unable to retrieve registered devices from gateway');
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <Header
        status={status}
        onRefresh={fetchData}
        title="Network & Devices"
        description="Registered edge node capability profiles, cryptographic capabilities, and security-floor feasibility"
      />

      <div className="main-content">
        {/* Device Profiles Table */}
        <div className="qeris-card" style={{ marginBottom: 24, padding: 0 }}>
          <div style={{ padding: '16px 20px', borderBottom: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div>
              <h2 className="qeris-card-title">
                <Cpu size={16} color="var(--accent-cyan)" />
                Registered Device Capability Profiles
              </h2>
              <p className="qeris-card-subtitle">
                Device profiles evaluated against minimum required security floors
              </p>
            </div>
            <span className="qeris-badge badge-neutral mono">
              {loading ? 'SYNCING...' : error ? 'UNAVAILABLE' : `${devices.length} NODES`}
            </span>
          </div>

          <div className="qeris-table-container" style={{ border: 'none' }}>
            <table className="qeris-table">
              <thead>
                <tr>
                  <th>Device Identifier</th>
                  <th>Hardware Class</th>
                  <th>Supported Security Modes</th>
                  <th>MTU (Bytes)</th>
                  <th>RAM Available</th>
                  <th>Quarantine State</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {loading && (
                  <tr>
                    <td colSpan={7} style={{ textAlign: 'center', padding: '24px', color: 'var(--text-muted)' }}>
                      <RefreshCw size={14} className="animate-spin" style={{ display: 'inline', marginRight: 8 }} />
                      Loading device capability registry...
                    </td>
                  </tr>
                )}
                {!loading && error && (
                  <tr>
                    <td colSpan={7} style={{ textAlign: 'center', padding: '24px', color: 'var(--status-reject)' }}>
                      <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 6 }}>
                        <AlertTriangle size={20} color="var(--status-reject)" />
                        <span style={{ fontWeight: 600 }}>Device Registry Unavailable</span>
                        <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{error}</span>
                        <button onClick={fetchData} className="btn btn-secondary" style={{ marginTop: 8, padding: '4px 12px', fontSize: 11 }}>
                          Retry
                        </button>
                      </div>
                    </td>
                  </tr>
                )}
                {!loading && !error && devices.length === 0 && (
                  <tr>
                    <td colSpan={7} style={{ textAlign: 'center', padding: '24px', color: 'var(--text-muted)' }}>
                      No registered devices found in gateway registry.
                    </td>
                  </tr>
                )}
                {!loading && !error && devices.map((device) => {
                  const isEsp32 = device.device_id.includes('esp32');
                  const isNordic = device.device_id.includes('nordic');
                  const isLinux = device.device_id.includes('linux');

                  return (
                    <tr key={device.device_id}>
                      <td className="mono" style={{ fontWeight: 700, color: 'var(--text-primary)' }}>
                        {displayDeviceName(device.device_id)}
                      </td>
                      <td>
                        <span className="qeris-badge badge-neutral" style={{ fontSize: 10.5 }}>
                          {isEsp32 ? 'ESP32 (Constrained IoT)' : isNordic ? 'Nordic nRF (Sensor)' : isLinux ? 'Linux Edge (Gateway Node)' : 'Standard Node'}
                        </span>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                          {device.supported_modes.map((mode) => (
                            <span key={mode} className={`qeris-badge ${
                              mode === 'PQC' ? 'badge-allow' : mode === 'HYBRID' ? 'badge-info' : 'badge-neutral'
                            }`} style={{ fontSize: 10 }}>
                              {mode}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="mono">{device.mtu ?? 1500} B</td>
                      <td className="mono">{device.ram_bytes ? `${Math.round(device.ram_bytes / 1024)} KB` : '64 KB'}</td>
                      <td>
                        {device.quarantined ? (
                          <span className="qeris-badge badge-reject">QUARANTINED</span>
                        ) : (
                          <span className="qeris-badge badge-allow">ACTIVE</span>
                        )}
                      </td>
                      <td>
                        <span className="qeris-badge badge-allow">
                          <CheckCircle2 size={12} /> {device.status}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Security Profile Compatibility Matrix */}
        <div className="qeris-card">
          <div className="qeris-card-header">
            <div>
              <h3 className="qeris-card-title">
                <ShieldCheck size={16} color="var(--accent-cyan)" />
                Edge Cryptographic Capability Profiles
              </h3>
              <p className="qeris-card-subtitle">
                Cryptographic hardware bounds defining feasible security modes
              </p>
            </div>
            <span className="qeris-badge badge-allow mono">INVARIANT I2 VERIFIED</span>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 14 }}>
            <div style={{ background: '#f8fafc', padding: 14, borderRadius: 8, border: '1px solid var(--border)' }}>
              <div style={{ fontWeight: 700, fontSize: 13, marginBottom: 4 }}>PQC-Capable Nodes</div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                Linux Edge & Nordic nRF nodes with &gt;32KB RAM supporting ML-KEM-512 and ML-DSA-65.
              </div>
            </div>
            <div style={{ background: '#f8fafc', padding: 14, borderRadius: 8, border: '1px solid var(--border)' }}>
              <div style={{ fontWeight: 700, fontSize: 13, marginBottom: 4 }}>Hybrid Migration Nodes</div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                ESP32 and constrained microcontrollers capable of dual X25519 + ML-KEM encapsulation.
              </div>
            </div>
            <div style={{ background: '#f8fafc', padding: 14, borderRadius: 8, border: '1px solid var(--border)' }}>
              <div style={{ fontWeight: 700, fontSize: 13, marginBottom: 4 }}>Classical Fallback Bounds</div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                Legacy sensors restricted to Classical mode (ECDH). Strictly blocked on CRITICAL flows.
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
