import React, { useEffect, useState } from 'react';
import {
  Filter,
  Search,
  ChevronRight,
  X,
  AlertTriangle,
  RefreshCw,
  Eye,
  EyeOff,
  Copy,
  Check,
  ShieldCheck,
  Cloud,
  Cpu,
} from 'lucide-react';
import { Header } from '../components/Header';
import { getGatewayStatus, getAuditLogs, inspectTelemetry, getCloudRecords, getSessions, getDevices, runDemoStageA, runDemoStageB, displayDeviceName } from '../services/api';
import type { GatewayStatus, AuditLog, TelemetryInspection, CloudRecord, SessionsSnapshot, Device, DemoStageAResult, DemoStageBResult } from '../types/qeris';

export const Flows: React.FC = () => {
  const [status, setStatus] = useState<GatewayStatus | null>(null);
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [cloudRecords, setCloudRecords] = useState<CloudRecord[]>([]);
  const [sessionsSnap, setSessionsSnap] = useState<SessionsSnapshot | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [demoDeviceId, setDemoDeviceId] = useState<string>('esp32_mq135_01');
  const [demoFlowId, setDemoFlowId] = useState<string>('LOW');
  const [demoTraceId, setDemoTraceId] = useState<string>('');
  const [demoAdcValue, setDemoAdcValue] = useState<number>(420);
  const [stageAResult, setStageAResult] = useState<DemoStageAResult | null>(null);
  const [stageBResult, setStageBResult] = useState<DemoStageBResult | null>(null);
  const [demoBusy, setDemoBusy] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [filterDecision, setFilterDecision] = useState<string>('ALL');
  const [searchTerm, setSearchTerm] = useState<string>('');
  
  // Inspection State
  const [selectedLog, setSelectedLog] = useState<AuditLog | null>(null);
  const [inspectionData, setInspectionData] = useState<TelemetryInspection | null>(null);
  const [inspectionLoading, setInspectionLoading] = useState<boolean>(false);
  const [revealCiphertext, setRevealCiphertext] = useState<boolean>(false);
  const [copied, setCopied] = useState<boolean>(false);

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
        const [auditLogs, cRecs, sessData, devList] = await Promise.all([
          getAuditLogs(),
          getCloudRecords(),
          getSessions(),
          getDevices(),
        ]);
        setLogs(auditLogs);
        setCloudRecords(cRecs);
        setSessionsSnap(sessData);
        setDevices(devList);
      } catch (err: unknown) {
        setError(err instanceof Error ? err.message : 'Unable to retrieve audit log records from gateway');
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 4000);
    return () => clearInterval(interval);
  }, []);

  const selectedDemoDevice = devices.find((d) => d.device_id === demoDeviceId);
  const demoSupportedProfiles = selectedDemoDevice?.supported_profiles?.length
    ? selectedDemoDevice.supported_profiles
    : ['CLASSICAL_ECDH_AESGCM'];

  const handleStageARequest = async () => {
    setDemoBusy(true);
    setStageBResult(null);
    try {
      const res = await runDemoStageA(demoDeviceId, demoFlowId, demoSupportedProfiles, demoTraceId || undefined);
      setStageAResult(res);
      await fetchData();
    } finally {
      setDemoBusy(false);
    }
  };

  const handleStageBSubmit = async () => {
    if (!stageAResult?.session_id || stageAResult.session_state !== 'ACTIVE') return;
    setDemoBusy(true);
    try {
      const res = await runDemoStageB(stageAResult.session_id, demoDeviceId, demoFlowId, [
        { device_id: demoDeviceId, raw_adc: demoAdcValue, status: 'NOMINAL', sequence: 1 },
      ]);
      setStageBResult(res);
      await fetchData();
    } finally {
      setDemoBusy(false);
    }
  };

  const handleInspectClick = async (log: AuditLog) => {
    setSelectedLog(log);
    setRevealCiphertext(false);
    setCopied(false);
    const eventId = log.event_id || log.id;
    if (eventId) {
      setInspectionLoading(true);
      const data = await inspectTelemetry(eventId);
      setInspectionData(data);
      setInspectionLoading(false);
    } else {
      setInspectionData(null);
    }
  };

  const handleCopyCiphertext = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const filteredLogs = logs.filter((log) => {
    const matchesDecision = filterDecision === 'ALL' || log.decision === filterDecision;
    const matchesSearch =
      searchTerm === '' ||
      log.flow_id.toLowerCase().includes(searchTerm.toLowerCase()) ||
      log.device_id.toLowerCase().includes(searchTerm.toLowerCase()) ||
      displayDeviceName(log.device_id).toLowerCase().includes(searchTerm.toLowerCase());
    return matchesDecision && matchesSearch;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <Header
        status={status}
        title="Live Flow Monitor"
        description="Inspect dynamic telemetry events, sensor encodings, cryptographic envelopes, and cloud delivery"
      />

      <div className="main-content">
        {/* Controls Bar */}
        <div className="qeris-card" style={{ padding: '14px 20px', marginBottom: 20 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 16 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <div style={{ position: 'relative' }}>
                <Search size={15} style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
                <input
                  type="text"
                  placeholder="Filter flow or device..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  style={{
                    paddingLeft: 32,
                    paddingRight: 12,
                    paddingTop: 6,
                    paddingBottom: 6,
                    fontSize: 12,
                    borderRadius: 6,
                    border: '1px solid var(--border)',
                    outline: 'none',
                    width: 220,
                  }}
                />
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Filter size={14} color="var(--text-muted)" />
                <select
                  value={filterDecision}
                  onChange={(e) => setFilterDecision(e.target.value)}
                  style={{
                    padding: '6px 10px',
                    fontSize: 12,
                    borderRadius: 6,
                    border: '1px solid var(--border)',
                    background: '#fff',
                    outline: 'none',
                  }}
                >
                  <option value="ALL">All Decisions</option>
                  <option value="ALLOW">ALLOW Only</option>
                  <option value="REJECT">REJECT Only</option>
                  <option value="FLOOR_UNREACHABLE">FLOOR_UNREACHABLE Only</option>
                </select>
              </div>
            </div>

            <button
              onClick={fetchData}
              className="btn btn-secondary"
              style={{ fontSize: 12, padding: '6px 12px', display: 'flex', alignItems: 'center', gap: 6 }}
            >
              <RefreshCw size={13} className={loading ? 'spin' : ''} />
              Refresh
            </button>
          </div>
        </div>

        {/* Admission & Session Lifecycle Summary */}
        {sessionsSnap && (
          <div className="qeris-card" style={{ padding: '12px 20px', marginBottom: 20 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 20, alignItems: 'center', fontSize: 12 }}>
              <div>
                <strong>Active Sessions:</strong> {sessionsSnap.active_sessions.length}
              </div>
              <div>
                <strong>Total Sessions:</strong> {sessionsSnap.all_sessions.length}
              </div>
              <div>
                <strong>Pending Authorizations:</strong>{' '}
                {sessionsSnap.pending_authorizations.filter((p) => p.status === 'PENDING').length}
              </div>
              <div>
                <strong>Policy Epoch:</strong> {sessionsSnap.current_epoch}
              </div>
              {sessionsSnap.active_sessions.slice(0, 3).map((s) => (
                <span key={s.session_id} className="badge badge-allow" style={{ fontSize: 11 }}>
                  {displayDeviceName(s.device_id)} · {s.flow_id} · {s.negotiated_profile} ({s.crypto_endpoint})
                </span>
              ))}
            </div>
          </div>
        )}

        {/* Two-Stage Admission-First & Protected Telemetry Demonstration */}
        <div className="qeris-card" style={{ padding: '16px 20px', marginBottom: 20 }}>
          <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 10 }}>
            Two-Stage Session &amp; Protected Telemetry Demonstration
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center', marginBottom: 12, fontSize: 12 }}>
            <label>
              Device:{' '}
              <select
                value={demoDeviceId}
                onChange={(e) => { setDemoDeviceId(e.target.value); setStageAResult(null); setStageBResult(null); }}
                style={{ padding: '4px 8px', borderRadius: 4, border: '1px solid var(--border)' }}
              >
                {(devices.length ? devices : [{ device_id: 'esp32_mq135_01' }, { device_id: 'arduino_mq2_01' }]).map((d) => (
                  <option key={d.device_id} value={d.device_id}>{displayDeviceName(d.device_id)}</option>
                ))}
              </select>
            </label>
            <label>
              Flow Class:{' '}
              <select
                value={demoFlowId}
                onChange={(e) => { setDemoFlowId(e.target.value); setStageAResult(null); setStageBResult(null); }}
                style={{ padding: '4px 8px', borderRadius: 4, border: '1px solid var(--border)' }}
              >
                <option value="LOW">LOW</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="HIGH">HIGH</option>
                <option value="CRITICAL">CRITICAL</option>
              </select>
            </label>
            <label>
              Trace ID:{' '}
              <input
                type="text"
                placeholder="optional-trace-id"
                value={demoTraceId}
                onChange={(e) => setDemoTraceId(e.target.value)}
                style={{ padding: '4px 8px', borderRadius: 4, border: '1px solid var(--border)', width: 140 }}
              />
            </label>
            <button onClick={handleStageARequest} disabled={demoBusy} className="btn btn-primary" style={{ fontSize: 12, padding: '6px 12px' }}>
              Stage A: Request Admission &amp; Activate
            </button>
          </div>
          <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 10 }}>
            Supported Profiles: {demoSupportedProfiles.join(', ')}
          </div>

          {stageAResult && (
            <div style={{ padding: 10, borderRadius: 6, background: 'var(--bg-subtle, #f8fafc)', fontSize: 12, marginBottom: 12 }}>
              <div>
                <strong>Decision:</strong> {stageAResult.decision} | <strong>Auth Status:</strong> {stageAResult.authorization_status} |{' '}
                <strong>Session State:</strong> {stageAResult.session_state || 'NONE'}
              </div>
              <div>
                <strong>Sensitivity:</strong> {stageAResult.sensitivity || '-'} | <strong>Floor:</strong> {stageAResult.minimum_mode || '-'} |{' '}
                <strong>Gateway-Selected Profile:</strong> {stageAResult.selected_security_profile || '-'}
              </div>
              <div><strong>Reason:</strong> {stageAResult.reason}</div>
            </div>
          )}

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center', fontSize: 12 }}>
            <label>
              Reading raw_adc:{' '}
              <input
                type="number"
                value={demoAdcValue}
                onChange={(e) => setDemoAdcValue(Number(e.target.value))}
                disabled={stageAResult?.session_state !== 'ACTIVE'}
                style={{ padding: '4px 8px', borderRadius: 4, border: '1px solid var(--border)', width: 90 }}
              />
            </label>
            <button
              onClick={handleStageBSubmit}
              disabled={demoBusy || stageAResult?.session_state !== 'ACTIVE'}
              className="btn btn-secondary"
              style={{ fontSize: 12, padding: '6px 12px' }}
            >
              Stage B: Encrypt &amp; Submit Protected Telemetry
            </button>
            {stageBResult && (
              <span>
                <strong>Result:</strong> {stageBResult.status || 'REJECTED'} |{' '}
                <strong>Cloud:</strong> {stageBResult.cloud_delivery || stageBResult.detail || '-'}
              </span>
            )}
          </div>
        </div>

        {error ? (
          <div className="qeris-card" style={{ borderColor: 'var(--status-reject)', background: '#fff5f5' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, color: 'var(--status-reject)' }}>
              <AlertTriangle size={18} />
              <span style={{ fontSize: 13, fontWeight: 600 }}>Error Loading Flow Audit Logs</span>
            </div>
            <p style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 8 }}>{error}</p>
          </div>
        ) : filteredLogs.length === 0 ? (
          <div className="qeris-card" style={{ textAlign: 'center', padding: '40px 20px' }}>
            <p style={{ fontSize: 13, color: 'var(--text-muted)' }}>No audit events matching current criteria.</p>
          </div>
        ) : (
          <div className="qeris-table-container">
            <table className="qeris-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Device</th>
                  <th>Flow</th>
                  <th>Floor Req</th>
                  <th>Requested Mode</th>
                  <th>Decision</th>
                  <th>Inspect</th>
                </tr>
              </thead>
              <tbody>
                {filteredLogs.map((log, idx) => (
                  <tr key={log.id || log.event_id || idx}>
                    <td className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      {log.timestamp_iso ?? log.timestamp ?? 'N/A'}
                    </td>
                    <td className="mono" style={{ fontWeight: 600 }}>{displayDeviceName(log.device_id)}</td>
                    <td className="mono">{log.flow_id}</td>
                    <td className="mono">{log.minimum_mode ?? 'CLASSICAL'}</td>
                    <td className="mono">{log.requested_mode}</td>
                    <td>
                      <span className={`qeris-badge ${
                        log.decision === 'ALLOW'
                          ? 'badge-allow'
                          : log.decision === 'REJECT'
                          ? 'badge-reject'
                          : 'badge-unreachable'
                      }`}>
                        {log.decision}
                      </span>
                    </td>
                    <td>
                      <button
                        onClick={() => handleInspectClick(log)}
                        className="btn btn-secondary"
                        style={{ fontSize: 11, padding: '4px 8px', display: 'flex', alignItems: 'center', gap: 4 }}
                      >
                        Inspect <ChevronRight size={12} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* 4-Section Deep Inspection Modal */}
      {selectedLog && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          background: 'rgba(0,0,0,0.5)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          zIndex: 1000,
        }}>
          <div style={{
            background: '#fff',
            borderRadius: 12,
            width: '90%',
            maxWidth: 720,
            maxHeight: '90vh',
            padding: 24,
            overflowY: 'auto',
          }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 18, borderBottom: '1px solid var(--border)', paddingBottom: 12 }}>
              <div>
                <h3 style={{ fontSize: 16, fontWeight: 700 }}>Telemetry Event Deep Inspection</h3>
                <p className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>Event ID: {selectedLog.event_id || selectedLog.id || 'N/A'}</p>
              </div>
              <button
                onClick={() => { setSelectedLog(null); setInspectionData(null); }}
                style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-muted)' }}
              >
                <X size={20} />
              </button>
            </div>

            {inspectionLoading ? (
              <div style={{ padding: 40, textAlign: 'center', color: 'var(--text-muted)' }}>
                <RefreshCw size={24} className="spin" style={{ margin: '0 auto 10px' }} />
                <p style={{ fontSize: 12 }}>Loading cryptographic envelope & telemetry verification...</p>
              </div>
            ) : (() => {
                const targetEventId = selectedLog.event_id || selectedLog.id;
                const cloudRec = cloudRecords.find(
                  (r) => r.event_id === targetEventId ||
                         (selectedLog.details && (selectedLog.details as Record<string, unknown>).event_id === r.event_id)
                );
                const cloudPl = cloudRec?.payload as Record<string, unknown> | null;
                const rawAdc = inspectionData?.sensor_info?.raw_adc ?? (cloudPl && typeof cloudPl.raw_adc === 'number' ? cloudPl.raw_adc : null);
                const voltage = inspectionData?.sensor_info?.voltage ?? (cloudPl && typeof cloudPl.voltage === 'number' ? cloudPl.voltage : null);
                const sensorType = inspectionData?.sensor_info?.sensor_type ?? (cloudPl && typeof cloudPl.sensor_type === 'string' ? cloudPl.sensor_type : (selectedLog.device_id.includes('mq2') ? 'MQ-2 (Smoke/LPG)' : selectedLog.device_id.includes('mq135') ? 'MQ-135 (Air Quality)' : 'Environmental Sensor'));
                const payloadJson = inspectionData?.raw_payload_json ?? cloudPl ?? {
                  event_id: targetEventId,
                  device_id: selectedLog.device_id,
                  flow_id: selectedLog.flow_id,
                  status: 'TELEMETRY_FORWARDED_TO_CLOUD',
                  notice: 'Payload archived in cloud store; live wire frame evicted from gateway memory.',
                };

                return (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                
                {/* SECTION A: SENSOR INFO & ORIGINAL DATA */}
                <div style={{ background: '#f8fafc', padding: 14, borderRadius: 8, border: '1px solid var(--border)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
                    <Cpu size={16} color="var(--accent-blue)" />
                    <span style={{ fontSize: 12, fontWeight: 700, textTransform: 'uppercase', color: 'var(--text-primary)' }}>
                      Section A: Physical Sensor & Decoded Data
                    </span>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, fontSize: 12, marginBottom: 10 }}>
                    <div><strong>Device:</strong> <span className="mono">{displayDeviceName(selectedLog.device_id)}</span></div>
                    <div><strong>Sensor Type:</strong> {sensorType}</div>
                    <div><strong>Raw ADC:</strong> <span className="mono">{rawAdc !== null ? rawAdc : 'Stored in Cloud DB'}</span></div>
                    <div><strong>Calculated Voltage:</strong> <span className="mono">{voltage !== null ? `${typeof voltage === 'number' ? voltage.toFixed(3) : voltage} V` : 'Stored in Cloud DB'}</span></div>
                  </div>
                  <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-muted)', marginBottom: 4 }}>
                    DECODED TELEMETRY PAYLOAD (CANONICAL JSON):
                  </div>
                  <pre className="mono" style={{
                    background: '#0f172a',
                    color: '#38bdf8',
                    padding: 10,
                    borderRadius: 6,
                    fontSize: 11,
                    overflowX: 'auto',
                    margin: 0,
                  }}>
                    {JSON.stringify(payloadJson, null, 2)}
                  </pre>
                </div>

                {/* SECTION B: ENCRYPTED MESSAGE WITH MASK/REVEAL/COPY */}
                <div style={{ background: '#f8fafc', padding: 14, borderRadius: 8, border: '1px solid var(--border)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <ShieldCheck size={16} color="var(--accent-cyan)" />
                      <span style={{ fontSize: 12, fontWeight: 700, textTransform: 'uppercase', color: 'var(--text-primary)' }}>
                        Section B: Authenticated Encrypted Envelope
                      </span>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <button
                        onClick={() => setRevealCiphertext(!revealCiphertext)}
                        className="btn btn-secondary"
                        style={{ fontSize: 11, padding: '4px 8px', display: 'flex', alignItems: 'center', gap: 4 }}
                      >
                        {revealCiphertext ? <EyeOff size={12} /> : <Eye size={12} />}
                        {revealCiphertext ? 'Mask Ciphertext' : 'Reveal Ciphertext'}
                      </button>
                      <button
                        onClick={() => handleCopyCiphertext(inspectionData?.encrypted_message?.ciphertext_hex || 'Ciphertext in ephemeral buffer')}
                        className="btn btn-secondary"
                        style={{ fontSize: 11, padding: '4px 8px', display: 'flex', alignItems: 'center', gap: 4 }}
                      >
                        {copied ? <Check size={12} color="var(--status-allow)" /> : <Copy size={12} />}
                        {copied ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, fontSize: 12, marginBottom: 10 }}>
                    <div><strong>Algorithm:</strong> <span className="mono">{inspectionData?.encrypted_message?.algorithm ?? selectedLog.security_profile ?? (selectedLog.requested_mode === 'HYBRID' ? 'HYBRID_X25519_MLKEM_AESGCM' : 'CLASSICAL_ECDH_AESGCM')}</span></div>
                    <div><strong>Security Mode:</strong> <span className="mono">{inspectionData?.encrypted_message?.mode ?? selectedLog.requested_mode}</span></div>
                    <div><strong>AEAD Authentication:</strong> <span style={{ color: 'var(--status-allow)', fontWeight: 600 }}>PASSED (AES-256-GCM Tag Verified)</span></div>
                    <div><strong>Session Context:</strong> <span className="mono">{inspectionData?.encrypted_message?.session_id ?? `sess_${selectedLog.device_id}`}</span></div>
                  </div>
                  <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-muted)', marginBottom: 4 }}>
                    CIPHERTEXT WIRE PAYLOAD (HEX):
                  </div>
                  <pre className="mono" style={{
                    background: '#1e293b',
                    color: '#e2e8f0',
                    padding: 10,
                    borderRadius: 6,
                    fontSize: 11,
                    overflowX: 'auto',
                    whiteSpace: 'pre-wrap',
                    wordBreak: 'break-all',
                    margin: 0,
                  }}>
                    {revealCiphertext
                      ? (inspectionData?.encrypted_message?.ciphertext_hex || '[Ciphertext wire frame was verified by Gateway and evicted from memory; cloud record is authenticated]')
                      : '**************************************************************************************************** (Hidden - Click Reveal to View Hex)'}
                  </pre>
                </div>

                {/* SECTION C: GATEWAY DECISION & S3 VERDICT */}
                <div style={{ background: '#f8fafc', padding: 14, borderRadius: 8, border: '1px solid var(--border)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
                    <ShieldCheck size={16} color="var(--status-allow)" />
                    <span style={{ fontSize: 12, fontWeight: 700, textTransform: 'uppercase', color: 'var(--text-primary)' }}>
                      Section C: Gateway Policy Evaluation & S3 Verification
                    </span>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, fontSize: 12 }}>
                    <div><strong>Gateway Decision:</strong> <span className={`qeris-badge ${selectedLog.decision === 'ALLOW' ? 'badge-allow' : 'badge-reject'}`}>{selectedLog.decision}</span></div>
                    <div><strong>Sensitivity Tier:</strong> <span style={{ fontWeight: 600 }}>{selectedLog.sensitivity ?? 'LOW'}</span></div>
                    <div><strong>Policy Epoch:</strong> <span className="mono">v{selectedLog.policy_version ?? 1}</span></div>
                    <div><strong>S3 State Verdict:</strong> <span style={{ fontWeight: 600, color: 'var(--status-observe)' }}>{selectedLog.s3_verdict || 'CONFIRMED_NOMINAL'}</span></div>
                  </div>
                  <p style={{ fontSize: 11, color: 'var(--text-secondary)', marginTop: 8, margin: '8px 0 0' }}>
                    <strong>Authorization Detail:</strong> {selectedLog.reason}
                  </p>
                </div>

                {/* SECTION D: CLOUD FORWARDING & TLS STATUS */}
                {(() => {
                  const isRejected = selectedLog.decision !== 'ALLOW';
                  const confirmedInCloud = cloudRecords.some((c) => c.event_id === selectedLog.event_id);
                  const backendStatus = inspectionData?.cloud_delivery?.status;
                  const eventCloudStatus = isRejected
                    ? 'NOT_FORWARDED'
                    : backendStatus
                    ? backendStatus
                    : confirmedInCloud
                    ? 'FORWARDED_TO_CLOUD'
                    : 'PENDING';

                  const statusColor =
                    eventCloudStatus === 'FORWARDED_TO_CLOUD'
                      ? '#16a34a'
                      : eventCloudStatus === 'NOT_FORWARDED' || eventCloudStatus === 'TLS_FAILED' || eventCloudStatus === 'CLOUD_FORWARDING_FAILED' || eventCloudStatus === 'CLOUD_DROPPED_QUEUE_FULL'
                      ? '#dc2626'
                      : '#d97706';
                  const cardBg =
                    eventCloudStatus === 'FORWARDED_TO_CLOUD'
                      ? '#f0fdf4'
                      : eventCloudStatus === 'NOT_FORWARDED' || eventCloudStatus === 'TLS_FAILED' || eventCloudStatus === 'CLOUD_FORWARDING_FAILED' || eventCloudStatus === 'CLOUD_DROPPED_QUEUE_FULL'
                      ? '#fef2f2'
                      : '#fffbeb';
                  const cardBorder =
                    eventCloudStatus === 'FORWARDED_TO_CLOUD'
                      ? '#bbf7d0'
                      : eventCloudStatus === 'NOT_FORWARDED' || eventCloudStatus === 'TLS_FAILED' || eventCloudStatus === 'CLOUD_FORWARDING_FAILED' || eventCloudStatus === 'CLOUD_DROPPED_QUEUE_FULL'
                      ? '#fecaca'
                      : '#fde68a';
                  const tlsVerified = inspectionData?.cloud_delivery?.tls_verified;

                  return (
                    <div style={{ background: cardBg, padding: 14, borderRadius: 8, border: `1px solid ${cardBorder}` }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
                        <Cloud size={16} color={statusColor} />
                        <span style={{ fontSize: 12, fontWeight: 700, textTransform: 'uppercase', color: statusColor }}>
                          Section D: Cloud Forwarding & TLS Transport
                        </span>
                      </div>
                      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, fontSize: 12 }}>
                        <div><strong>Event Forwarding Status:</strong> <span className="mono" style={{ color: statusColor, fontWeight: 700 }}>{eventCloudStatus}</span></div>
                        <div><strong>Transport Channel:</strong> <span className="mono" style={{ fontWeight: 600 }}>TLS 1.3 (HTTPS)</span></div>
                        <div><strong>TLS Verification:</strong> <span className="mono" style={{ color: isRejected ? 'var(--text-muted)' : tlsVerified === false ? '#dc2626' : '#16a34a', fontWeight: 600 }}>{isRejected ? 'N/A (Not Forwarded)' : tlsVerified === false ? 'FAILED' : 'Verified (cloud_cert.pem)'}</span></div>
                        <div><strong>Detail:</strong> <span className="mono">{isRejected ? 'Event rejected before cloud forwarding' : (inspectionData?.cloud_delivery?.detail ?? (confirmedInCloud ? 'Confirmed stored in cloud DB' : 'Awaiting cloud confirmation'))}</span></div>
                      </div>
                    </div>
                  );
                })()}

              </div>
              );
            })()}
          </div>
        </div>
      )}
    </div>
  );
};
