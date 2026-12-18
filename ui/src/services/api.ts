import type {
  FlowRequest,
  FlowResponse,
  AuditLog,
  Device,
  GatewayStatus,
  Policy,
  SecurityEvent,
  TransmissionResult,
  CryptoResult,
  CloudStats,
  CloudRecord,
  BaselineConfig,
  SecurityMode,
  Sensitivity,
  Decision,
  TelemetryInspection,
  S4Status,
  S4MetricsResponse,
  SessionsSnapshot,
  DemoStageAResult,
  DemoStageBResult,
} from '../types/qeris';

// Single definitions of Raw response interfaces from backend
export interface RawDevice {
  device_id: string;
  supported_modes?: SecurityMode[];
  supported_security_profiles?: string[];
  supported_profiles?: string[];
  quarantined?: boolean;
  max_packet_size_mtu?: number;
  mtu?: number;
  ram_bytes_available?: number;
  ram_bytes?: number;
}

export interface RawPolicy {
  flow_id: string;
  sensitivity?: string;
  minimum_mode?: SecurityMode;
  policy_version?: number;
  authority_id?: string;
  approved_security_profiles?: string[];
  approved_profiles?: string[];
  signature_verified?: boolean;
  sig_alg?: string;
}

export interface RawAuditLog {
  event_id?: string;
  timestamp_iso?: string;
  timestamp?: string;
  ts?: number;
  device_id?: string;
  flow_id?: string;
  sensitivity?: string;
  minimum_mode?: SecurityMode;
  requested_mode?: SecurityMode;
  mode?: SecurityMode;
  policy_version?: number;
  decision?: string;
  reason?: string;
  s3_verdict?: string;
  recovery_action?: string;
  cause_label?: string;
  security_profile?: string;
  details?: Record<string, unknown>;
}

export interface RawSecurityEvent {
  id?: string;
  event_id?: string;
  timestamp?: string;
  timestamp_iso?: string;
  type?: string;
  flow_id?: string;
  device_id?: string;
  sensitivity?: string;
  required_mode?: SecurityMode;
  minimum_mode?: SecurityMode;
  requested_mode?: SecurityMode;
  decision?: string;
  reason?: string;
  s3_verdict?: string;
}

// Runtime type guard
export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null;
}

export function asSecurityMode(v: unknown): SecurityMode | undefined {
  return typeof v === 'string' && (v === 'CLASSICAL' || v === 'HYBRID' || v === 'PQC')
    ? (v as SecurityMode)
    : undefined;
}

export function asSensitivity(v: unknown): Sensitivity | undefined {
  return typeof v === 'string' && (v === 'LOW' || v === 'MEDIUM' || v === 'HIGH' || v === 'CRITICAL')
    ? (v as Sensitivity)
    : undefined;
}

// Typed API Error
export class ApiError extends Error {
  constructor(
    message: string,
    public status?: number,
    public code?: 'NETWORK_ERROR' | 'TIMEOUT' | 'UNAUTHORIZED' | 'FORBIDDEN' | 'SERVER_ERROR' | 'INVALID_RESPONSE'
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

const env = (import.meta as unknown as { env: Record<string, string | undefined> }).env;

export const API_BASE_URL = env?.VITE_API_BASE_URL ?? 'http://localhost:8000';
export const CLOUD_BASE_URL = env?.VITE_CLOUD_URL ?? `${API_BASE_URL}`;

// Development / Demo Admin Key Configuration
// NOTICE: Frontend Vite environment variables (VITE_*) are embedded in client bundles.
// In production builds (import.meta.env.PROD), an explicit key must be supplied via VITE_ADMIN_API_KEY;
// automatic fallback to the insecure development default is strictly disabled in production.
const devFallbackKey = import.meta.env.DEV ? 'qeris-admin-dev-key' : '';
let activeAdminApiKey: string = env?.VITE_ADMIN_API_KEY ?? devFallbackKey;

export function setAdminApiKey(key: string): void {
  activeAdminApiKey = key.trim();
}

export function getAdminApiKey(): string {
  return activeAdminApiKey;
}

export function displayDeviceName(deviceId: string): string {
  if (deviceId === 'esp32_mq135_01') return 'arduino_mq135_01';
  if (deviceId === 'esp_mq135') return 'arduino_mq135';
  return deviceId;
}

const TIMEOUT_MS = 4000;

async function fetchWithTimeout(url: string, options: RequestInit = {}): Promise<Response> {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(url, { cache: 'no-store', ...options, signal: controller.signal });
    clearTimeout(id);
    return res;
  } catch (err) {
    clearTimeout(id);
    if (err instanceof Error && err.name === 'AbortError') {
      throw new ApiError(`Request timeout after ${TIMEOUT_MS}ms. Gateway may be unreachable.`, 408, 'TIMEOUT');
    }
    throw new ApiError(
      err instanceof Error ? err.message : 'Network connection failure: Gateway unreachable.',
      0,
      'NETWORK_ERROR'
    );
  }
}

function getAuthHeaders(): HeadersInit {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (activeAdminApiKey) {
    headers['X-Admin-Key'] = activeAdminApiKey;
  }
  return headers;
}

async function handleResponse(res: Response): Promise<unknown> {
  if (res.status === 401) {
    throw new ApiError('Unauthorized: Administrative API key required or invalid.', 401, 'UNAUTHORIZED');
  }
  if (res.status === 403) {
    throw new ApiError('Forbidden: Access denied by security gateway.', 403, 'FORBIDDEN');
  }
  if (res.status >= 500) {
    throw new ApiError(`Gateway internal server error (HTTP ${res.status}).`, res.status, 'SERVER_ERROR');
  }
  if (!res.ok) {
    throw new ApiError(`Gateway returned HTTP ${res.status}.`, res.status, 'SERVER_ERROR');
  }
  try {
    return await res.json();
  } catch {
    throw new ApiError('Invalid response: Failed to parse JSON from gateway.', res.status, 'INVALID_RESPONSE');
  }
}

export async function getGatewayStatus(): Promise<GatewayStatus> {
  try {
    const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/gateway/status`);
    if (res.ok) {
      const data = (await res.json()) as Record<string, unknown>;
      return {
        online: true,
        checked_at: new Date().toISOString(),
        service: typeof data.service === 'string' ? data.service : 'qeris-gateway',
        baseline_mode: typeof data.baseline_mode === 'string' ? data.baseline_mode : 'B0_PROPOSED',
        policy_installed: typeof data.policy_installed === 'boolean' ? data.policy_installed : false,
        active_policy_version: typeof data.active_policy_version === 'number' ? data.active_policy_version : 1,
        active_policy_digest: typeof data.active_policy_digest === 'string' ? data.active_policy_digest : '',
        authority_id: typeof data.authority_id === 'string' ? data.authority_id : 'AUTH-QERIS-ROOT-01',
        sig_alg: typeof data.sig_alg === 'string' ? data.sig_alg : 'ML-DSA-65',
        cloud_queue_size: typeof data.cloud_queue_size === 'number' ? data.cloud_queue_size : 0,
        cloud_dropped_count: typeof data.cloud_dropped_count === 'number' ? data.cloud_dropped_count : 0,
        active_sessions_count: typeof data.active_sessions_count === 'number' ? data.active_sessions_count : 0,
        verified_flows_count: typeof data.verified_flows_count === 'number' ? data.verified_flows_count : 0,
        registered_devices_count: typeof data.registered_devices_count === 'number' ? data.registered_devices_count : 0,
      };
    }
  } catch {
    // Fallback health check
    try {
      const res = await fetchWithTimeout(`${API_BASE_URL}/health`);
      if (res.ok) {
        const data = (await res.json()) as Record<string, unknown>;
        return {
          online: true,
          checked_at: new Date().toISOString(),
          service: typeof data.service === 'string' ? data.service : 'qeris-gateway',
          baseline_mode: typeof data.baseline_mode === 'string' ? data.baseline_mode : 'B0_PROPOSED',
          policy_installed: typeof data.policy_installed === 'boolean' ? data.policy_installed : false,
          active_policy_version: 1,
          authority_id: 'AUTH-QERIS-ROOT-01',
          sig_alg: 'ML-DSA-65',
        };
      }
    } catch {
      // Offline
    }
  }

  return {
    online: false,
    checked_at: new Date().toISOString(),
  };
}

export async function checkFlow(req: FlowRequest): Promise<FlowResponse> {
  const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/check-flow`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      device_id: req.device_id,
      flow_id: req.flow_id,
      requested_mode: req.requested_mode,
      requested_profile: req.requested_profile,
      device_reported_sensitivity: req.device_reported_sensitivity,
    }),
  });

  // Gateway returns HTTP 200 for ALLOW and HTTP 403 for REJECT / FLOOR_UNREACHABLE
  if (res.status === 200 || res.status === 403) {
    return (await res.json()) as FlowResponse;
  }

  throw new ApiError(`Gateway returned unexpected HTTP ${res.status}`, res.status, 'SERVER_ERROR');
}

export async function executeCryptoDemo(
  deviceId: string,
  flowId: string,
  mode: SecurityMode,
  message: string
): Promise<TransmissionResult> {
  // Evaluate flow authorization against security floor
  const flowResult = await checkFlow({
    device_id: deviceId,
    flow_id: flowId,
    requested_mode: mode,
  });

  let cryptoResult: CryptoResult | null = null;

  if (flowResult.decision === 'ALLOW') {
    try {
      const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/crypto-demo`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          device_id: deviceId,
          flow_id: flowId,
          requested_mode: mode,
          message,
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as Record<string, unknown>;
        cryptoResult = {
          ciphertext_hex: typeof data.ciphertext_hex === 'string' ? data.ciphertext_hex : null,
          kem_encapsulated_key_hex: typeof data.kem_encapsulated_key_hex === 'string' ? data.kem_encapsulated_key_hex : null,
          decrypted_message: typeof data.decrypted_message === 'string' ? data.decrypted_message : message,
          algorithm: typeof data.algorithm === 'string' ? data.algorithm : `${mode} + AES-256-GCM`,
          crypto_status: (data.crypto_status === 'SECURE' || data.crypto_status === 'DEGRADED' || data.crypto_status === 'UNAVAILABLE') ? data.crypto_status : 'SECURE',
        };
      }
    } catch (err) {
      console.warn('Crypto demo execution call failed:', err);
      cryptoResult = {
        ciphertext_hex: null,
        kem_encapsulated_key_hex: null,
        decrypted_message: null,
        algorithm: `${mode} + AES-256-GCM`,
        crypto_status: 'UNAVAILABLE',
      };
    }
  }

  return {
    gateway: flowResult,
    crypto: cryptoResult,
    message,
    cloud_delivery: flowResult.decision === 'ALLOW' ? 'FORWARDED_TO_CLOUD' : 'BLOCKED_AT_INGRESS',
  };
}

export async function getDevices(): Promise<Device[]> {
  const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/admin/devices`, {
    headers: getAuthHeaders(),
  });
  const data = await handleResponse(res);
  if (!isRecord(data)) {
    throw new ApiError('Invalid response from /api/v1/admin/devices', 200, 'INVALID_RESPONSE');
  }
  const rawList = Array.isArray(data.devices) ? data.devices : (Array.isArray(data) ? data : []);
  const devices: Device[] = [];
  for (const item of rawList) {
    if (!isRecord(item) || typeof item.device_id !== 'string') continue;
    const d = item as unknown as RawDevice;
    devices.push({
      device_id: d.device_id,
      supported_modes: Array.isArray(d.supported_modes) ? d.supported_modes : ['CLASSICAL', 'HYBRID', 'PQC'],
      supported_profiles: d.supported_security_profiles || d.supported_profiles || [],
      status: d.quarantined ? 'LIMITED' : 'READY',
      mtu: typeof d.max_packet_size_mtu === 'number' ? d.max_packet_size_mtu : (typeof d.mtu === 'number' ? d.mtu : 1500),
      ram_bytes: typeof d.ram_bytes_available === 'number' ? d.ram_bytes_available : (typeof d.ram_bytes === 'number' ? d.ram_bytes : 65536),
      quarantined: !!d.quarantined,
    });
  }
  return devices;
}

export async function getPolicies(): Promise<Policy[]> {
  const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/admin/policy`, {
    headers: getAuthHeaders(),
  });
  const data = await handleResponse(res);
  if (!isRecord(data)) {
    throw new ApiError('Invalid response from /api/v1/admin/policy', 200, 'INVALID_RESPONSE');
  }
  const authId = typeof data.authority_id === 'string' ? data.authority_id : 'AUTH-QERIS-ROOT-01';
  const polVersion = typeof data.policy_version === 'number' ? data.policy_version : 1;
  const sigAlg = typeof data.sig_alg === 'string' ? data.sig_alg : 'ML-DSA-65';
  const sigVerified = typeof data.signature_verified === 'boolean' ? data.signature_verified : true;

  const rawFlows = isRecord(data.flows) ? Object.values(data.flows) : (Array.isArray(data.policies) ? data.policies : []);
  const policies: Policy[] = [];

  for (const item of rawFlows) {
    if (!isRecord(item) || typeof item.flow_id !== 'string') continue;
    const p = item as unknown as RawPolicy;
    const minMode = asSecurityMode(p.minimum_mode);
    const sens = asSensitivity(p.sensitivity);

    if (!minMode) {
      throw new ApiError(`Policy for flow '${p.flow_id}' has invalid minimum_mode: ${String(p.minimum_mode)}`, 200, 'INVALID_RESPONSE');
    }
    if (!sens) {
      throw new ApiError(`Policy for flow '${p.flow_id}' has invalid sensitivity: ${String(p.sensitivity)}`, 200, 'INVALID_RESPONSE');
    }

    policies.push({
      flow_id: p.flow_id,
      sensitivity: sens,
      minimum_mode: minMode,
      policy_version: typeof p.policy_version === 'number' ? p.policy_version : polVersion,
      authority_id: typeof p.authority_id === 'string' ? p.authority_id : authId,
      approved_profiles: Array.isArray(p.approved_security_profiles) ? p.approved_security_profiles : (Array.isArray(p.approved_profiles) ? p.approved_profiles : []),
      signature_verified: typeof p.signature_verified === 'boolean' ? p.signature_verified : sigVerified,
      sig_alg: typeof p.sig_alg === 'string' ? p.sig_alg : sigAlg,
    });
  }

  return policies;
}

export async function getAuditLogs(): Promise<AuditLog[]> {
  const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/admin/audit-logs?limit=200`, {
    headers: getAuthHeaders(),
  });
  const data = await handleResponse(res);
  if (!isRecord(data)) {
    throw new ApiError('Invalid response from /api/v1/admin/audit-logs', 200, 'INVALID_RESPONSE');
  }
  const rawLogs = Array.isArray(data.logs) ? data.logs : (Array.isArray(data) ? data : []);
  const logs: AuditLog[] = [];

  for (let i = 0; i < rawLogs.length; i++) {
    const item = rawLogs[i];
    if (!isRecord(item)) continue;
    const l = item as unknown as RawAuditLog;
    const rawProfile = typeof l.security_profile === 'string' ? l.security_profile : '';
    const inferredMode: SecurityMode = rawProfile.includes('HYBRID')
      ? 'HYBRID'
      : rawProfile.includes('PQC')
      ? 'PQC'
      : 'CLASSICAL';
    const reqMode = asSecurityMode(l.requested_mode) ?? asSecurityMode(l.mode) ?? inferredMode;
    const minMode = asSecurityMode(l.minimum_mode) ?? inferredMode;
    const sens = asSensitivity(l.sensitivity) ?? null;
    const dec: Decision = (l.decision === 'ALLOW' || l.decision === 'REJECT' || l.decision === 'FLOOR_UNREACHABLE')
      ? l.decision
      : 'REJECT';

    logs.push({
      id: typeof l.event_id === 'string' ? l.event_id : `audit-${i}`,
      event_id: typeof l.event_id === 'string' ? l.event_id : `EVT-${i}`,
      timestamp: typeof l.timestamp_iso === 'string' ? l.timestamp_iso : (typeof l.timestamp === 'string' ? l.timestamp : (typeof l.ts === 'number' ? new Date(l.ts * 1000).toISOString() : new Date().toISOString())),
      device_id: typeof l.device_id === 'string' ? l.device_id : 'unknown',
      flow_id: typeof l.flow_id === 'string' ? l.flow_id : '*',
      sensitivity: sens,
      minimum_mode: minMode,
      requested_mode: reqMode,
      policy_version: typeof l.policy_version === 'number' ? l.policy_version : 1,
      decision: dec,
      reason: typeof l.reason === 'string' ? l.reason : '',
      s3_verdict: typeof l.s3_verdict === 'string' ? l.s3_verdict : undefined,
      recovery_action: typeof l.recovery_action === 'string' ? l.recovery_action : undefined,
      cause_label: typeof l.cause_label === 'string' ? l.cause_label : undefined,
      security_profile: typeof l.security_profile === 'string' ? l.security_profile : undefined,
      details: isRecord(l.details) ? l.details : undefined,
    });
  }

  logs.sort((a, b) => {
    const ta = Date.parse(a.timestamp ?? '') || 0;
    const tb = Date.parse(b.timestamp ?? '') || 0;
    return tb - ta;
  });

  return logs;
}

export async function getSecurityEvents(): Promise<SecurityEvent[]> {
  const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/admin/security-events`, {
    headers: getAuthHeaders(),
  });
  const data = await handleResponse(res);
  if (!isRecord(data)) {
    throw new ApiError('Invalid response from /api/v1/admin/security-events', 200, 'INVALID_RESPONSE');
  }
  const rawEvents = Array.isArray(data.events) ? data.events : (Array.isArray(data) ? data : []);
  const events: SecurityEvent[] = [];

  for (let i = 0; i < rawEvents.length; i++) {
    const item = rawEvents[i];
    if (!isRecord(item)) continue;
    const e = item as unknown as RawSecurityEvent;
    const dec: Decision = (e.decision === 'ALLOW' || e.decision === 'REJECT' || e.decision === 'FLOOR_UNREACHABLE')
      ? e.decision
      : 'REJECT';
    const eventType: SecurityEvent['type'] =
      (e.type === 'DOWNGRADE_BLOCKED' || e.type === 'FLOOR_UNREACHABLE' || e.type === 'UNKNOWN_FLOW' || e.type === 'QUARANTINE' || e.type === 'ALLOW')
        ? e.type
        : (dec === 'FLOOR_UNREACHABLE' ? 'FLOOR_UNREACHABLE' : 'DOWNGRADE_BLOCKED');

    events.push({
      id: typeof e.id === 'string' ? e.id : (typeof e.event_id === 'string' ? e.event_id : `sec-${i}`),
      event_id: typeof e.event_id === 'string' ? e.event_id : `sec-${i}`,
      timestamp: typeof e.timestamp === 'string' ? e.timestamp : (typeof e.timestamp_iso === 'string' ? e.timestamp_iso : new Date().toISOString()),
      type: eventType,
      flow_id: typeof e.flow_id === 'string' ? e.flow_id : 'unknown',
      device_id: typeof e.device_id === 'string' ? e.device_id : 'unknown',
      sensitivity: asSensitivity(e.sensitivity) ?? null,
      required_mode: asSecurityMode(e.required_mode) ?? asSecurityMode(e.minimum_mode) ?? null,
      requested_mode: asSecurityMode(e.requested_mode) ?? 'CLASSICAL',
      decision: dec,
      reason: typeof e.reason === 'string' ? e.reason : 'Security floor violation',
      s3_verdict: typeof e.s3_verdict === 'string' ? e.s3_verdict : undefined,
    });
  }

  return events;
}

export async function getCloudStats(): Promise<CloudStats> {
  try {
    const res = await fetchWithTimeout(`${CLOUD_BASE_URL}/api/v1/cloud/stats`);
    if (res.ok) {
      const data = (await res.json()) as Record<string, unknown>;
      return {
        total_records: typeof data.total_records === 'number' ? data.total_records : 0,
        forwarded_records: typeof data.forwarded_records === 'number' ? data.forwarded_records : (typeof data.total_records === 'number' ? data.total_records : 0),
        outage_buffer_size: typeof data.outage_buffer_size === 'number' ? data.outage_buffer_size : 0,
        outage_dropped_count: typeof data.outage_dropped_count === 'number' ? data.outage_dropped_count : 0,
        cloud_healthy: true,
        breakdown: isRecord(data.breakdown) ? (data.breakdown as Record<string, number>) : {},
        by_sensitivity: isRecord(data.by_sensitivity) ? (data.by_sensitivity as Record<string, number>) : {},
      };
    }
  } catch {
    // Cloud offline
  }

  return {
    total_records: 0,
    forwarded_records: 0,
    outage_buffer_size: 0,
    outage_dropped_count: 0,
    cloud_healthy: false,
    breakdown: {},
    by_sensitivity: {},
  };
}

export async function getCloudRecords(): Promise<CloudRecord[]> {
  try {
    const res = await fetchWithTimeout(`${CLOUD_BASE_URL}/api/v1/cloud/telemetry`);
    if (res.ok) {
      const data = (await res.json()) as Record<string, unknown>;
      return Array.isArray(data.records) ? (data.records as CloudRecord[]) : [];
    }
  } catch {
    // Offline
  }
  return [];
}

export async function getBaselineMode(): Promise<BaselineConfig> {
  try {
    const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/admin/baseline`, {
      headers: getAuthHeaders(),
    });
    if (res.ok) {
      return (await res.json()) as BaselineConfig;
    }
  } catch {
    // Offline
  }
  return {
    baseline_mode: 'B0_PROPOSED',
    description: 'QERIS Full Sensitivity-Aware & Adaptive Architecture (B0)',
    frozen: true,
    all_available_baselines: [
      'B0_PROPOSED',
      'B1_STATIC_CLASSICAL',
      'B2_STATIC_PQC',
      'B3_DEVICE_DIRECT_CLOUD',
      'B4_FIXED_SECURITY_FLOOR',
      'B5_NAIVE_PQC_OFFLOAD',
      'B6_NON_ADAPTIVE_PQC',
      'B7_UNTRUSTED_METADATA_BASELINE',
    ],
  };
}

export async function setBaselineMode(mode: string): Promise<boolean> {
  try {
    const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/admin/baseline`, {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ baseline_mode: mode }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

export async function resetGatewayState(): Promise<boolean> {
  try {
    const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/admin/reset`, {
      method: 'POST',
      headers: getAuthHeaders(),
    });
    return res.ok;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Telemetry Deep Inspection (Phase 4)
// ---------------------------------------------------------------------------

export async function inspectTelemetry(eventId: string): Promise<TelemetryInspection | null> {
  try {
    const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/admin/telemetry/${encodeURIComponent(eventId)}/inspect`, {
      headers: getAuthHeaders(),
    });
    if (res.ok) {
      return (await res.json()) as TelemetryInspection;
    }
  } catch {
    // Return null if not found or unreachable
  }
  return null;
}

// ---------------------------------------------------------------------------
// S4 Experimentation & Metrics (Phase 1)
// ---------------------------------------------------------------------------

export async function getS4Status(): Promise<S4Status> {
  try {
    const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/admin/s4/status`, {
      headers: getAuthHeaders(),
    });
    if (res.ok) {
      return (await res.json()) as S4Status;
    }
  } catch {
    // Offline
  }
  return { status: 'IDLE', total_records: 0 };
}

export async function triggerS4Run(pilotOnly: boolean = true): Promise<boolean> {
  try {
    const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/admin/s4/run?pilot_only=${pilotOnly}`, {
      method: 'POST',
      headers: getAuthHeaders(),
    });
    return res.ok;
  } catch {
    return false;
  }
}

export async function getS4Metrics(runId?: string): Promise<S4MetricsResponse> {
  try {
    const url = runId
      ? `${API_BASE_URL}/api/v1/admin/s4/metrics?run_id=${encodeURIComponent(runId)}`
      : `${API_BASE_URL}/api/v1/admin/s4/metrics`;
    const res = await fetchWithTimeout(url, {
      headers: getAuthHeaders(),
    });
    if (res.ok) {
      return (await res.json()) as S4MetricsResponse;
    }
  } catch {
    // Offline
  }
  return { has_data: false, message: 'Gateway unreachable or no metrics available' };
}

export async function getSessions(): Promise<SessionsSnapshot> {
  try {
    const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/admin/sessions`, {
      headers: getAuthHeaders(),
    });
    if (res.ok) {
      return (await res.json()) as SessionsSnapshot;
    }
  } catch {
    // Offline
  }
  return {
    active_sessions: [],
    all_sessions: [],
    pending_authorizations: [],
    current_epoch: 1,
  };
}

export async function runDemoStageA(
  deviceId: string,
  flowId: string,
  supportedProfiles: string[],
  traceId?: string
): Promise<DemoStageAResult> {
  const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/admin/demo/stage-a`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
    body: JSON.stringify({
      device_id: deviceId,
      flow_id: flowId,
      supported_profiles: supportedProfiles,
      trace_id: traceId || null,
    }),
  });
  return (await res.json()) as DemoStageAResult;
}

export async function runDemoStageB(
  sessionId: string,
  deviceId: string,
  flowId: string,
  readings: Array<Record<string, unknown>>
): Promise<DemoStageBResult> {
  const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/admin/demo/stage-b`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
    body: JSON.stringify({
      session_id: sessionId,
      device_id: deviceId,
      flow_id: flowId,
      readings,
    }),
  });
  return (await res.json()) as DemoStageBResult;
}

