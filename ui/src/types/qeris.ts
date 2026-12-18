// QERIS Master Type Definitions
// Authoritative definitions matching the Master Blueprint and S2+S3 Backend.

export type SecurityMode = 'CLASSICAL' | 'HYBRID' | 'PQC';
export type Decision = 'ALLOW' | 'REJECT' | 'FLOOR_UNREACHABLE';
export type Sensitivity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type DeviceStatus = 'READY' | 'LIMITED' | 'OFFLINE';

export const SECURITY_LEVEL: Record<SecurityMode, number> = {
  CLASSICAL: 1,
  HYBRID: 2,
  PQC: 3,
};

export interface FlowRequest {
  device_id: string;
  flow_id: string;
  requested_mode: SecurityMode;
  requested_profile?: string;
  device_reported_sensitivity?: Sensitivity;
  payload?: unknown;
}

export interface ReadinessEvaluation {
  device_id?: string;
  status?: string;
  can_support_pqc?: boolean;
  can_support_hybrid?: boolean;
  recommended_profile?: string;
  requires_fragmentation?: boolean;
  reason?: string;
}

export interface FlowResponse {
  flow_id: string;
  sensitivity: Sensitivity | null;
  minimum_mode: SecurityMode | null;
  policy_version: number | null;
  authority_id: string | null;
  requested_mode: SecurityMode;
  requested_profile?: string;
  decision: Decision;
  reason: string;
  baseline_mode?: string;
  adaptive_recovery?: boolean;
  floor_violation?: boolean;
  s3_verdict?: string;
  policy_digest?: string;
  readiness?: ReadinessEvaluation;
}

export interface Policy {
  flow_id: string;
  sensitivity: Sensitivity;
  minimum_mode: SecurityMode;
  policy_version: number;
  authority_id: string;
  approved_profiles?: string[];
  signature_verified?: boolean;
  sig_alg?: string;
}

export interface Device {
  device_id: string;
  supported_modes: SecurityMode[];
  supported_profiles?: string[];
  status: DeviceStatus;
  mtu?: number;
  ram_bytes?: number;
  quarantined?: boolean;
}

export interface AuditLog {
  id?: string;
  event_id?: string;
  timestamp?: string;
  timestamp_iso?: string;
  ts?: number;
  device_id: string;
  flow_id: string;
  sensitivity: Sensitivity | null;
  minimum_mode: SecurityMode | null;
  requested_mode: SecurityMode;
  policy_version: number | null;
  decision: Decision;
  reason: string;
  s3_verdict?: string;
  recovery_action?: string;
  cause_label?: string;
  policy_epoch?: number;
  security_profile?: string;
  details?: Record<string, unknown>;
}

export interface SecurityEvent {
  id: string;
  event_id?: string;
  timestamp: string;
  type: 'DOWNGRADE_BLOCKED' | 'FLOOR_UNREACHABLE' | 'UNKNOWN_FLOW' | 'QUARANTINE' | 'ALLOW';
  flow_id: string;
  device_id: string;
  sensitivity: Sensitivity | null;
  required_mode: SecurityMode | null;
  requested_mode: SecurityMode;
  decision: Decision;
  reason: string;
  s3_verdict?: string;
  recovery_action?: string;
}

export interface GatewayStatus {
  online: boolean;
  checked_at: string;
  service?: string;
  baseline_mode?: string;
  policy_installed?: boolean;
  active_policy_version?: number;
  active_policy_digest?: string;
  authority_id?: string;
  sig_alg?: string;
  cloud_queue_size?: number;
  cloud_dropped_count?: number;
  active_sessions_count?: number;
  verified_flows_count?: number;
  registered_devices_count?: number;
}

export interface DashboardStats {
  activeFlows: number;
  allowed: number;
  blocked: number;
  securityEvents: number;
  floorUnreachable: number;
}

export interface CloudStats {
  total_records: number;
  forwarded_records: number;
  outage_buffer_size: number;
  outage_dropped_count: number;
  cloud_healthy: boolean;
  breakdown: Record<string, number>;
  by_sensitivity: Record<string, number>;
}

export interface CloudRecord {
  id?: number;
  event_id: string;
  device_id: string;
  flow_id: string;
  timestamp: number;
  sensitivity: string;
  security_profile: string;
  policy_version: number;
  policy_digest: string;
  payload: unknown;
  gateway_decision: string;
  received_at?: number;
}

export interface BaselineConfig {
  status?: string;
  baseline_mode: string;
  description: string;
  recovery_properties?: Record<string, unknown>;
  frozen: boolean;
  all_available_baselines?: string[];
}

export interface CryptoResult {
  ciphertext_hex: string | null;
  kem_encapsulated_key_hex: string | null;
  decrypted_message: string | null;
  algorithm: string | null;
  crypto_status: 'SECURE' | 'DEGRADED' | 'UNAVAILABLE' | null;
}

export interface TransmissionResult {
  gateway: FlowResponse;
  crypto: CryptoResult | null;
  message: string;
  telemetry_status?: string;
  cloud_delivery?: string;
  event_id?: string;
  queue_size?: number;
}

// S3 Failure Recovery Taxonomy
export type FailureClass =
  | 'SECURITY_FAILURE'
  | 'MTU_FRAGMENTATION'
  | 'LOSS_TIMEOUT'
  | 'RESOURCE_COMPUTE'
  | 'CAUSE_UNKNOWN';

export interface FailureRecovery {
  failureClass: FailureClass;
  label: string;
  recommendedRecovery: string;
  securityFloorPreserved: boolean;
  available: boolean;
}

export type RecoveryAction =
  | 'RETRY'
  | 'REFRAGMENT'
  | 'EXTEND_TIMEOUT'
  | 'OBSERVE_AND_WAIT'
  | 'FAIL'
  | 'DISCARD_AND_LOG';

export interface S3TaxonomyItem {
  failureClass: FailureClass;
  title: string;
  description: string;
  action: RecoveryAction;
  floorSafety: string;
  provenance: string;
}

// ---------------------------------------------------------------------------
// Telemetry Inspection Types (Phase 4)
// ---------------------------------------------------------------------------

export interface SensorInfo {
  device_id: string;
  sensor_type?: string;
  raw_adc?: number | null;
  voltage?: number | null;
  unit?: string;
}

export interface EncryptedMessageInfo {
  ciphertext_hex?: string | null;
  algorithm?: string;
  mode?: SecurityMode;
  authenticated?: boolean;
  session_id?: string | null;
}

export interface GatewayDecisionInfo {
  decision: Decision;
  reason: string;
  sensitivity: Sensitivity | null;
  policy_version?: number | null;
  policy_digest?: string | null;
  s3_verdict?: string | null;
}

export interface CloudDeliveryInfo {
  status: string;
  detail?: string;
  tls_verified?: boolean;
  tls_ciphersuite?: string;
  forwarded_at?: string;
}

export interface TelemetryInspection {
  event_id: string;
  timestamp: number;
  timestamp_iso: string;
  device_id: string;
  flow_id: string;
  session_id?: string | null;
  sensor_info: SensorInfo;
  raw_payload_json: unknown;
  encrypted_message: EncryptedMessageInfo;
  gateway_decision: GatewayDecisionInfo;
  cloud_delivery: CloudDeliveryInfo;
}

// ---------------------------------------------------------------------------
// S4 Experimentation & Metrics Types (Phase 1)
// ---------------------------------------------------------------------------

export interface S4Status {
  status: 'IDLE' | 'RUNNING' | 'COMPLETED' | 'FAILED';
  run_id?: string | null;
  start_time?: number | null;
  end_time?: number | null;
  error?: string | null;
  total_records: number;
}

export interface S4BaselineComparison {
  baseline: string;
  total_requests: number;
  success_rate: string;
  success_proportion: number;
  wilson_ci: [number, number];
  floor_violations: number;
  latency_median_ms: number;
  latency_iqr_ms: number;
  latency_mean_ms: number;
}

export interface ClassPerformance {
  precision: number;
  recall: number;
  f1: number;
  support: number;
}

export interface ConfusionMatrixData {
  accuracy: number;
  macro_f1: number;
  weighted_f1: number;
  classes: Record<string, ClassPerformance>;
}

export interface S4MetricsResponse {
  has_data: boolean;
  message?: string;
  run_id?: string;
  total_records?: number;
  baseline_comparisons?: S4BaselineComparison[];
  confusion_matrix?: ConfusionMatrixData;
}

export interface SessionSummary {
  session_id: string;
  authorization_id?: string | null;
  device_id: string;
  flow_id: string;
  policy_version: number;
  policy_digest: string;
  policy_epoch: number;
  sensitivity: string;
  negotiated_profile: string;
  negotiated_mode: string;
  authenticated: boolean;
  crypto_endpoint: string;
  bridge_assisted: boolean;
  state: 'INITIALIZING' | 'ACTIVE' | 'STALE' | 'TERMINATED';
  created_at: number;
  last_seen_at: number;
  expires_at?: number | null;
  handshake_id?: string | null;
}

export interface PendingAuthorizationSummary {
  authorization_id: string;
  device_id: string;
  flow_id: string;
  handshake_id: string;
  authenticated: boolean;
  sensitivity: string;
  minimum_mode: string;
  authorized_profile: string;
  authorized_mode: string;
  readiness_status: string;
  crypto_endpoint: string;
  bridge_assisted: boolean;
  policy_version: number;
  policy_digest: string;
  policy_epoch: number;
  issued_at: number;
  expires_at: number;
  status: 'PENDING' | 'ACTIVATED' | 'REJECTED' | 'EXPIRED';
  consumed: boolean;
}

export interface SessionsSnapshot {
  active_sessions: SessionSummary[];
  all_sessions: SessionSummary[];
  pending_authorizations: PendingAuthorizationSummary[];
  current_epoch: number;
}

export interface DemoStageAResult {
  stage: string;
  device_id: string;
  flow_id: string;
  trace_id?: string | null;
  decision: string;
  reason: string;
  sensitivity?: string | null;
  minimum_mode?: string | null;
  supported_profiles: string[];
  selected_security_profile?: string | null;
  authorization_id?: string | null;
  authorization_expires_at?: number | null;
  authorization_status: string;
  session_id?: string | null;
  session_state?: string | null;
  policy_version?: number | null;
  crypto_endpoint?: string | null;
}

export interface DemoStageBResult {
  status?: string;
  event_id?: string;
  device_id?: string;
  flow_id?: string;
  sensitivity?: string;
  cloud_delivery?: string;
  detail?: string;
}

