export type PersonaName =
  | 'subway-tunnel'
  | 'keyboard-a11y'
  | 'boundary-safety'
  | 'race-auth'
  | 'visual-stability';

export const ALL_PERSONAS: PersonaName[] = [
  'subway-tunnel',
  'keyboard-a11y',
  'boundary-safety',
  'race-auth',
  'visual-stability',
];

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface FaultScheduleEntry {
  seq: number;
  url: string;
  method: string;
  resource_type: string;
  drop: boolean;
  delay_ms: number;
  offset_ms: number;
}

export interface RequestTimingEntry {
  seq: number;
  method: string;
  url: string;
  resource_type: string;
  start_offset_ms: number;
  duration_ms: number;
  status: number;
}

export interface BrowserActionEntry {
  seq: number;
  step_name: string;
  status: 'passed' | 'failed';
  endpoint?: string;
  selector?: string;
  duration_ms: number;
  detail?: string;
}

export interface ExpectedDefectSummary {
  code?: string;
  persona: string;
  category: DefectFinding['category'];
  severity: Severity;
  title: string;
  endpoint: string;
  selector: string;
  stack_trace: string;
}

export interface ReplayManifest {
  schema_version: string;
  run_id: string;
  persona: PersonaName;
  target_url: string;
  random_seed: number;
  trace_id: string;
  traceparent: string;
  application_version: {
    service: string;
    version: string;
    personas_engine: string;
  };
  initial_test_state: {
    initial_balance_cents?: number;
    chaos_flags?: Record<string, boolean>;
  };
  initial_state_hash?: string;
  config_hash?: string;
  expected_defects?: ExpectedDefectSummary[];
  network_fault_schedule: {
    cdp_latency_ms?: number;
    cdp_cpu_rate?: number;
    loss_probability?: number;
    max_jitter_ms?: number;
    events: FaultScheduleEntry[];
  };
  browser_actions: BrowserActionEntry[];
  request_timing: RequestTimingEntry[];
  environment: {
    node_version: string;
    platform: string;
    arch: string;
    viewport: { width: number; height: number };
    is_mobile: boolean;
    has_touch: boolean;
    timezone_id: string;
    mode: 'full' | 'canary';
  };
  artifacts: {
    trace_zip_path?: string;
    har_path?: string;
    screenshot_path?: string;
    console_log_path?: string;
  };
  created_at: string;
}

export interface RunRequest {
  run_id: string;
  target_url: string;
  personas?: PersonaName[];
  traceparent?: string;
  mode?: 'full' | 'canary';
  artifacts_dir?: string;
  seed?: number;
  record_replay?: boolean;
  replay_manifest?: ReplayManifest;
}

export interface StepResult {
  persona: string;
  step_name: string;
  status: 'passed' | 'failed';
  duration_ms: number;
  endpoint?: string;
  selector?: string;
  trace_id?: string;
  traceparent?: string;
  detail?: string;
}

export interface DefectFinding {
  code?: string;
  persona: string;
  category:
    | 'functional'
    | 'idempotency'
    | 'accessibility'
    | 'security'
    | 'concurrency'
    | 'visual_stability'
    | 'performance'
    | 'reliability'
    | 'schema_drift';
  severity: Severity;
  title: string;
  description: string;
  endpoint: string;
  selector: string;
  stack_trace: string;
  evidence?: Record<string, unknown>;
  trace_id: string;
  traceparent: string;
  repro_curl: string;
  repro_playwright: string;
  screenshot_path?: string;
  trace_zip_path?: string;
  har_path?: string;
  console_log_path?: string;
}

export interface WebVitals {
  lcp_ms: number;
  cls: number;
  inp_ms: number;
  lcp_observed?: boolean;
  cls_observed?: boolean;
  inp_observed?: boolean;
}

export interface PersonaRunResult {
  persona: PersonaName;
  status: 'passed' | 'failed';
  duration_ms: number;
  trace_id: string;
  traceparent: string;
  steps: StepResult[];
  defects: DefectFinding[];
  vitals: WebVitals;
  console_errors: number;
  broken_assets: number;
  trace_zip_path?: string;
  har_path?: string;
  screenshot_path?: string;
  console_log_path?: string;
  replay_path?: string;
}

export interface RunResponse {
  run_id: string;
  target_url: string;
  status: 'passed' | 'failed';
  duration_ms: number;
  trace_id: string;
  results: PersonaRunResult[];
}
