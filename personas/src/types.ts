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

export interface RunRequest {
  run_id: string;
  target_url: string;
  personas?: PersonaName[];
  traceparent?: string;
  mode?: 'full' | 'canary';
  artifacts_dir?: string;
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
}

export interface RunResponse {
  run_id: string;
  target_url: string;
  status: 'passed' | 'failed';
  duration_ms: number;
  trace_id: string;
  results: PersonaRunResult[];
}
