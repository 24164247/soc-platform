export type RuleSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical'

export type RuleConditionValue = string | number | boolean

export type RuleMatch = Record<string, RuleConditionValue[]>

export interface DetectionRule {
  rule_id: string
  name: string
  title: string | null
  description: string | null
  level: number
  severity: RuleSeverity | string
  severity_override: RuleSeverity | null
  match: RuleMatch
  threshold: number
  window_sec: number | null
  dedup_window_sec: number
  tags: string[]
  mitre: {
    tactic: string[]
    technique: string[]
  }
  source: string
  is_builtin: boolean
  is_enabled: boolean
  alert_count: number
  false_positive_count: number
  fp_rate_percent: number
  last_alert_at: string | null
  created_at: string | null
  updated_at: string | null
  last_synced_at: string | null
}

export interface RuleStats {
  total: number
  enabled: number
  disabled: number
  builtin: number
  custom: number
}

export interface RuleListResponse {
  items: DetectionRule[]
  total: number
  page: number
  page_size: number
  stats: RuleStats
}

export interface RuleListParams {
  search?: string
  enabled?: boolean
  severity?: RuleSeverity
  source?: 'wazuh' | 'custom'
  builtin?: boolean
  page?: number
  page_size?: number
}

export interface RuleCreatePayload {
  name: string
  title?: string | null
  description?: string | null
  level: number
  severity_override?: RuleSeverity | null
  match: RuleMatch
  threshold: number
  window_sec: number
  dedup_window_sec: number
  tags: string[]
  mitre_tactics: string[]
  mitre_techniques: string[]
  is_enabled: boolean
}

export type RuleUpdatePayload = Partial<RuleCreatePayload>

export interface RuleTestRequest {
  lookback_hours: number
  limit: number
}

export interface RulePreviewRequest {
  match: RuleMatch
  lookback_hours: number
  limit: number
}

export interface RuleTestSample {
  event_id: string
  timestamp: string | null
  source_type: string | null
  hostname: string | null
  event_action: string | null
  event_outcome: string | null
  raw_ref: string | null
  message: string | null
}

export interface RuleTestResponse {
  rule_id: string | null
  evaluated_count: number
  matched_count: number
  lookback_hours: number
  limit: number
  truncated: boolean
  samples: RuleTestSample[]
}
