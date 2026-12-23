import { api } from './api'
import type {
  DetectionRule,
  RuleCreatePayload,
  RuleListParams,
  RuleListResponse,
  RulePreviewRequest,
  RuleTestRequest,
  RuleTestResponse,
  RuleUpdatePayload,
} from '../types/rules'

export const rulesApi = {
  list(params?: RuleListParams): Promise<RuleListResponse> {
    const qs = new URLSearchParams()
    if (params?.search) qs.set('search', params.search)
    if (params?.enabled !== undefined) qs.set('enabled', String(params.enabled))
    if (params?.severity) qs.set('severity', params.severity)
    if (params?.source) qs.set('source', params.source)
    if (params?.builtin !== undefined) qs.set('builtin', String(params.builtin))
    if (params?.page) qs.set('page', String(params.page))
    if (params?.page_size) qs.set('page_size', String(params.page_size))
    const query = qs.toString()
    return api.get<RuleListResponse>(`/rules${query ? `?${query}` : ''}`)
  },

  get(ruleId: string): Promise<DetectionRule> {
    return api.get<DetectionRule>(`/rules/${encodeURIComponent(ruleId)}`)
  },

  create(payload: RuleCreatePayload): Promise<DetectionRule> {
    return api.post<DetectionRule>('/rules', payload)
  },

  update(ruleId: string, payload: RuleUpdatePayload): Promise<DetectionRule> {
    return api.patch<DetectionRule>(`/rules/${encodeURIComponent(ruleId)}`, payload)
  },

  remove(ruleId: string): Promise<void> {
    return api.delete(`/rules/${encodeURIComponent(ruleId)}`)
  },

  reset(ruleId: string): Promise<DetectionRule> {
    return api.post<DetectionRule>(`/rules/${encodeURIComponent(ruleId)}/reset`, undefined)
  },

  test(ruleId: string, payload: RuleTestRequest): Promise<RuleTestResponse> {
    return api.post<RuleTestResponse>(`/rules/${encodeURIComponent(ruleId)}/test`, payload)
  },

  preview(payload: RulePreviewRequest): Promise<RuleTestResponse> {
    return api.post<RuleTestResponse>('/rules/preview', payload)
  },
}
