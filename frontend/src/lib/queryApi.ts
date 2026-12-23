/** عميل لغة الاستعلام (SPL مبسّطة) — البحث بالحقول والأوامر. */

import { api } from './api'

export interface QueryField {
  name: string
  kind: 'time' | 'number' | 'string'
  description: string
  aliases: string[]
}

export interface QueryCommand {
  name: string
  syntax: string
  description: string
}

export interface QueryCatalog {
  fields: QueryField[]
  commands: QueryCommand[]
}

export interface QueryResult {
  query: string
  mode: 'events' | 'stats'
  columns: string[]
  rows: Array<Record<string, unknown>>
  total: number
  returned: number
  limit: number
  took_ms: number
  warnings: string[]
}

export interface QueryRunRequest {
  q: string
  time_from?: string
  time_to?: string
  max_results?: number
}

export const queryApi = {
  async run(request: QueryRunRequest): Promise<QueryResult> {
    return api.post<QueryResult>('/query', request)
  },

  async catalog(): Promise<QueryCatalog> {
    return api.get<QueryCatalog>('/query/fields')
  },
}
