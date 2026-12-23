import { useMutation, useQuery } from '@tanstack/react-query'
import { useRef, useState } from 'react'

import { severityClass } from '../components/charts'
import {
  queryApi,
  type QueryCatalog,
  type QueryResult,
  type QueryRunRequest,
} from '../lib/queryApi'

interface TimePreset {
  id: string
  label: string
  minutes: number | null
}

const TIME_PRESETS: TimePreset[] = [
  { id: '15m', label: 'آخر 15 دقيقة', minutes: 15 },
  { id: '1h', label: 'آخر ساعة', minutes: 60 },
  { id: '24h', label: 'آخر 24 ساعة', minutes: 60 * 24 },
  { id: '7d', label: 'آخر 7 أيام', minutes: 60 * 24 * 7 },
  { id: '30d', label: 'آخر 30 يوماً', minutes: 60 * 24 * 30 },
  { id: 'all', label: 'كل الوقت', minutes: null },
]

const MAX_RESULTS_OPTIONS = [50, 100, 250, 500, 1000]

const EXAMPLES: Array<{ label: string; query: string }> = [
  { label: 'كل الأحداث', query: 'search' },
  {
    label: 'فشل مصادقة عالي الخطورة',
    query: 'event_type=authentication_failure severity>=7 earliest=-24h',
  },
  {
    label: 'أعلى عناوين IP المصدر',
    query: 'earliest=-24h | stats count by source_ip | sort -count | head 10',
  },
  {
    label: 'أحداث مستخدم محدد',
    query: 'username=root | fields timestamp, hostname, source_ip, message | sort -timestamp',
  },
  { label: 'أكثر أنواع الأحداث', query: 'earliest=-7d | top 10 event_type' },
  {
    label: 'منافذ الوجهة الشائعة',
    query: 'earliest=-24h | stats count by destination_port | sort -count | head 10',
  },
]

const KIND_LABELS: Record<string, string> = {
  time: 'زمني',
  number: 'رقمي',
  string: 'نصي',
}

const HISTORY_KEY = 'sime.query.history'

function loadHistory(): string[] {
  try {
    const stored = JSON.parse(localStorage.getItem(HISTORY_KEY) ?? '[]') as unknown
    return Array.isArray(stored) ? stored.filter((item) => typeof item === 'string').slice(0, 8) : []
  } catch {
    return []
  }
}

function formatCell(column: string, value: unknown): string {
  if (value === null || value === undefined || value === '') return '—'
  if (column === 'timestamp' || column === 'event_timestamp') {
    const date = new Date(String(value))
    if (Number.isFinite(date.getTime())) return date.toLocaleString('ar')
  }
  if (typeof value === 'object') return JSON.stringify(value)
  return String(value)
}

function pretty(value: unknown): string {
  if (typeof value === 'string') {
    try {
      return JSON.stringify(JSON.parse(value), null, 2)
    } catch {
      return value
    }
  }
  return JSON.stringify(value, null, 2)
}

function CellValue({ column, value }: { column: string; value: unknown }) {
  if (value === null || value === undefined || value === '') {
    return <span className="muted-cell">—</span>
  }
  if (column === 'severity' || column === 'severity_label') {
    const label = String(value)
    return <span className={severityClass(label)}>{label}</span>
  }
  const text = formatCell(column, value)
  if (
    column === 'event_id'
    || column === 'source_ip'
    || column === 'destination_ip'
    || column === 'hostname'
    || column === 'username'
    || column === 'source_port'
    || column === 'destination_port'
  ) {
    return <code>{text}</code>
  }
  if (column === 'message' || column === 'payload') {
    return <span className="query-cell--truncate" title={text}>{text}</span>
  }
  return <>{text}</>
}

function RowDetailModal({
  row,
  onClose,
}: {
  row: Record<string, unknown>
  onClose: () => void
}) {
  const entries = Object.entries(row)
  const payload = row.payload

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal" onClick={(event) => event.stopPropagation()} style={{ maxWidth: '900px' }}>
        <header className="modal__header">
          <h3>تفاصيل الصف</h3>
          <button type="button" className="modal__close" onClick={onClose}>✕</button>
        </header>
        <dl className="card__stats query-detail">
          {entries.map(([key, value]) => (
            <div key={key}>
              <dt>{key}</dt>
              <dd>{formatCell(key, value)}</dd>
            </div>
          ))}
        </dl>
        {payload !== null && payload !== undefined && (
          <div className="query-detail__raw">
            <h4>payload</h4>
            <pre>{pretty(payload)}</pre>
          </div>
        )}
        <div style={{ padding: '16px 20px' }}>
          <button type="button" className="button" onClick={onClose}>إغلاق</button>
        </div>
      </div>
    </div>
  )
}

export function QueryPage() {
  const [query, setQuery] = useState('search')
  const [timePreset, setTimePreset] = useState<string>('24h')
  const [maxResults, setMaxResults] = useState(100)
  const [history, setHistory] = useState<string[]>(loadHistory)
  const [selectedRow, setSelectedRow] = useState<Record<string, unknown> | null>(null)
  const textareaRef = useRef<HTMLTextAreaElement>(null)

  const catalog = useQuery<QueryCatalog>({
    queryKey: ['query-catalog'],
    queryFn: queryApi.catalog,
    staleTime: 5 * 60 * 1000,
  })

  const run = useMutation<QueryResult, Error, QueryRunRequest>({
    mutationFn: (request) => queryApi.run(request),
    onSuccess: (_result, variables) => {
      const text = variables.q.trim()
      if (!text) return
      setHistory((current) => {
        const next = [text, ...current.filter((item) => item !== text)].slice(0, 8)
        localStorage.setItem(HISTORY_KEY, JSON.stringify(next))
        return next
      })
    },
  })

  function buildRequest(): QueryRunRequest {
    const request: QueryRunRequest = {
      q: query.trim(),
      max_results: maxResults,
    }
    const preset = TIME_PRESETS.find((item) => item.id === timePreset)
    if (preset?.minutes) {
      const now = Date.now()
      request.time_from = new Date(now - preset.minutes * 60 * 1000).toISOString()
      request.time_to = new Date(now).toISOString()
    }
    return request
  }

  function handleRun() {
    if (!query.trim() || run.isPending) return
    run.mutate(buildRequest())
  }

  function insertAtCursor(text: string) {
    const element = textareaRef.current
    if (!element) {
      setQuery((current) => current + text)
      return
    }
    const start = element.selectionStart ?? query.length
    const end = element.selectionEnd ?? query.length
    const next = `${query.slice(0, start)}${text}${query.slice(end)}`
    setQuery(next)
    requestAnimationFrame(() => {
      element.focus()
      const position = start + text.length
      element.setSelectionRange(position, position)
    })
  }

  const result = run.data
  const columns = result
    ? result.columns.length > 0
      ? result.columns
      : Object.keys(result.rows[0] ?? {})
    : []
  const presetLabel = TIME_PRESETS.find((item) => item.id === timePreset)?.label ?? 'كل الوقت'

  return (
    <div className="page query-page">
      <header className="page__header">
        <div>
          <h2 className="page__title">البحث والاستعلام (SPL)</h2>
          <p className="page__subtitle">
            لغة استعلام بأسلوب Splunk للبحث في الحقول والأحداث والسجلات — الفهرسة والفلترة
          </p>
        </div>
      </header>

      <section className="card query-bar">
        <label className="form__label" htmlFor="spl-query">استعلام SPL</label>
        <textarea
          id="spl-query"
          ref={textareaRef}
          className="input query-input"
          rows={3}
          spellCheck={false}
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          onKeyDown={(event) => {
            if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
              event.preventDefault()
              handleRun()
            }
          }}
          placeholder="مثال: source=linux severity>=7 | stats count by source_ip"
        />
        <div className="query-bar__controls">
          <button
            type="button"
            className="button button--primary"
            onClick={handleRun}
            disabled={run.isPending || !query.trim()}
          >
            {run.isPending ? 'جارٍ التنفيذ…' : 'تنفيذ البحث (Ctrl+Enter)'}
          </button>
          <div className="chip-row" aria-label="النطاق الزمني">
            {TIME_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                className={`chip ${timePreset === preset.id ? 'chip--active' : ''}`}
                onClick={() => setTimePreset(preset.id)}
              >
                {preset.label}
              </button>
            ))}
          </div>
          <label className="query-limit">
            الحد
            <select
              className="select"
              value={maxResults}
              onChange={(event) => setMaxResults(Number(event.target.value))}
            >
              {MAX_RESULTS_OPTIONS.map((option) => (
                <option key={option} value={option}>{option}</option>
              ))}
            </select>
          </label>
        </div>
        <p className="notice__hint">
          النطاق المحدد ({presetLabel}) يتقاطع مع <code>earliest</code>/<code>latest</code> داخل الاستعلام.
        </p>
        {history.length > 0 && (
          <div className="query-history">
            <span className="muted-cell">أحدث الاستعلامات:</span>
            <div className="chip-row">
              {history.map((item) => (
                <button
                  key={item}
                  type="button"
                  className="chip query-history__item"
                  title={item}
                  onClick={() => setQuery(item)}
                >
                  {item}
                </button>
              ))}
            </div>
          </div>
        )}
      </section>

      <div className="query-layout">
        <section className="query-results">
          {run.isPending && <p className="notice">جارٍ تنفيذ الاستعلام…</p>}
          {run.isError && (
            <div className="notice notice--error">
              <p>{run.error.message}</p>
            </div>
          )}

          {!result && !run.isPending && !run.isError && (
            <div className="notice notice--muted">
              <p>اكتب استعلاماً ثم اضغط تنفيذ البحث. جرّب أحد الأمثلة من لوحة المساعدة.</p>
            </div>
          )}

          {result && (
            <>
              <div className="query-result-meta">
                <span><strong>{result.total.toLocaleString('ar')}</strong> مطابق</span>
                <span><strong>{result.returned.toLocaleString('ar')}</strong> معروض</span>
                <span>النمط: {result.mode === 'stats' ? 'تجميع' : 'أحداث'}</span>
                <span>الزمن: {result.took_ms} ms</span>
                <span>الحد: {result.limit}</span>
              </div>

              {result.warnings.length > 0 && (
                <div className="notice notice--muted query-warnings">
                  {result.warnings.map((warning) => (
                    <p key={warning}>{warning}</p>
                  ))}
                </div>
              )}

              {result.rows.length === 0 ? (
                <div className="notice notice--muted">
                  <p>لا توجد نتائج مطابقة. وسّع النطاق الزمني أو عدّل شروط الاستعلام.</p>
                </div>
              ) : (
                <div className="table-scroll">
                  <table className="table query-table">
                    <thead>
                      <tr>
                        {columns.map((column) => <th key={column}>{column}</th>)}
                      </tr>
                    </thead>
                    <tbody>
                      {result.rows.map((row, index) => (
                        <tr
                          key={`${row.event_id ?? index}`}
                          onClick={() => setSelectedRow(row)}
                          title="عرض التفاصيل"
                        >
                          {columns.map((column) => (
                            <td key={column}>
                              <CellValue column={column} value={row[column]} />
                            </td>
                          ))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </section>

        <aside className="card query-help">
          <h3 className="card__title">مساعدة سريعة</h3>

          <div className="query-help__section">
            <h4>أمثلة</h4>
            {EXAMPLES.map((example) => (
              <button
                key={example.label}
                type="button"
                className="query-help__example"
                onClick={() => setQuery(example.query)}
              >
                <span>{example.label}</span>
                <code>{example.query}</code>
              </button>
            ))}
          </div>

          <div className="query-help__section">
            <h4>الأوامر</h4>
            {catalog.data?.commands.map((command) => (
              <button
                key={command.name}
                type="button"
                className="query-help__item"
                onClick={() => insertAtCursor(` | ${command.name} `)}
                title={command.description}
              >
                <code>{command.syntax}</code>
                <span>{command.description}</span>
              </button>
            ))}
          </div>

          <div className="query-help__section">
            <h4>الحقول ({catalog.data?.fields.length ?? 0})</h4>
            {catalog.data?.fields.map((field) => (
              <button
                key={field.name}
                type="button"
                className="query-help__field"
                onClick={() => insertAtCursor(`${field.name}=`)}
                title={field.description}
              >
                <code>{field.name}</code>
                <span>{KIND_LABELS[field.kind] ?? field.kind}</span>
                {field.aliases.length > 0 && (
                  <em>{field.aliases.slice(0, 3).join(', ')}</em>
                )}
              </button>
            ))}
          </div>
        </aside>
      </div>

      {selectedRow && (
        <RowDetailModal row={selectedRow} onClose={() => setSelectedRow(null)} />
      )}
    </div>
  )
}
