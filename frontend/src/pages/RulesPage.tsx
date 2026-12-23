import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useDeferredValue, useMemo, useState, type FormEvent } from 'react'

import { useAuth } from '../components/AuthProvider'
import { severityClass } from '../components/charts'
import { rulesApi } from '../lib/rulesApi'
import type {
  DetectionRule,
  RuleConditionValue,
  RuleCreatePayload,
  RuleMatch,
  RuleSeverity,
  RuleTestResponse,
} from '../types/rules'

const SEVERITIES: RuleSeverity[] = ['critical', 'high', 'medium', 'low', 'info']

const SEVERITY_LABELS: Record<string, string> = {
  critical: 'حرجة',
  high: 'عالية',
  medium: 'متوسطة',
  low: 'منخفضة',
  info: 'معلوماتية',
}

const SUGGESTED_FIELDS = [
  'event.action',
  'event.outcome',
  'event.category',
  'collector.source_type',
  'rule.id',
  'source.ip',
  'destination.ip',
  'host.hostname',
  'user.name',
  'network.transport',
  'dns.question.name',
  'dns.response_code',
  'http.request.method',
  'http.response.status_code',
  'url.domain',
  'tls.server_name',
  'observer.product',
  'event.dataset',
]

const SUGGESTED_ACTIONS = [
  'authentication_failure',
  'logon_failed',
  'firewall_deny',
  'sqli_attempt',
  'xss_attempt',
  'dns_resolution_failed',
  'dhcp_assignment_failed',
  'vpn_session_failed',
  'file_modified',
  'file_deleted',
]

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function splitList(value: string): string[] {
  return value
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean)
}

function conditionText(rule: DetectionRule): string {
  const entries = Object.entries(rule.match ?? {})
  if (entries.length === 0) return '—'
  return entries.map(([field, values]) => `${field}=${values.join(' | ')}`).join('  •  ')
}

function thresholdText(rule: DetectionRule): string {
  if (rule.threshold <= 1) return 'فوري'
  const window = rule.window_sec ?? 300
  return `${rule.threshold} خلال ${window} ث`
}

function RuleTestResult({ result }: { result: RuleTestResponse }) {
  return (
    <div className="rule-test-result">
      <div className="rule-test-result__summary">
        <span>
          تم فحص <strong>{result.evaluated_count}</strong> حدثاً خلال آخر {result.lookback_hours} ساعة
        </span>
        <span className={`badge ${result.matched_count > 0 ? 'badge--ok' : 'badge--warn'}`}>
          المطابقات: {result.matched_count}
        </span>
        {result.truncated && <span className="muted-cell">تم بلوغ حد العيّنة ({result.limit})</span>}
      </div>
      {result.samples.length > 0 ? (
        <div className="table-scroll">
          <table className="table table--compact">
            <thead>
              <tr>
                <th>event_id</th>
                <th>الوقت</th>
                <th>المصدر</th>
                <th>المضيف</th>
                <th>الفعل</th>
                <th>النتيجة</th>
                <th>الرسالة</th>
              </tr>
            </thead>
            <tbody>
              {result.samples.map((sample) => (
                <tr key={sample.event_id}>
                  <td className="mono-cell">{sample.event_id}</td>
                  <td className="mono-cell">
                    {sample.timestamp ? new Date(sample.timestamp).toLocaleString('ar') : '—'}
                  </td>
                  <td>{sample.source_type ?? '—'}</td>
                  <td className="mono-cell">{sample.hostname ?? '—'}</td>
                  <td className="mono-cell">{sample.event_action ?? '—'}</td>
                  <td>{sample.event_outcome ?? '—'}</td>
                  <td className="title-cell" title={sample.message ?? ''}>
                    {sample.message ?? '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="notice notice--muted" style={{ margin: 0 }}>
          لا توجد أحداث مطابقة في النافذة المحددة. جرّب توسيع فترة الفحص أو مراجعة شروط القاعدة.
        </p>
      )}
    </div>
  )
}

function RuleDetailModal({
  rule,
  canWrite,
  onClose,
  onEdit,
  onReset,
}: {
  rule: DetectionRule
  canWrite: boolean
  onClose: () => void
  onEdit: () => void
  onReset: () => void
}) {
  const [lookbackHours, setLookbackHours] = useState('24')
  const [limit, setLimit] = useState('100')
  const testMutation = useMutation({
    mutationFn: () =>
      rulesApi.test(rule.rule_id, {
        lookback_hours: Number(lookbackHours),
        limit: Number(limit),
      }),
  })

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal rule-modal" onClick={(event) => event.stopPropagation()}>
        <header className="modal__header">
          <div>
            <h3>{rule.title || rule.name}</h3>
            <div className="rule-modal__sub">
              <code>{rule.rule_id}</code>
              <span className={`badge ${rule.is_enabled ? 'badge--ok' : 'badge--warn'}`}>
                {rule.is_enabled ? 'مفعّلة' : 'معطّلة'}
              </span>
              <span className={severityClass(rule.severity)}>
                {SEVERITY_LABELS[rule.severity] ?? rule.severity}
              </span>
            </div>
          </div>
          <button type="button" className="modal__close" onClick={onClose}>✕</button>
        </header>

        <div className="rule-modal__body">
          {rule.description && <p className="rule-modal__description">{rule.description}</p>}

          <dl className="card__stats rule-detail-grid">
            <div><dt>الاسم</dt><dd>{rule.name}</dd></div>
            <div><dt>المستوى</dt><dd>{rule.level}</dd></div>
            <div><dt>نوع القاعدة</dt><dd>{rule.is_builtin ? 'مدمجة' : 'مخصصة'}</dd></div>
            <div><dt>المحرك</dt><dd>{rule.source === 'wazuh' ? 'Wazuh' : 'منصة SIME'}</dd></div>
            <div><dt>العتبة</dt><dd>{thresholdText(rule)}</dd></div>
            <div><dt>نافذة إزالة التكرار</dt><dd>{rule.dedup_window_sec} ث</dd></div>
            <div><dt>عدد التنبيهات</dt><dd>{rule.alert_count}</dd></div>
            <div><dt>معدل الإيجابيات الكاذبة</dt><dd>{rule.fp_rate_percent}%</dd></div>
            <div><dt>آخر تنبيه</dt><dd>{rule.last_alert_at ? new Date(rule.last_alert_at).toLocaleString('ar') : '—'}</dd></div>
          </dl>

          <section className="rule-section">
            <h4>شروط المطابقة</h4>
            {Object.keys(rule.match ?? {}).length > 0 ? (
              <div className="rule-conditions">
                {Object.entries(rule.match).map(([field, values]) => (
                  <div key={field} className="rule-condition">
                    <code>{field}</code>
                    <span>{values.map((value) => String(value)).join(' | ')}</span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="muted-cell">لا توجد شروط محلية (قواعد Wazuh الديناميكية).</p>
            )}
            <p className="muted-cell rule-hint">
              الحقول مترابطة بـ AND؛ تعدد القيم داخل الحقل يعني OR.
            </p>
          </section>

          {(rule.tags.length > 0 || rule.mitre.tactic.length > 0 || rule.mitre.technique.length > 0) && (
            <section className="rule-section">
              <h4>الوسوم وMITRE ATT&amp;CK</h4>
              <div className="chip-row">
                {rule.tags.map((tag) => <span key={`t-${tag}`} className="chip">{tag}</span>)}
                {rule.mitre.tactic.map((tactic) => <span key={`ta-${tactic}`} className="chip">Tactic: {tactic}</span>)}
                {rule.mitre.technique.map((technique) => <span key={`te-${technique}`} className="chip">Technique: {technique}</span>)}
              </div>
            </section>
          )}

          <section className="rule-section">
            <h4>اختبار القاعدة على الأحداث الحديثة</h4>
            <div className="rule-test-controls">
              <label className="form__label" htmlFor="rule-test-lookback">الفترة</label>
              <select
                id="rule-test-lookback"
                className="select"
                value={lookbackHours}
                onChange={(event) => setLookbackHours(event.target.value)}
              >
                <option value="1">آخر ساعة</option>
                <option value="6">آخر 6 ساعات</option>
                <option value="24">آخر 24 ساعة</option>
                <option value="72">آخر 3 أيام</option>
                <option value="168">آخر 7 أيام</option>
              </select>
              <label className="form__label" htmlFor="rule-test-limit">حد العيّنة</label>
              <select
                id="rule-test-limit"
                className="select"
                value={limit}
                onChange={(event) => setLimit(event.target.value)}
              >
                <option value="50">50</option>
                <option value="100">100</option>
                <option value="200">200</option>
                <option value="500">500</option>
              </select>
              <button
                type="button"
                className="button button--secondary"
                disabled={testMutation.isPending}
                onClick={() => testMutation.mutate()}
              >
                {testMutation.isPending ? 'جارٍ الاختبار…' : 'تشغيل الاختبار'}
              </button>
            </div>
            {testMutation.isError && (
              <p className="notice notice--error">{messageOf(testMutation.error)}</p>
            )}
            {testMutation.data && <RuleTestResult result={testMutation.data} />}
          </section>
        </div>

        <footer className="rule-modal__footer">
          {canWrite && (
            <button type="button" className="button button--secondary" onClick={onEdit}>
              تعديل القاعدة
            </button>
          )}
          {canWrite && rule.is_builtin && (
            <button type="button" className="button button--secondary" onClick={onReset}>
              إعادة الضبط للافتراضي
            </button>
          )}
          <button type="button" className="button" onClick={onClose}>إغلاق</button>
        </footer>
      </div>
    </div>
  )
}

interface ConditionRow {
  id: string
  field: string
  values: string
}

interface RuleFormState {
  name: string
  title: string
  description: string
  level: string
  severityOverride: string
  threshold: string
  windowSec: string
  dedupWindowSec: string
  tags: string
  mitreTactics: string
  mitreTechniques: string
  isEnabled: boolean
  conditions: ConditionRow[]
}

let rowSeq = 0
function newRow(field = '', values = ''): ConditionRow {
  rowSeq += 1
  return { id: `rule-row-${rowSeq}`, field, values }
}

function initialForm(rule: DetectionRule | null): RuleFormState {
  if (!rule) {
    return {
      name: '',
      title: '',
      description: '',
      level: '8',
      severityOverride: '',
      threshold: '1',
      windowSec: '300',
      dedupWindowSec: '3600',
      tags: '',
      mitreTactics: '',
      mitreTechniques: '',
      isEnabled: true,
      conditions: [newRow('event.action', '')],
    }
  }
  const conditions = Object.entries(rule.match ?? {}).map(([field, values]) =>
    newRow(field, values.map(String).join(', ')),
  )
  return {
    name: rule.name,
    title: rule.title ?? '',
    description: rule.description ?? '',
    level: String(rule.level),
    severityOverride: rule.severity_override ?? '',
    threshold: String(rule.threshold),
    windowSec: String(rule.window_sec ?? 300),
    dedupWindowSec: String(rule.dedup_window_sec),
    tags: rule.tags.join(', '),
    mitreTactics: rule.mitre.tactic.join(', '),
    mitreTechniques: rule.mitre.technique.join(', '),
    isEnabled: rule.is_enabled,
    conditions: conditions.length ? conditions : [newRow()],
  }
}

function buildMatch(conditions: ConditionRow[]): RuleMatch {
  const match: RuleMatch = {}
  for (const row of conditions) {
    const field = row.field.trim()
    const values = splitList(row.values)
    if (!field && values.length === 0) continue
    if (!field || values.length === 0) {
      throw new Error('كل شرط يحتاج إلى اسم حقل وقيمة واحدة على الأقل')
    }
    const existing = (match[field] ?? []) as RuleConditionValue[]
    for (const value of values) {
      if (!existing.includes(value)) existing.push(value)
    }
    match[field] = existing
  }
  if (Object.keys(match).length === 0) {
    throw new Error('أضف شرط مطابقة واحدًا على الأقل')
  }
  return match
}

function RuleFormModal({
  rule,
  onClose,
  onSubmit,
  onReset,
}: {
  rule: DetectionRule | null
  onClose: () => void
  onSubmit: (payload: RuleCreatePayload) => Promise<void>
  onReset?: () => void
}) {
  const [form, setForm] = useState<RuleFormState>(() => initialForm(rule))
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const previewMutation = useMutation({
    mutationFn: (match: RuleMatch) =>
      rulesApi.preview({ match, lookback_hours: 24, limit: 50 }),
  })

  const update = <K extends keyof RuleFormState,>(key: K, value: RuleFormState[K]) => {
    setForm((current) => ({ ...current, [key]: value }))
  }

  const updateCondition = (id: string, patch: Partial<ConditionRow>) => {
    setForm((current) => ({
      ...current,
      conditions: current.conditions.map((row) => (row.id === id ? { ...row, ...patch } : row)),
    }))
  }

  const addCondition = () => {
    setForm((current) => ({ ...current, conditions: [...current.conditions, newRow()] }))
  }

  const removeCondition = (id: string) => {
    setForm((current) => ({
      ...current,
      conditions:
        current.conditions.length > 1
          ? current.conditions.filter((row) => row.id !== id)
          : [newRow()],
    }))
  }

  const handlePreview = () => {
    setError(null)
    try {
      const match = buildMatch(form.conditions)
      previewMutation.mutate(match)
    } catch (err) {
      setError(messageOf(err))
    }
  }

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault()
    setError(null)
    try {
      const name = form.name.trim()
      if (name.length < 2) throw new Error('اسم القاعدة يجب أن يكون حرفين على الأقل')
      const level = Number(form.level)
      if (!Number.isInteger(level) || level < 1 || level > 15) {
        throw new Error('المستوى يجب أن يكون عددًا صحيحًا بين 1 و15')
      }
      const threshold = Number(form.threshold)
      if (!Number.isInteger(threshold) || threshold < 1 || threshold > 100000) {
        throw new Error('العتبة يجب أن تكون عددًا صحيحًا بين 1 و100000')
      }
      const windowSec = Number(form.windowSec)
      if (!Number.isInteger(windowSec) || windowSec < 1 || windowSec > 86400) {
        throw new Error('نافذة العتبة يجب أن تكون بين 1 و86400 ثانية')
      }
      const dedupWindowSec = Number(form.dedupWindowSec)
      if (!Number.isInteger(dedupWindowSec) || dedupWindowSec < 1 || dedupWindowSec > 604800) {
        throw new Error('نافذة إزالة التكرار يجب أن تكون بين 1 و604800 ثانية')
      }
      const match = buildMatch(form.conditions)
      const payload: RuleCreatePayload = {
        name,
        title: form.title.trim() || null,
        description: form.description.trim() || null,
        level,
        severity_override: form.severityOverride ? (form.severityOverride as RuleSeverity) : null,
        match,
        threshold,
        window_sec: windowSec,
        dedup_window_sec: dedupWindowSec,
        tags: splitList(form.tags),
        mitre_tactics: splitList(form.mitreTactics),
        mitre_techniques: splitList(form.mitreTechniques),
        is_enabled: form.isEnabled,
      }
      setSaving(true)
      await onSubmit(payload)
    } catch (err) {
      setError(messageOf(err))
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal rule-modal" onClick={(event) => event.stopPropagation()}>
        <header className="modal__header">
          <h3>{rule ? `تعديل القاعدة ${rule.rule_id}` : 'إنشاء قاعدة كشف جديدة'}</h3>
          <button type="button" className="modal__close" onClick={onClose}>✕</button>
        </header>

        <form className="rule-form" onSubmit={handleSubmit}>
          {error && <div className="notice notice--error" role="alert">{error}</div>}

          <div className="rule-form__grid">
            <div className="form__field">
              <label className="form__label" htmlFor="rule-name">اسم القاعدة <span className="required">*</span></label>
              <input
                id="rule-name"
                className="input"
                value={form.name}
                onChange={(event) => update('name', event.target.value)}
                placeholder="مثال: Brute Force SSH"
                required
              />
            </div>
            <div className="form__field">
              <label className="form__label" htmlFor="rule-title">العنوان الظاهر في التنبيه</label>
              <input
                id="rule-title"
                className="input"
                value={form.title}
                onChange={(event) => update('title', event.target.value)}
                placeholder="عنوان مختصر للمحلل"
              />
            </div>
            <div className="form__field rule-form__wide">
              <label className="form__label" htmlFor="rule-description">الوصف</label>
              <textarea
                id="rule-description"
                className="input"
                rows={2}
                value={form.description}
                onChange={(event) => update('description', event.target.value)}
                placeholder="ماذا تكشف هذه القاعدة؟"
              />
            </div>
          </div>

          <section className="rule-section">
            <div className="rule-section__head">
              <h4>شروط المطابقة <span className="required">*</span></h4>
              <button type="button" className="button button--secondary button--small" onClick={addCondition}>
                + إضافة شرط
              </button>
            </div>
            <p className="muted-cell rule-hint">
              جميع الحقول مترابطة بمنطق AND. القيم المتعددة في الحقل نفسه تُفصل بفاصلة وتُطابَق بمنطق OR.
            </p>
            <datalist id="rule-field-suggestions">
              {SUGGESTED_FIELDS.map((field) => <option key={field} value={field} />)}
            </datalist>
            <datalist id="rule-action-suggestions">
              {SUGGESTED_ACTIONS.map((action) => <option key={action} value={action} />)}
            </datalist>
            <div className="rule-condition-rows">
              {form.conditions.map((row) => (
                <div key={row.id} className="rule-condition-row">
                  <input
                    className="input"
                    list="rule-field-suggestions"
                    value={row.field}
                    onChange={(event) => updateCondition(row.id, { field: event.target.value })}
                    placeholder="الحقل (مثال: event.action)"
                    aria-label="اسم الحقل"
                  />
                  <input
                    className="input"
                    list={row.field.trim() === 'event.action' ? 'rule-action-suggestions' : undefined}
                    value={row.values}
                    onChange={(event) => updateCondition(row.id, { values: event.target.value })}
                    placeholder="القيمة أو القيم مفصولة بفاصلة"
                    aria-label="القيم"
                  />
                  <button
                    type="button"
                    className="button button--danger button--small"
                    onClick={() => removeCondition(row.id)}
                    title="حذف الشرط"
                    aria-label="حذف الشرط"
                  >
                    ✕
                  </button>
                </div>
              ))}
            </div>
          </section>

          <div className="rule-form__grid">
            <div className="form__field">
              <label className="form__label" htmlFor="rule-level">المستوى (1–15) <span className="required">*</span></label>
              <input
                id="rule-level"
                type="number"
                min={1}
                max={15}
                className="input"
                value={form.level}
                onChange={(event) => update('level', event.target.value)}
              />
            </div>
            <div className="form__field">
              <label className="form__label" htmlFor="rule-severity">الخطورة المخصّصة (اختياري)</label>
              <select
                id="rule-severity"
                className="select"
                value={form.severityOverride}
                onChange={(event) => update('severityOverride', event.target.value)}
              >
                <option value="">اشتقاقها من المستوى</option>
                {SEVERITIES.slice().reverse().map((severity) => (
                  <option key={severity} value={severity}>{SEVERITY_LABELS[severity]}</option>
                ))}
              </select>
            </div>
            <div className="form__field">
              <label className="form__label" htmlFor="rule-threshold">العتبة (عدد التكرار)</label>
              <input
                id="rule-threshold"
                type="number"
                min={1}
                max={100000}
                className="input"
                value={form.threshold}
                onChange={(event) => update('threshold', event.target.value)}
              />
            </div>
            <div className="form__field">
              <label className="form__label" htmlFor="rule-window">نافذة العتبة (ثانية)</label>
              <input
                id="rule-window"
                type="number"
                min={1}
                max={86400}
                className="input"
                value={form.windowSec}
                onChange={(event) => update('windowSec', event.target.value)}
              />
            </div>
            <div className="form__field">
              <label className="form__label" htmlFor="rule-dedup">نافذة إزالة التكرار (ثانية)</label>
              <input
                id="rule-dedup"
                type="number"
                min={1}
                max={604800}
                className="input"
                value={form.dedupWindowSec}
                onChange={(event) => update('dedupWindowSec', event.target.value)}
              />
            </div>
            <div className="form__field">
              <label className="form__label" htmlFor="rule-tags">الوسوم (مفصولة بفاصلة)</label>
              <input
                id="rule-tags"
                className="input"
                value={form.tags}
                onChange={(event) => update('tags', event.target.value)}
                placeholder="ssh, brute-force"
              />
            </div>
            <div className="form__field">
              <label className="form__label" htmlFor="rule-mitre-tactics">MITRE Tactics</label>
              <input
                id="rule-mitre-tactics"
                className="input"
                value={form.mitreTactics}
                onChange={(event) => update('mitreTactics', event.target.value)}
                placeholder="Credential Access"
              />
            </div>
            <div className="form__field">
              <label className="form__label" htmlFor="rule-mitre-techniques">MITRE Techniques</label>
              <input
                id="rule-mitre-techniques"
                className="input"
                value={form.mitreTechniques}
                onChange={(event) => update('mitreTechniques', event.target.value)}
                placeholder="T1110"
              />
            </div>
          </div>

          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={form.isEnabled}
              onChange={(event) => update('isEnabled', event.target.checked)}
            />
            <span>القاعدة مفعّلة وتشارك في إصدار التنبيهات</span>
          </label>

          <section className="rule-section">
            <div className="rule-section__head">
              <h4>اختبار أولي للشروط</h4>
              <button
                type="button"
                className="button button--secondary button--small"
                onClick={handlePreview}
                disabled={previewMutation.isPending}
              >
                {previewMutation.isPending ? 'جارٍ الاختبار…' : 'اختبار على آخر 24 ساعة'}
              </button>
            </div>
            {previewMutation.isError && (
              <p className="notice notice--error">{messageOf(previewMutation.error)}</p>
            )}
            {previewMutation.data && <RuleTestResult result={previewMutation.data} />}
          </section>

          <footer className="rule-modal__footer">
            {rule?.is_builtin && onReset && (
              <button type="button" className="button button--secondary" onClick={onReset}>
                إعادة الضبط للافتراضي
              </button>
            )}
            <button type="submit" className="button button--primary" disabled={saving}>
              {saving ? 'جارٍ الحفظ…' : rule ? 'حفظ التعديلات' : 'إنشاء القاعدة'}
            </button>
            <button type="button" className="button button--secondary" onClick={onClose}>
              إلغاء
            </button>
          </footer>
        </form>
      </div>
    </div>
  )
}

export function RulesPage() {
  const { session } = useAuth()
  const queryClient = useQueryClient()
  const canWrite = Boolean(session?.user.permissions.includes('rules:write'))

  const [page, setPage] = useState(1)
  const pageSize = 20
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('')
  const [statusFilter, setStatusFilter] = useState('all')
  const [originFilter, setOriginFilter] = useState('all')
  const [viewingId, setViewingId] = useState<string | null>(null)
  const [formOpen, setFormOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<DetectionRule | null>(null)
  const [notice, setNotice] = useState<{ kind: 'success' | 'error'; text: string } | null>(null)

  const deferredSearch = useDeferredValue(search)
  const listParams = useMemo(
    () => ({
      search: deferredSearch.trim() || undefined,
      severity: (severity || undefined) as RuleSeverity | undefined,
      enabled: statusFilter === 'all' ? undefined : statusFilter === 'enabled',
      builtin: originFilter === 'all' ? undefined : originFilter === 'builtin',
      page,
      page_size: pageSize,
    }),
    [deferredSearch, severity, statusFilter, originFilter, page],
  )

  const rulesQuery = useQuery({
    queryKey: ['rules', listParams],
    queryFn: () => rulesApi.list(listParams),
    placeholderData: (previous) => previous,
  })

  const viewingQuery = useQuery({
    queryKey: ['rules', 'detail', viewingId],
    queryFn: () => rulesApi.get(viewingId as string),
    enabled: Boolean(viewingId),
  })

  const toggleMutation = useMutation({
    mutationFn: (rule: DetectionRule) =>
      rulesApi.update(rule.rule_id, { is_enabled: !rule.is_enabled }),
    onSuccess: (updated) => {
      setNotice({ kind: 'success', text: `تم ${updated.is_enabled ? 'تفعيل' : 'تعطيل'} القاعدة ${updated.rule_id}.` })
      void queryClient.invalidateQueries({ queryKey: ['rules'] })
    },
    onError: (error) => setNotice({ kind: 'error', text: messageOf(error) }),
  })

  const saveMutation = useMutation({
    mutationFn: async (vars: { ruleId?: string; payload: RuleCreatePayload }) => {
      if (vars.ruleId) return rulesApi.update(vars.ruleId, vars.payload)
      return rulesApi.create(vars.payload)
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (ruleId: string) => rulesApi.remove(ruleId),
    onSuccess: () => {
      setNotice({ kind: 'success', text: 'تم حذف القاعدة.' })
      setViewingId(null)
      void queryClient.invalidateQueries({ queryKey: ['rules'] })
    },
    onError: (error) => setNotice({ kind: 'error', text: messageOf(error) }),
  })

  const resetMutation = useMutation({
    mutationFn: (ruleId: string) => rulesApi.reset(ruleId),
    onSuccess: (updated) => {
      setNotice({ kind: 'success', text: `تمت إعادة ضبط القاعدة ${updated.rule_id} إلى الإعداد الافتراضي.` })
      void queryClient.invalidateQueries({ queryKey: ['rules'] })
    },
    onError: (error) => setNotice({ kind: 'error', text: messageOf(error) }),
  })

  const openCreate = () => {
    setEditingRule(null)
    setFormOpen(true)
  }

  const openEdit = (rule: DetectionRule) => {
    setEditingRule(rule)
    setViewingId(null)
    setFormOpen(true)
  }

  const handleSave = async (payload: RuleCreatePayload) => {
    const saved = await saveMutation.mutateAsync({ ruleId: editingRule?.rule_id, payload })
    setNotice({
      kind: 'success',
      text: editingRule ? `تم تحديث القاعدة ${saved.rule_id}.` : `تم إنشاء القاعدة ${saved.rule_id}.`,
    })
    setFormOpen(false)
    setEditingRule(null)
    void queryClient.invalidateQueries({ queryKey: ['rules'] })
  }

  const handleReset = (rule: DetectionRule) => {
    if (!window.confirm(`إعادة ضبط القاعدة ${rule.rule_id} إلى الإعداد الافتراضي؟`)) return
    resetMutation.mutate(rule.rule_id)
    setFormOpen(false)
    setEditingRule(null)
    setViewingId(null)
  }

  const handleDelete = (rule: DetectionRule) => {
    if (!window.confirm(`حذف القاعدة المخصصة ${rule.rule_id}؟ لا يمكن التراجع.`)) return
    deleteMutation.mutate(rule.rule_id)
  }

  const data = rulesQuery.data
  const stats = data?.stats
  const totalPages = Math.max(1, Math.ceil((data?.total ?? 0) / pageSize))

  return (
    <div className="page rules-page">
      <header className="page__header">
        <div>
          <h2 className="page__title">قواعد الكشف والتنبيه الأولي</h2>
          <p className="page__subtitle">
            إدارة القواعد التي تُقيّم الأحداث الموحّدة وتُصدر التنبيهات الأولية — إنشاء، تعديل، تعطيل، اختبار وقياس الإيجابيات الكاذبة
          </p>
        </div>
        {canWrite && (
          <button type="button" className="button button--primary" onClick={openCreate}>
            + قاعدة كشف جديدة
          </button>
        )}
      </header>

      {notice && (
        <div className={`notice ${notice.kind === 'success' ? 'notice--success' : 'notice--error'}`} role="status">
          <span>{notice.text}</span>
          <button
            type="button"
            className="button button--secondary button--small"
            style={{ marginInlineStart: '12px' }}
            onClick={() => setNotice(null)}
          >
            إخفاء
          </button>
        </div>
      )}

      {rulesQuery.isError && (
        <div className="notice notice--error" role="alert">{messageOf(rulesQuery.error)}</div>
      )}

      <div className="rules-stats">
        <div className="card rules-stat"><span>إجمالي القواعد</span><strong>{stats?.total ?? 0}</strong></div>
        <div className="card rules-stat rules-stat--ok"><span>مفعّلة</span><strong>{stats?.enabled ?? 0}</strong></div>
        <div className="card rules-stat rules-stat--muted"><span>معطّلة</span><strong>{stats?.disabled ?? 0}</strong></div>
        <div className="card rules-stat"><span>قواعد مدمجة</span><strong>{stats?.builtin ?? 0}</strong></div>
        <div className="card rules-stat"><span>قواعد مخصصة</span><strong>{stats?.custom ?? 0}</strong></div>
      </div>

      <section className="card rules-toolbar">
        <input
          className="input input--search"
          value={search}
          onChange={(event) => { setSearch(event.target.value); setPage(1) }}
          placeholder="بحث بالاسم أو المعرّف أو الوصف…"
          aria-label="بحث في القواعد"
        />
        <select
          className="select"
          value={severity}
          onChange={(event) => { setSeverity(event.target.value); setPage(1) }}
          aria-label="تصفية حسب الخطورة"
        >
          <option value="">كل الخطورات</option>
          {SEVERITIES.map((value) => (
            <option key={value} value={value}>{SEVERITY_LABELS[value]}</option>
          ))}
        </select>
        <select
          className="select"
          value={statusFilter}
          onChange={(event) => { setStatusFilter(event.target.value); setPage(1) }}
          aria-label="تصفية حسب الحالة"
        >
          <option value="all">الكل</option>
          <option value="enabled">مفعّلة</option>
          <option value="disabled">معطّلة</option>
        </select>
        <select
          className="select"
          value={originFilter}
          onChange={(event) => { setOriginFilter(event.target.value); setPage(1) }}
          aria-label="تصفية حسب الأصل"
        >
          <option value="all">كل القواعد</option>
          <option value="builtin">مدمجة</option>
          <option value="custom">مخصصة</option>
        </select>
        {(search || severity || statusFilter !== 'all' || originFilter !== 'all') && (
          <button
            type="button"
            className="button button--secondary button--small"
            onClick={() => {
              setSearch('')
              setSeverity('')
              setStatusFilter('all')
              setOriginFilter('all')
              setPage(1)
            }}
          >
            مسح الفلاتر
          </button>
        )}
      </section>

      {rulesQuery.isPending ? (
        <p className="notice notice--muted">جارٍ تحميل قواعد الكشف…</p>
      ) : data && (
        <>
          <div className="table-scroll">
            <table className="table rules-table">
              <colgroup>
                <col style={{ width: '22%' }} />
                <col style={{ width: '9%' }} />
                <col style={{ width: '20%' }} />
                <col style={{ width: '11%' }} />
                <col style={{ width: '9%' }} />
                <col style={{ width: '10%' }} />
                <col style={{ width: '19%' }} />
              </colgroup>
              <thead>
                <tr>
                  <th>القاعدة</th>
                  <th>الخطورة / المستوى</th>
                  <th>شروط المطابقة</th>
                  <th>العتبة والدمج</th>
                  <th>التنبيهات</th>
                  <th>الحالة</th>
                  <th>إجراءات</th>
                </tr>
              </thead>
              <tbody>
                {data.items.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="table__empty">
                      لا توجد قواعد مطابقة للفلاتر الحالية.
                    </td>
                  </tr>
                ) : data.items.map((rule) => (
                  <tr key={rule.rule_id}>
                    <td>
                      <div className="rule-name">{rule.title || rule.name}</div>
                      <div className="rule-sub">
                        <code>{rule.rule_id}</code>
                        {rule.title && rule.title !== rule.name && <span>{rule.name}</span>}
                        <span className={`badge ${rule.is_builtin ? 'badge--info' : 'badge--ok'}`}>
                          {rule.is_builtin ? 'مدمجة' : 'مخصصة'}
                        </span>
                        {rule.source === 'wazuh' && <span className="badge badge--warn">Wazuh</span>}
                      </div>
                      {rule.tags.length > 0 && (
                        <div className="rule-tags">
                          {rule.tags.slice(0, 3).map((tag) => <span key={tag} className="chip chip--small">{tag}</span>)}
                        </div>
                      )}
                    </td>
                    <td>
                      <div className={severityClass(rule.severity)}>
                        {SEVERITY_LABELS[rule.severity] ?? rule.severity}
                      </div>
                      <div className="rule-sub">المستوى {rule.level}</div>
                    </td>
                    <td>
                      <div className="rule-conditions" title={conditionText(rule)}>
                        {Object.entries(rule.match ?? {}).slice(0, 2).map(([field, values]) => (
                          <span key={field} className="rule-condition-pill">
                            <code>{field}</code>
                            <span>{values.map(String).join(' | ')}</span>
                          </span>
                        ))}
                        {Object.keys(rule.match ?? {}).length > 2 && (
                          <span className="muted-cell">+{Object.keys(rule.match).length - 2} حقول</span>
                        )}
                        {Object.keys(rule.match ?? {}).length === 0 && <span className="muted-cell">—</span>}
                      </div>
                    </td>
                    <td>
                      <div>{thresholdText(rule)}</div>
                      <div className="rule-sub">دمج {rule.dedup_window_sec} ث</div>
                    </td>
                    <td>
                      <div className="rule-alert-count">{rule.alert_count}</div>
                      <div className="rule-sub">FP {rule.fp_rate_percent}%</div>
                    </td>
                    <td>
                      <button
                        type="button"
                        className={`rule-switch ${rule.is_enabled ? 'rule-switch--on' : ''}`}
                        role="switch"
                        aria-checked={rule.is_enabled}
                        aria-label={`${rule.is_enabled ? 'تعطيل' : 'تفعيل'} القاعدة ${rule.rule_id}`}
                        disabled={!canWrite || toggleMutation.isPending}
                        onClick={() => toggleMutation.mutate(rule)}
                        title={canWrite ? (rule.is_enabled ? 'تعطيل القاعدة' : 'تفعيل القاعدة') : 'لا تملك صلاحية التعديل'}
                      >
                        <span className="rule-switch__thumb" />
                        <span className="rule-switch__label">{rule.is_enabled ? 'مفعّلة' : 'معطّلة'}</span>
                      </button>
                    </td>
                    <td>
                      <div className="rules-actions">
                        <button
                          type="button"
                          className="button button--secondary button--small"
                          onClick={() => setViewingId(rule.rule_id)}
                        >
                          عرض/اختبار
                        </button>
                        {canWrite && (
                          <button
                            type="button"
                            className="button button--secondary button--small"
                            onClick={() => openEdit(rule)}
                          >
                            تعديل
                          </button>
                        )}
                        {canWrite && !rule.is_builtin && rule.source !== 'wazuh' && (
                          <button
                            type="button"
                            className="button button--danger button--small"
                            onClick={() => handleDelete(rule)}
                            disabled={deleteMutation.isPending}
                          >
                            حذف
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {totalPages > 1 && (
            <div className="pagination">
              <button
                type="button"
                className="button button--secondary button--small"
                disabled={page <= 1}
                onClick={() => setPage((current) => Math.max(1, current - 1))}
              >
                السابق
              </button>
              <span className="muted-cell">صفحة {page} من {totalPages} — الإجمالي {data.total}</span>
              <button
                type="button"
                className="button button--secondary button--small"
                disabled={page >= totalPages}
                onClick={() => setPage((current) => current + 1)}
              >
                التالي
              </button>
            </div>
          )}
        </>
      )}

      {formOpen && (
        <RuleFormModal
          rule={editingRule}
          onClose={() => { setFormOpen(false); setEditingRule(null) }}
          onSubmit={handleSave}
          onReset={editingRule ? () => handleReset(editingRule) : undefined}
        />
      )}

      {viewingId && (
        viewingQuery.isPending ? (
          <div className="modal-overlay" onClick={() => setViewingId(null)}>
            <div className="modal rule-modal" onClick={(event) => event.stopPropagation()}>
              <p className="notice notice--muted">جارٍ تحميل تفاصيل القاعدة…</p>
            </div>
          </div>
        ) : viewingQuery.isError ? (
          <div className="modal-overlay" onClick={() => setViewingId(null)}>
            <div className="modal rule-modal" onClick={(event) => event.stopPropagation()}>
              <p className="notice notice--error">{messageOf(viewingQuery.error)}</p>
              <button type="button" className="button" onClick={() => setViewingId(null)}>إغلاق</button>
            </div>
          </div>
        ) : viewingQuery.data && (
          <RuleDetailModal
            rule={viewingQuery.data}
            canWrite={canWrite}
            onClose={() => setViewingId(null)}
            onEdit={() => {
              if (viewingQuery.data) openEdit(viewingQuery.data)
            }}
            onReset={() => {
              if (viewingQuery.data) handleReset(viewingQuery.data)
            }}
          />
        )
      )}
    </div>
  )
}
