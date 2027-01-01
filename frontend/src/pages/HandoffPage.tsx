import { useMutation, useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { handoffApi, type ReplayDeliveryResponse } from '../lib/handoffApi'

type HandoffIconName =
  | 'bundle'
  | 'globe'
  | 'replay'
  | 'schema'
  | 'alert'
  | 'layers'
  | 'fingerprint'
  | 'server'
  | 'radar'
  | 'bolt'
  | 'database'
  | 'copy'
  | 'check'
  | 'download'
  | 'shield'
  | 'target'
  | 'activity'

const HANDOFF_ICONS: Record<HandoffIconName, string> = {
  bundle: 'M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z M3.3 7 12 12l8.7-5 M12 22V12',
  globe: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z M2 12h20 M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z',
  replay: 'M3 12a9 9 0 1 0 3-6.7L3 8 M3 3v5h5 M12 7v5l3 2',
  schema: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z M14 2v6h6 M8 13h8 M8 17h5',
  alert: 'M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z M12 9v4 M12 17h.01',
  layers: 'M12 2 2 7l10 5 10-5-10-5z M2 17l10 5 10-5 M2 12l10 5 10-5',
  fingerprint: 'M12 11a4 4 0 0 0-4 4v2 M16 11v4a7 7 0 0 1-1 3.6 M12 3a9 9 0 0 0-9 9v1 M21 12a9 9 0 0 0-9-9 M5 16a10 10 0 0 1-.5-3 M12 7a5 5 0 0 1 5 5',
  server: 'M4 4h16v6H4z M4 14h16v6H4z M8 7h.01 M8 17h.01',
  radar: 'M12 2a10 10 0 1 0 10 10 M12 6a6 6 0 1 0 6 6 M12 12l6-6 M12 12h.01',
  bolt: 'M13 2 3 14h7l-1 8 10-12h-7l1-8z',
  database: 'M4 6c0-1.66 3.58-3 8-3s8 1.34 8 3-3.58 3-8 3-8-1.34-8-3z M4 6v6c0 1.66 3.58 3 8 3s8-1.34 8-3V6 M4 12v6c0 1.66 3.58 3 8 3s8-1.34 8-3v-6',
  copy: 'M9 9h11v11H9z M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1',
  check: 'M20 6 9 17l-5-5',
  download: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4 M7 10l5 5 5-5 M12 15V3',
  shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z',
  target: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z M12 6a6 6 0 1 0 0 12 6 6 0 0 0 0-12z M12 10a2 2 0 1 0 0 4 2 2 0 0 0 0-4z',
  activity: 'M22 12h-4l-3 9L9 3l-3 9H2',
}

function HandoffIcon({ name, size = 16 }: { name: HandoffIconName; size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.9"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {HANDOFF_ICONS[name].split(' M').map((segment, index) => (
        <path key={index} d={index === 0 ? segment : `M${segment}`} />
      ))}
    </svg>
  )
}

/** تلوين نحوي آمن لـ JSON بدون innerHTML. */
function renderHighlightedJson(value: unknown): ReactNode[] {
  const json = JSON.stringify(value, null, 2)
  const tokenRegex = /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g
  const parts: ReactNode[] = []
  let lastIndex = 0
  let match: RegExpExecArray | null
  let key = 0

  while ((match = tokenRegex.exec(json)) !== null) {
    if (match.index > lastIndex) {
      parts.push(
        <span key={`p-${key++}`} className="json-punct">
          {json.slice(lastIndex, match.index)}
        </span>
      )
    }
    const token = match[0]
    let cls = 'json-num'
    if (token.startsWith('"')) {
      cls = match[2] ? 'json-key' : 'json-str'
    } else if (token === 'true' || token === 'false' || token === 'null') {
      cls = 'json-bool'
    }
    parts.push(
      <span key={`t-${key++}`} className={cls}>
        {token}
      </span>
    )
    lastIndex = tokenRegex.lastIndex
  }
  if (lastIndex < json.length) {
    parts.push(
      <span key={`p-${key}`} className="json-punct">
        {json.slice(lastIndex)}
      </span>
    )
  }
  return parts
}

/** يحرّك رقم الإحصائية تصاعدياً دون فرض حركة على من يفضّل تقليلها. */
function useAnimatedCount(target: number, duration = 700): number {
  const [display, setDisplay] = useState(0)
  const displayRef = useRef(0)

  useEffect(() => {
    if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
      displayRef.current = target
      setDisplay(target)
      return
    }

    const from = displayRef.current
    if (from === target) {
      setDisplay(target)
      return
    }

    const startedAt = performance.now()
    let frame = 0
    const step = (now: number) => {
      const progress = Math.min(1, (now - startedAt) / duration)
      const eased = 1 - Math.pow(1 - progress, 3)
      const next = Math.round(from + (target - from) * eased)
      displayRef.current = next
      setDisplay(next)
      if (progress < 1) {
        frame = window.requestAnimationFrame(step)
      }
    }
    frame = window.requestAnimationFrame(step)
    return () => window.cancelAnimationFrame(frame)
  }, [target, duration])

  return display
}

export function HandoffPage() {
  const subscriptions = useQuery({
    queryKey: ['handoff-subscriptions'],
    queryFn: () => handoffApi.listSubscriptions(true),
    refetchInterval: 15_000,
  })

  const [activeTab, setActiveTab] = useState<'overview' | 'bundle' | 'subscriptions' | 'replay' | 'contract'>('bundle')
  const [testResult, setTestResult] = useState<{ status: 'idle' | 'loading' | 'success' | 'error'; message: string }>({
    status: 'idle',
    message: '',
  })

  const [previewFormat, setPreviewFormat] = useState<'full' | 'p2' | 'p3'>('full')
  const [testingKey, setTestingKey] = useState<string | null>(null)
  const [payloadCopied, setPayloadCopied] = useState(false)

  // Replay Form State
  const [replayConsumer, setReplayConsumer] = useState('project_2')
  const [replayResource, setReplayResource] = useState<'events' | 'alerts' | 'raw_events'>('events')
  const [replayHours, setReplayHours] = useState(1)
  const [replayFormat, setReplayFormat] = useState('full')
  const [replayDeliver, setReplayDeliver] = useState(false)
  const [replayResult, setReplayResult] = useState<ReplayDeliveryResponse | null>(null)
  const [replayError, setReplayError] = useState<string | null>(null)

  const replayMutation = useMutation({
    mutationFn: async (deliver: boolean) => {
      const timeTo = new Date()
      const timeFrom = new Date(timeTo.getTime() - replayHours * 3600 * 1000)
      return handoffApi.deliverReplay({
        consumer: replayConsumer,
        resource: replayResource,
        time_from: timeFrom.toISOString(),
        time_to: timeTo.toISOString(),
        format: replayFormat,
        limit: 100,
        create_backup: true,
        deliver,
      })
    },
    onSuccess: (data) => {
      setReplayError(null)
      setReplayResult(data)
    },
    onError: (err: Error) => {
      setReplayResult(null)
      setReplayError(`تعذّر تنفيذ العملية: ${err.message}`)
    },
  })

  const subs = (subscriptions.data ?? []).filter((s) => !s.name.startsWith('acceptance-'))
  const project1Events = subs.find((s) => s.consumer === 'project_1' && s.resource === 'events')
  const project1Alerts = subs.find((s) => s.consumer === 'project_1' && s.resource === 'alerts')
  const project2Events = subs.find((s) => s.consumer === 'project_2' && s.resource === 'events')
  const project2Alerts = subs.find((s) => s.consumer === 'project_2' && s.resource === 'alerts')
  const project3Events = subs.find((s) => s.consumer === 'project_3' && s.resource === 'events')
  const project3Alerts = subs.find((s) => s.consumer === 'project_3' && s.resource === 'alerts')
  const project3Raw = subs.find((s) => s.consumer === 'project_3' && s.resource === 'raw_events')
  const externalTargets = [project2Events, project2Alerts, project3Events, project3Alerts, project3Raw]
  const activeTargets = externalTargets.filter((sub) => Boolean(sub?.is_active)).length
  const verifiedTargets = externalTargets.filter((sub) => Boolean(sub?.last_delivery_at)).length

  const project1SubCount = subs.filter((sub) => sub.consumer === 'project_1').length
  const project2SubCount = subs.filter((sub) => sub.consumer === 'project_2').length
  const project3SubCount = subs.filter((sub) => sub.consumer === 'project_3').length
  const project2Ready = Boolean(project2Events?.is_active || project2Alerts?.is_active)
  const project2Verified = Boolean(project2Events?.last_delivery_at || project2Alerts?.last_delivery_at)
  const project3Ready = Boolean(project3Events?.is_active || project3Alerts?.is_active || project3Raw?.is_active)
  const project3Verified = Boolean(
    project3Events?.last_delivery_at || project3Alerts?.last_delivery_at || project3Raw?.last_delivery_at
  )
  const activeCoverage = externalTargets.length ? Math.round((activeTargets / externalTargets.length) * 100) : 0
  const verifiedCoverage = externalTargets.length ? Math.round((verifiedTargets / externalTargets.length) * 100) : 0

  const animatedActiveTargets = useAnimatedCount(activeTargets)
  const animatedVerifiedTargets = useAnimatedCount(verifiedTargets)
  const animatedProject2Subs = useAnimatedCount(project2SubCount)
  const animatedProject3Subs = useAnimatedCount(project3SubCount)

  const handleTestRelay = async (
    consumer: string,
    resource: 'events' | 'alerts' | 'raw_events',
    bundleType: string
  ) => {
    setTestingKey(`${consumer}:${resource}`)
    setTestResult({
      status: 'loading',
      message: `جارٍ فحص اتصال TCP حقيقي بمستقبل (${bundleType}) للمستهلك (${consumer})…`,
    })
    try {
      const timeTo = new Date()
      const timeFrom = new Date(timeTo.getTime() - 60 * 60 * 1000)
      const data = await handoffApi.deliverReplay({
        consumer,
        resource,
        time_from: timeFrom.toISOString(),
        time_to: timeTo.toISOString(),
        format: 'full',
        limit: 5,
        create_backup: false,
        deliver: false,
      })
      const reachable = data.targets.filter((target) => target.status === 'connected_only')
      const unreachable = data.targets.filter((target) => target.status === 'unreachable')
      const unconfigured = data.targets.filter((target) => target.status === 'not_configured')
      if (reachable.length > 0) {
        setTestResult({
          status: 'success',
          message: `اتصال TCP مؤكد فعلياً بـ ${reachable.length} مستقبل. لم يُرسل أي سجل في وضع الفحص (${data.total} سجلاً متاحاً).`,
        })
      } else if (unconfigured.length > 0) {
        setTestResult({
          status: 'error',
          message: `لا يوجد عنوان مستقبل مضبوط للمستهلك ${consumer}/${resource}. الاسترجاع المحلي فقط (${data.total} سجلاً) ولم يحدث أي اتصال.`,
        })
      } else {
        setTestResult({
          status: 'error',
          message: `تعذّر الاتصال بالمستقبل (${unreachable.length} هدف). ${unreachable[0]?.error ?? 'راجع إعدادات الاشتراك'} — لم يُرسل شيء.`,
        })
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      setTestResult({ status: 'error', message: `تعذر التحقق من المسار: ${message}` })
    } finally {
      setTestingKey(null)
    }
  }

  const handleCopyPayload = async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(previewPayload, null, 2))
      setPayloadCopied(true)
      window.setTimeout(() => setPayloadCopied(false), 1800)
    } catch {
      setPayloadCopied(false)
    }
  }

  const handleDownloadPayload = () => {
    const content = JSON.stringify(previewPayload, null, 2)
    const blob = new Blob([content], { type: 'application/json;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `sime-handoff-sample-${previewFormat}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  const deliverySummary = (data: ReplayDeliveryResponse): string => {
    if (data.honest_status === 'delivered') {
      return `تم الترحيل الفعلي: ${data.delivered_count} سجلاً استلمها ${data.targets.filter((t) => t.status === 'delivered').length} مستقبل. النسخة الاحتياطية: ${data.backup_path ?? '—'}`
    }
    if (data.honest_status === 'connected_only') {
      return `تم فحص الاتصال فقط: ${data.connected_targets} مستقبل متاح، ولم يُرسل أي سجل. النسخة الاحتياطية: ${data.backup_path ?? '—'}`
    }
    if (data.honest_status === 'backup_only') {
      return `تم إنشاء نسخة احتياطية محلية فقط (${data.items.length} سجلاً) في: ${data.backup_path ?? '—'} — لم يتم أي اتصال أو ترحيل لأن المنصات غير مهيأة/غير متصلة.`
    }
    return 'لم يتم أي ترحيل ولا يوجد اتصال مؤكد. راجع اشتراكات المشاريع في تبويب «حالة الربط».'
  }

  const nowIso = new Date().toISOString()
  const previewPayload =
    previewFormat === 'p2'
      ? {
          schema: 'sime-export.v1',
          export_format: 'p2_threat_hunting',
          event_id: '01934c7a-8b01-7000-8451-998811223344',
          '@timestamp': nowIso,
          event: { category: ['authentication'], type: ['start'], outcome: 'failure', severity: 12 },
          host: { name: 'WIN-DESKTOP', ip: '192.168.200.122' },
          network: { direction: 'inbound', protocol: 'smb', transport: 'tcp' },
          source: { ip: '192.168.200.45', port: 49221 },
          destination: { ip: '192.168.200.122', port: 445 },
          process: { name: 'cmd.exe', command_line: 'cmd.exe /c whoami', pid: 4412 },
          rule: { id: 'MultipleFailedLogins', name: 'محاولات دخول فاشلة متكررة', tags: ['brute_force'] },
          mitre: {
            tactics: ['Credential Access'],
            techniques: [{ id: 'T1110', name: 'Brute Force', subtechnique: 'T1110.001' }],
          },
          threat_indicators: [{ type: 'ipv4-addr', value: '192.168.200.45' }],
          message: 'محاولات دخول فاشلة متكررة على حساب admin_test',
        }
      : previewFormat === 'p3'
        ? {
            schema: 'sime-export.v1',
            export_format: 'p3_forensics',
            event_id: '01934c7a-8b01-7000-8451-998811223344',
            '@timestamp': nowIso,
            ingested_at: nowIso,
            event: { category: ['process'], type: ['start'], action: 'process_started', outcome: 'success' },
            host: { name: 'WIN-DESKTOP', ip: '192.168.200.122', os: { name: 'Windows', version: '11' } },
            user: { name: 'admin_test', domain: 'CORP' },
            process: {
              name: 'powershell.exe',
              pid: 7712,
              ppid: 4412,
              command_line: 'powershell -enc SQBFAFgA...',
              hash: { sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' },
            },
            file: {
              name: 'invoice.pdf.exe',
              path: 'C:\\Users\\Public\\invoice.pdf.exe',
              hash: { sha256: '5d41402abc4b2a76b9719d911017c592...' },
              mtime: nowIso,
            },
            registry: { key: 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', hive: 'HKLM' },
            dns: {
              question: { name: 'update.example.net', type: 'A' },
              answers: [] as Array<Record<string, unknown>>,
            },
            http: { request: { method: 'POST', url: 'http://update.example.net/gate.php' } },
            rule: { id: 'SuspiciousPowerShell', name: 'PowerShell مشبوه', tags: ['execution'] },
            _forensic_timeline: { event_time: nowIso, ingest_time: nowIso, latency_seconds: 1.24 },
            message: 'تنفيذ PowerShell مشفّر من مجلد عام',
          }
        : {
            handoff_id: '01934c7a-8b11-7392-a12b-658b92019a2e',
            delivery_timestamp: nowIso,
            consumer: 'project_2',
            alert: {
              alert_id: 'alt-9042-bruteforce',
              title: 'محاولات دخول فاشلة متكررة',
              severity: 'critical',
              risk_score: 92,
              rule_id: 'MultipleFailedLogins',
              mitre_technique: 'T1110.001',
            },
            event: {
              '@timestamp': nowIso,
              event_id: '01934c7a-8b01-7000-8451-998811223344',
              event: { code: '4625', category: 'authentication', outcome: 'failure' },
              source: { ip: '192.168.200.45' },
              host: { ip: '192.168.200.122', name: 'WIN-DESKTOP' },
              user: { name: 'admin_test' },
            },
            raw_ref: {
              raw_index: 'soc-raw-2026.11.30',
              raw_id: 'raw-8923-b5a7',
              sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
            },
          }

  return (
    <div className="page handoff-page">
      <header className="page__header">
        <div>
          <div className="badge-kicker">المخرج الأهم للمشروع — المطلب 21</div>
          <h2 className="page__title">ترحيل وتسليم الأحداث والتنبيهات والسجلات إلى المشاريع 1 و2 و3</h2>
          <p className="page__subtitle">
            لكل مشروع اشتراكات مستقلة: أحداث موحّدة، تنبيهات أولية، وسجلات خام للمشروع 3 — بمؤشر مستقل لكل مسار.
          </p>
        </div>
        <div className="dashboard__controls">
          <span className={`live-badge ${verifiedTargets > 0 ? 'live-badge--on' : 'live-badge--off'}`}>
            <i className="live-badge__dot" />
            {verifiedTargets > 0
              ? `${verifiedTargets} مسار استلم دفعة مؤكدة`
              : activeTargets > 0
                ? `${activeTargets} اشتراك مهيأ — لا تسليم مؤكد بعد`
                : 'لا يوجد اشتراك مهيأ للمنصتين 2 و3'}
          </span>
        </div>
      </header>

      {/* شريط المعمارية الثلاثية للمشاريع — مسار ترحيل حيّ */}
      <section className="card handoff-ecosystem-card">
        <div className="ecosystem-header">
          <div className="ecosystem-header__row">
            <h3>بيئة مركز العمليات الأمنية المتكاملة (Modular SOC Ecosystem)</h3>
            <span className={`relay-live ${verifiedTargets > 0 ? 'relay-live--on' : 'relay-live--idle'}`}>
              <i className="relay-live__dot" aria-hidden="true" />
              {verifiedTargets > 0 ? 'قناة ترحيل نشطة' : 'بانتظار أول ترحيل مؤكد'}
            </span>
          </div>
          <p>
            المشروع الحالي هو <strong>مصدر الحقيقة الأولي (Primary Source of Truth)</strong>. لا يتخذ قرارات استجابة ولا يحلل بالذكاء الاصطناعي،
            بل يُسلّم الحدث الموحد مع التنبيه الأولي آلياً للمشروعين 2 و 3 عبر عقود ثابتة.
          </p>
        </div>

        <div className="relay-flow">
          {/* المصدر: المشروع 1 */}
          <div className="relay-source">
            <span className="relay-source__halo" aria-hidden="true" />
            <div className="relay-source__core">
              <span className="relay-source__icon" aria-hidden="true">◈</span>
              <span className="relay-source__project">PROJECT 1</span>
              <strong>مصدر الحقيقة الأولي</strong>
              <span className="relay-source__hint">جمع · تطبيع ECS · تنبيه أولي بالقواعد</span>
            </div>
            <div className="relay-source__tags">
              <span className="relay-tag relay-tag--on">{project1SubCount} اشتراك داخلي</span>
              <span className="relay-tag">events + alerts</span>
            </div>
          </div>

          {/* ناقل الترحيل الموقّع */}
          <div className="relay-bus" aria-hidden="true">
            <svg viewBox="0 0 240 200" className="relay-bus__svg" role="presentation" focusable="false">
              <defs>
                <linearGradient id="relayP2Gradient" x1="1" y1="0" x2="0" y2="0">
                  <stop offset="0%" stopColor="var(--accent)" />
                  <stop offset="100%" stopColor="var(--high)" />
                </linearGradient>
                <linearGradient id="relayP3Gradient" x1="1" y1="0" x2="0" y2="0">
                  <stop offset="0%" stopColor="var(--accent)" />
                  <stop offset="100%" stopColor="var(--neon)" />
                </linearGradient>
              </defs>
              <path
                className="relay-bus__track relay-bus__track--p2"
                d="M238 100 C 178 100, 172 46, 2 46"
                stroke="url(#relayP2Gradient)"
              />
              <path
                className="relay-bus__track relay-bus__track--p3"
                d="M238 100 C 178 100, 172 154, 2 154"
                stroke="url(#relayP3Gradient)"
              />
              <circle className="relay-bus__packet relay-bus__packet--p2" r="4.5">
                <animateMotion dur="2.8s" repeatCount="indefinite" path="M238 100 C 178 100, 172 46, 2 46" />
              </circle>
              <circle className="relay-bus__packet relay-bus__packet--p3" r="4.5">
                <animateMotion dur="3.4s" repeatCount="indefinite" path="M238 100 C 178 100, 172 154, 2 154" />
              </circle>
              <text x="120" y="192" textAnchor="middle" className="relay-bus__label">
                HMAC-SHA256 · AT-LEAST-ONCE
              </text>
            </svg>
            <span className="relay-bus__mobile" />
          </div>

          {/* المستقبلان: المشروعان 2 و3 */}
          <div className="relay-targets">
            <article
              className={`relay-target relay-target--p2 ${
                project2Verified ? 'relay-target--live' : project2Ready ? 'relay-target--ready' : 'relay-target--idle'
              }`}
            >
              <div className="relay-target__head">
                <span className="relay-target__icon" aria-hidden="true">◆</span>
                <div>
                  <span className="relay-target__project">PROJECT 2</span>
                  <h4>كشف التهديدات والاستخبارات السيبرانية</h4>
                </div>
                <span className="relay-target__status">
                  {project2Verified ? 'متصل ومؤكد' : project2Ready ? 'مهيأ' : 'بانتظار التهيئة'}
                </span>
              </div>
              <div className="relay-target__meter">
                <span style={{ width: `${project2Verified ? 100 : project2Ready ? 55 : 12}%` }} />
              </div>
              <div className="relay-target__meta">
                <span><b>{project2SubCount}</b> اشتراك</span>
                <span><b>{project2Verified ? 'مؤكد' : '—'}</b> آخر تسليم</span>
              </div>
              <div className="relay-target__chips">
                <span className="relay-chip">events</span>
                <span className="relay-chip">alerts</span>
                <span className="relay-chip relay-chip--format">{project2Events?.format ?? 'p2'}</span>
              </div>
            </article>

            <article
              className={`relay-target relay-target--p3 ${
                project3Verified ? 'relay-target--live' : project3Ready ? 'relay-target--ready' : 'relay-target--idle'
              }`}
            >
              <div className="relay-target__head">
                <span className="relay-target__icon" aria-hidden="true">⚡</span>
                <div>
                  <span className="relay-target__project">PROJECT 3</span>
                  <h4>الاستجابة للحوادث والتحليل الجنائي</h4>
                </div>
                <span className="relay-target__status">
                  {project3Verified ? 'متصل ومؤكد' : project3Ready ? 'مهيأ' : 'بانتظار التهيئة'}
                </span>
              </div>
              <div className="relay-target__meter">
                <span style={{ width: `${project3Verified ? 100 : project3Ready ? 55 : 12}%` }} />
              </div>
              <div className="relay-target__meta">
                <span><b>{project3SubCount}</b> اشتراك</span>
                <span><b>{project3Verified ? 'مؤكد' : '—'}</b> آخر تسليم</span>
              </div>
              <div className="relay-target__chips">
                <span className="relay-chip">events</span>
                <span className="relay-chip">alerts</span>
                <span className="relay-chip">raw_events</span>
                <span className="relay-chip relay-chip--format">{project3Events?.format ?? 'p3'}</span>
              </div>
            </article>
          </div>
        </div>

        <div className="relay-metrics">
          <div className="relay-metric">
            <span className="relay-metric__label">اشتراكات خارجية مهيأة</span>
            <span className="relay-metric__value">{animatedActiveTargets}</span>
            <span className="relay-metric__bar"><i style={{ width: `${activeCoverage}%` }} /></span>
          </div>
          <div className="relay-metric">
            <span className="relay-metric__label">مسارات تسليم مؤكدة</span>
            <span className="relay-metric__value">{animatedVerifiedTargets}</span>
            <span className="relay-metric__bar"><i style={{ width: `${verifiedCoverage}%` }} /></span>
          </div>
          <div className="relay-metric">
            <span className="relay-metric__label">اشتراكات Project 2</span>
            <span className="relay-metric__value">{animatedProject2Subs}</span>
          </div>
          <div className="relay-metric">
            <span className="relay-metric__label">اشتراكات Project 3</span>
            <span className="relay-metric__value">{animatedProject3Subs}</span>
          </div>
        </div>

        <div className="relay-ticker">
          <span className="relay-ticker__label">
            <HandoffIcon name="activity" size={14} />
            آخر حالة مسجّلة للمسارات
          </span>
          <div className="relay-ticker__items">
            {externalTargets.map((sub, index) =>
              sub ? (
                <span
                  key={`${sub.consumer}-${sub.resource}-${index}`}
                  className={`hf-status-pill ${
                    sub.last_delivery_at ? 'is-ok' : sub.is_active ? 'is-ready' : 'is-idle'
                  }`}
                >
                  <i className="hf-status-pill__dot" aria-hidden="true" />
                  <code dir="ltr">{sub.consumer.replace('project_', 'P')}/{sub.resource}</code>
                  <span className="hf-status-pill__sep">•</span>
                  <strong>
                    {sub.last_status === 'delivered'
                      ? 'تم التسليم'
                      : sub.last_status ?? (sub.is_active ? 'جاهز' : 'خامل')}
                  </strong>
                </span>
              ) : null
            )}
            {externalTargets.every((sub) => !sub) && (
              <span className="hf-status-pill is-idle">
                <i className="hf-status-pill__dot" aria-hidden="true" />
                لا توجد اشتراكات مسجّلة للمشروعين 2 و3
              </span>
            )}
          </div>
        </div>
      </section>

      {/* تبويبات الترحيل */}
      <div className="hf-tabs" role="tablist" aria-label="أقسام الترحيل والتسليم">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'bundle'}
          className={`hf-tab ${activeTab === 'bundle' ? 'hf-tab--active' : ''}`}
          onClick={() => setActiveTab('bundle')}
        >
          <HandoffIcon name="bundle" size={16} />
          <span>حزمة التنبيه والسجل</span>
          <small>Live Bundle</small>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'overview'}
          className={`hf-tab ${activeTab === 'overview' ? 'hf-tab--active' : ''}`}
          onClick={() => setActiveTab('overview')}
        >
          <HandoffIcon name="globe" size={16} />
          <span>حالة الربط والمنصات</span>
          <small>Endpoints</small>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'replay'}
          className={`hf-tab ${activeTab === 'replay' ? 'hf-tab--active' : ''}`}
          onClick={() => setActiveTab('replay')}
        >
          <HandoffIcon name="replay" size={16} />
          <span>إعادة الترحيل التاريخي</span>
          <small>Replay</small>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'contract'}
          className={`hf-tab ${activeTab === 'contract' ? 'hf-tab--active' : ''}`}
          onClick={() => setActiveTab('contract')}
        >
          <HandoffIcon name="schema" size={16} />
          <span>مواصفات العقد</span>
          <small>JSON Schema</small>
        </button>
      </div>

      {/* Tab 1: Live Alert + Event Bundle */}
      {activeTab === 'bundle' && (
        <div className="handoff-content handoff-panel">
          {/* مخطط الحزمة الثلاثية المترابطة */}
          <section className="hf-blueprint" aria-label="مكونات حزمة التسليم">
            <div className="hf-blueprint__head">
              <div>
                <h3>ما يُسلَّم بالضبط للمشروعين 2 و 3</h3>
                <p>لا يُرسل التنبيه ولا السجل بمفرده — بل تُسلّم <strong>حزمة ثلاثية موقّعة ومترابطة</strong> لضمان سلامة الدليل.</p>
              </div>
              <span className="hf-hmac-badge" dir="ltr">
                <HandoffIcon name="shield" size={13} />
                HMAC-SHA256 Signed
              </span>
            </div>
            <div className="hf-blueprint__steps">
              <div className="hf-step hf-step--alert">
                <span className="hf-step__icon"><HandoffIcon name="alert" size={18} /></span>
                <div className="hf-step__body">
                  <span className="hf-step__num">01</span>
                  <strong>التنبيه الأولي</strong>
                  <small>ناتج محرّك القواعد + درجة المخاطرة + MITRE</small>
                </div>
              </div>
              <span className="hf-step__arrow" aria-hidden="true">←</span>
              <div className="hf-step hf-step--ecs">
                <span className="hf-step__icon"><HandoffIcon name="layers" size={18} /></span>
                <div className="hf-step__body">
                  <span className="hf-step__num">02</span>
                  <strong>الحدث الموحّد ECS</strong>
                  <small>سجل مطبّع جاهز لكل المنصات المستقبلة</small>
                </div>
              </div>
              <span className="hf-step__arrow" aria-hidden="true">←</span>
              <div className="hf-step hf-step--raw">
                <span className="hf-step__icon"><HandoffIcon name="fingerprint" size={18} /></span>
                <div className="hf-step__body">
                  <span className="hf-step__num">03</span>
                  <strong>مرجع السجل الخام + SHA-256</strong>
                  <small>بصمة تحقق رقمية لضمان عدم العبث</small>
                </div>
              </div>
            </div>
          </section>

          <div className="hf-bundle-grid">
            {/* بطاقة الحزمة التفاعلية */}
            <div className="card hf-panel">
              <div className="hf-panel__head">
                <div className="hf-panel__title">
                  <span className="hf-live-dot" aria-hidden="true" />
                  <div>
                    <h4>حزمة التنبيه الجاهزة للتصدير</h4>
                    <small>معاينة هيكل الحزمة واختبار مسارات الربط الحيّة</small>
                  </div>
                </div>
                <div className="hf-badges">
                  <span className="hf-pill hf-pill--critical">Critical</span>
                  <span className="hf-pill hf-pill--sample">عينة توضيحية</span>
                </div>
              </div>

              <div className="hf-detail-list">
                <div className="hf-detail-row">
                  <span className="hf-detail-label"><HandoffIcon name="target" size={14} /> معرّف التنبيه</span>
                  <code className="hf-detail-val" dir="ltr">alt-9042-bruteforce</code>
                </div>
                <div className="hf-detail-row">
                  <span className="hf-detail-label"><HandoffIcon name="alert" size={14} /> القاعدة المحفّزة</span>
                  <span className="hf-detail-val">MultipleFailedLogins <em className="hf-dim">(5 محاولات / 60 ث)</em></span>
                </div>
                <div className="hf-detail-row">
                  <span className="hf-detail-label"><HandoffIcon name="server" size={14} /> الأصل المستهدف</span>
                  <code className="hf-detail-val" dir="ltr">192.168.200.122 · Windows Host</code>
                </div>
                <div className="hf-detail-row">
                  <span className="hf-detail-label"><HandoffIcon name="radar" size={14} /> عنوان المهاجم</span>
                  <code className="hf-detail-val hf-detail-val--danger" dir="ltr">192.168.200.45</code>
                </div>
                <div className="hf-detail-row hf-detail-row--risk">
                  <span className="hf-detail-label"><HandoffIcon name="shield" size={14} /> درجة المخاطرة</span>
                  <div className="hf-risk-meter">
                    <div className="hf-risk-meter__track">
                      <span className="hf-risk-meter__fill" style={{ width: '92%' }} />
                    </div>
                    <strong className="hf-risk-meter__val" dir="ltr">92 / 100</strong>
                  </div>
                </div>
              </div>

              <div className="hf-actions-head">
                <h4>خيارات الترحيل والفحص الفوري</h4>
                <small>اضغط لاختبار اتصال TCP بالمسار المطلوب</small>
              </div>
              <div className="hf-action-grid">
                <button
                  type="button"
                  className={`hf-action-card hf-action-card--p1 ${testingKey === 'project_1:events' ? 'is-busy' : ''}`}
                  disabled={testingKey !== null}
                  onClick={() => void handleTestRelay('project_1', 'events', 'أحداث المشروع 1')}
                >
                  <span className="hf-action-card__icon"><HandoffIcon name="layers" size={18} /></span>
                  <span className="hf-action-card__text">
                    <strong>Project 1 · الأحداث</strong>
                    <small>{testingKey === 'project_1:events' ? 'جارٍ فحص المسار…' : 'فحص الأحداث الموحّدة داخلياً'}</small>
                  </span>
                </button>

                <button
                  type="button"
                  className={`hf-action-card hf-action-card--p2 ${testingKey === 'project_2:events' ? 'is-busy' : ''}`}
                  disabled={testingKey !== null}
                  onClick={() => void handleTestRelay('project_2', 'events', 'أحداث المشروع 2')}
                >
                  <span className="hf-action-card__icon"><HandoffIcon name="radar" size={18} /></span>
                  <span className="hf-action-card__text">
                    <strong>Project 2 · كشف التهديدات</strong>
                    <small>{testingKey === 'project_2:events' ? 'جارٍ فحص المسار…' : 'فحص تسليم CTI / MITRE'}</small>
                  </span>
                </button>

                <button
                  type="button"
                  className={`hf-action-card hf-action-card--p3 ${testingKey === 'project_3:events' ? 'is-busy' : ''}`}
                  disabled={testingKey !== null}
                  onClick={() => void handleTestRelay('project_3', 'events', 'أحداث المشروع 3')}
                >
                  <span className="hf-action-card__icon"><HandoffIcon name="bolt" size={18} /></span>
                  <span className="hf-action-card__text">
                    <strong>Project 3 · الاستجابة الجنائية</strong>
                    <small>{testingKey === 'project_3:events' ? 'جارٍ فحص المسار…' : 'فحص تسليم أحداث التحقيق'}</small>
                  </span>
                </button>

                <button
                  type="button"
                  className={`hf-action-card hf-action-card--raw ${testingKey === 'project_3:raw_events' ? 'is-busy' : ''}`}
                  disabled={testingKey !== null}
                  onClick={() => void handleTestRelay('project_3', 'raw_events', 'السجلات الخام للمشروع 3')}
                >
                  <span className="hf-action-card__icon"><HandoffIcon name="database" size={18} /></span>
                  <span className="hf-action-card__text">
                    <strong>Project 3 · السجلات الخام</strong>
                    <small>{testingKey === 'project_3:raw_events' ? 'جارٍ فحص المسار…' : 'فحص تسليم الأدلة المرجعية'}</small>
                  </span>
                </button>
              </div>
            </div>

            {/* تمثيل الـ JSON الفعلي للحزمة الموقّعة */}
            <div className="card hf-panel hf-payload-card">
              <div className="hf-panel__head">
                <div className="hf-panel__title">
                  <span className="hf-code-badge"><HandoffIcon name="schema" size={15} /></span>
                  <div>
                    <h4>الحمولة المصدّرة</h4>
                    <small dir="ltr">Serialized Delivery Payload</small>
                  </div>
                </div>
                <span className="hf-pill hf-pill--signed" dir="ltr">
                  {previewFormat === 'full' ? 'ECS FULL' : previewFormat.toUpperCase()} · SIGNED
                </span>
              </div>

              <div className="hf-payload-toolbar">
                <div className="hf-segmented" role="group" aria-label="صيغة الحمولة">
                  {(['full', 'p2', 'p3'] as const).map((format) => (
                    <button
                      key={format}
                      type="button"
                      className={`hf-seg-btn ${previewFormat === format ? 'is-active' : ''}`}
                      onClick={() => setPreviewFormat(format)}
                    >
                      {format === 'full' ? 'ECS كامل' : format === 'p2' ? 'P2 تهديدات' : 'P3 جنائي'}
                    </button>
                  ))}
                </div>
                <div className="hf-payload-tools">
                  <button type="button" className="hf-tool-btn" onClick={() => void handleCopyPayload()}>
                    <HandoffIcon name={payloadCopied ? 'check' : 'copy'} size={14} />
                    <span>{payloadCopied ? 'تم النسخ' : 'نسخ'}</span>
                  </button>
                  <button type="button" className="hf-tool-btn" onClick={handleDownloadPayload}>
                    <HandoffIcon name="download" size={14} />
                    <span>تنزيل</span>
                  </button>
                </div>
              </div>

              <pre className="hf-json-viewer" dir="ltr">
                <code>{renderHighlightedJson(previewPayload)}</code>
              </pre>
            </div>
          </div>

          {testResult.status !== 'idle' && (
            <div
              className={`notice ${testResult.status === 'success' ? 'notice--ok' : testResult.status === 'loading' ? 'notice--info' : 'notice--error'}`}
              style={{ marginTop: '16px' }}
            >
              {testResult.message}
            </div>
          )}
        </div>
      )}

      {/* Tab 2: Overview */}
      {activeTab === 'overview' && (
        <div className="handoff-content handoff-panel">
          <div className="grid-2">
            <div className="card consumer-card">
              <div className="consumer-card__head">
                <div className="consumer-card__title">
                  <span className="dot dot--ok" />
                  <h4>المشروع الأول: المنصة الحالية (Project 1)</h4>
                </div>
                <span className="badge badge--ok">
                  {(project1Events?.last_delivery_at || project1Alerts?.last_delivery_at)
                    ? 'استلم دفعة مؤكدة'
                    : (project1Events?.is_active || project1Alerts?.is_active)
                      ? 'اشتراك مهيأ — بلا تسليم مؤكد'
                      : 'بانتظار التهيئة'}
                </span>
              </div>
              <p className="consumer-desc">
                ترحيل داخلي للأحداث الموحّدة والتنبيهات الأولية التي أنتجها محرك القواعد من الأحداث الموحّدة فقط.
              </p>
              <div className="consumer-specs">
                <div className="spec-row"><span className="spec-label">الموارد:</span><code>events + alerts</code></div>
                <div className="spec-row"><span className="spec-label">أحداث:</span><code>{project1Events?.name ?? '—'}</code></div>
                <div className="spec-row"><span className="spec-label">تنبيهات:</span><code>{project1Alerts?.name ?? '—'}</code></div>
                <div className="spec-row"><span className="spec-label">آخر حالة:</span><span>{project1Events?.last_status ?? 'pending'}</span></div>
              </div>
              <div className="consumer-actions">
                <button type="button" className="button button--secondary" onClick={() => void handleTestRelay('project_1', 'events', 'أحداث المشروع 1')}>
                  فحص مسار Project 1
                </button>
              </div>
            </div>

            <div className="card consumer-card">
              <div className="consumer-card__head">
                <div className="consumer-card__title">
                  <span className="dot dot--ok" />
                  <h4>المشروع الثاني: كشف التهديدات (Project 2)</h4>
                </div>
                <span className="badge badge--ok">
                  {(project2Events?.is_active || project2Alerts?.is_active)
                    ? (project2Events?.last_delivery_at
                      ? 'استلم دفعة مؤكدة'
                      : 'اشتراك مهيأ — بانتظار أول تسليم مؤكد')
                    : 'بانتظار التهيئة'}
                </span>
              </div>
              <p className="consumer-desc">
                يستقبل الأحداث الموحّدة بصيغة P2 والتنبيهات الأولية لتطبيق كشف الشذوذ وMITRE ATT&CK.
              </p>
              <div className="consumer-specs">
                <div className="spec-row"><span className="spec-label">الموارد:</span><code>events + alerts</code></div>
                <div className="spec-row"><span className="spec-label">صيغة الأحداث:</span><span className="badge badge--info">{project2Events?.format ?? 'p2'}</span></div>
                <div className="spec-row"><span className="spec-label">الاشتراكات:</span><code>{project2Events?.name ?? '—'} / {project2Alerts?.name ?? '—'}</code></div>
                <div className="spec-row"><span className="spec-label">آخر حالة:</span><span>{project2Events?.last_status ?? 'pending'}</span></div>
                <div className="spec-row"><span className="spec-label">آخر تسليم مؤكد:</span><span>{project2Events?.last_delivery_at ? new Date(project2Events.last_delivery_at).toLocaleString('ar') : 'لا يوجد'}</span></div>
              </div>
              <div className="consumer-actions">
                <button type="button" className="button button--secondary" onClick={() => void handleTestRelay('project_2', 'events', 'أحداث المشروع 2')}>
                  فحص مسار Project 2
                </button>
              </div>
            </div>

            <div className="card consumer-card">
              <div className="consumer-card__title">
                <span className="dot dot--ok" />
                <h4>المشروع الثالث: الاستجابة والتحقيق (Project 3)</h4>
              </div>
              <p className="consumer-desc">
                نفس مخرجات المشروع 2، بالإضافة إلى اشتراك منفصل بالسجلات الخام (raw_events) للتحليل الجنائي.
              </p>
              <div className="consumer-specs">
                <div className="spec-row"><span className="spec-label">الموارد:</span><code>events + alerts + raw_events</code></div>
                <div className="spec-row"><span className="spec-label">صيغة الأحداث:</span><span className="badge badge--info">{project3Events?.format ?? 'p3'}</span></div>
                <div className="spec-row"><span className="spec-label">اشتراك الخام المنفصل:</span><code>{project3Raw?.name ?? '—'}</code></div>
                <div className="spec-row"><span className="spec-label">حالة الخام:</span><span>{project3Raw?.last_status ?? 'pending'}</span></div>
                <div className="spec-row"><span className="spec-label">آخر تسليم مؤكد:</span><span>{project3Events?.last_delivery_at ? new Date(project3Events.last_delivery_at).toLocaleString('ar') : 'لا يوجد'}</span></div>
              </div>
              <div className="consumer-actions">
                <button type="button" className="button button--secondary" onClick={() => void handleTestRelay('project_3', 'events', 'أحداث المشروع 3')}>
                  فحص مسار Project 3
                </button>
                <button type="button" className="button button--secondary" onClick={() => void handleTestRelay('project_3', 'raw_events', 'السجلات الخام')}>
                  فحص مسار الخام
                </button>
              </div>
            </div>
          </div>

          <section className="card" style={{ marginTop: '18px' }}>
            <div className="card__header" style={{ marginBottom: '10px' }}>
              <span className="card__title">الاشتراكات الفعلية المسجّلة</span>
              <span className="badge badge--info">{subs.length} اشتراك</span>
            </div>
            <div className="table-scroll">
              <table className="table table--compact">
                <thead>
                  <tr><th>المشروع</th><th>المورد</th><th>الاسم</th><th>الصيغة</th><th>الحالة</th><th>تسليم مؤكد</th><th>المؤشر</th><th>آخر تسليم</th></tr>
                </thead>
                <tbody>
                  {subs.map((sub) => (
                    <tr key={sub.id}>
                      <td><code>{sub.consumer}</code></td>
                      <td>{sub.resource}</td>
                      <td>{sub.name}</td>
                      <td>{sub.format}</td>
                      <td><span className={`status ${sub.is_active ? 'status--ok' : 'status--muted'}`}>{sub.is_active ? 'نشط' : 'معطّل'}</span></td>
                      <td><span className={`status ${sub.last_delivery_at ? 'status--ok' : 'status--muted'}`}>{sub.last_delivery_at ? 'نعم' : 'لا'}</span></td>
                      <td className="mono-cell">{sub.cursor ? sub.cursor.slice(0, 24) + '…' : '—'}</td>
                      <td>{sub.last_delivery_at ? new Date(sub.last_delivery_at).toLocaleString('ar') : '—'}</td>
                    </tr>
                  ))}
                  {subs.length === 0 && <tr><td colSpan={8} className="table__empty">لا توجد اشتراكات مسجّلة</td></tr>}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* Tab 3: Replay */}
      {activeTab === 'replay' && (
        <section className="card handoff-panel">
          <h3>الترحيل التاريخي الصادق (Backup + Real Delivery)</h3>
          <p className="muted-cell" style={{ marginBottom: '16px' }}>
            كل عملية تُنشئ نسخة NDJSON محلية أولاً، ثم تفحص اتصال TCP فعلياً بالمستقبل.
            لا تُعرَض رسالة نجاح إلا إذا استلم المستقبل الدفعة فعلاً. إن لم يكن هناك عنوان
            مستقبل مضبوط فستظهر النتيجة «نسخة احتياطية محلية فقط» وليس «تم الترحيل».
          </p>

          <div style={{ maxWidth: '480px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
            <div className="form__field">
              <label className="form__label">المستهلك المستهدف:</label>
              <select
                className="select"
                value={replayConsumer}
                onChange={(e) => setReplayConsumer(e.target.value)}
              >
                <option value="project_1">Project 1 (المنصة الحالية)</option>
                <option value="project_2">Project 2 (كشف التهديدات)</option>
                <option value="project_3">Project 3 (الاستجابة للحوادث)</option>
              </select>
            </div>

            <div className="form__field">
              <label className="form__label">المورد المطلوب:</label>
              <select
                className="select"
                value={replayResource}
                onChange={(e) => setReplayResource(e.target.value as 'events' | 'alerts' | 'raw_events')}
              >
                <option value="events">الأحداث الموحّدة (events)</option>
                <option value="alerts">التنبيهات الأولية (alerts)</option>
                <option value="raw_events">السجلات الخام (raw_events — Project 3 فقط)</option>
              </select>
            </div>

            <div className="form__field">
              <label className="form__label">النطاق الزمني للإعادة:</label>
              <select
                className="select"
                value={replayHours}
                onChange={(e) => setReplayHours(Number(e.target.value))}
              >
                <option value={1}>آخر ساعة</option>
                <option value={6}>آخر 6 ساعات</option>
                <option value={24}>آخر 24 ساعة</option>
              </select>
            </div>

            <div className="form__field">
              <label className="form__label">صيغة التسليم للدفعة:</label>
              <select
                className="select"
                value={replayFormat}
                onChange={(e) => setReplayFormat(e.target.value)}
              >
                <option value="full">ECS كامل (full)</option>
                <option value="core">الحقول الأساسية (core)</option>
                <option value="p2">المنصة 2 — صيد التهديدات (p2)</option>
                <option value="p3">المنصة 3 — التحليل الجنائي (p3)</option>
              </select>
            </div>

            <div className="form__field">
              <label className="form__label">
                <input
                  type="checkbox"
                  checked={replayDeliver}
                  onChange={(e) => setReplayDeliver(e.target.checked)}
                  style={{ marginLeft: '8px' }}
                />
                إرسال فعلي إلى المنصات المتصلة (بدون تحديد: فحص + نسخة احتياطية فقط)
              </label>
            </div>

            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px' }}>
              <button
                type="button"
                className="button button--secondary"
                disabled={replayMutation.isPending}
                onClick={() => replayMutation.mutate(false)}
              >
                {replayMutation.isPending ? 'جارٍ التنفيذ…' : '🛡 نسخة احتياطية + فحص الاتصال'}
              </button>
              <button
                type="button"
                className="button button--primary"
                disabled={replayMutation.isPending || !replayDeliver}
                onClick={() => replayMutation.mutate(true)}
              >
                {replayMutation.isPending ? 'جارٍ التنفيذ…' : '🚀 ترحيل فعلي إلى المنصات المتصلة'}
              </button>
            </div>
          </div>

          {replayError && (
            <div className="notice notice--error" style={{ marginTop: '16px' }}>
              {replayError}
            </div>
          )}

          {replayResult && (
            <div
              className={`notice ${
                replayResult.honest_status === 'delivered'
                  ? 'notice--ok'
                  : replayResult.honest_status === 'backup_only' || replayResult.honest_status === 'connected_only'
                    ? 'notice--info'
                    : 'notice--error'
              }`}
              style={{ marginTop: '16px' }}
            >
              <div>{deliverySummary(replayResult)}</div>
              {replayResult.targets.length > 0 && (
                <ul style={{ margin: '8px 0 0', paddingRight: '18px', fontSize: '12px' }}>
                  {replayResult.targets.map((target, index) => (
                    <li key={`${target.subscription_id ?? 'none'}-${index}`}>
                      <code>{target.target_url ?? 'بلا عنوان'}</code> — {target.message ?? target.status}
                      {target.http_status ? ` (HTTP ${target.http_status})` : ''}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </section>
      )}

      {/* Tab 4: Schema Contract */}
      {activeTab === 'contract' && (
        <section className="card handoff-panel">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
            <h3>عقد التسليم الرسمي: <code>schemas/handoff-event.v1.schema.json</code></h3>
            <span className="badge badge--info">JSON Schema Draft-07</span>
          </div>
          <p className="muted-cell" style={{ marginBottom: '12px' }}>
            هذا المخطط هو العقد البرمجي المعتمد الملزم للمشاريع الثلاثة؛ يضمن ثبات أسماء الحقول، وتوافق صيغ الطوابع الزمنية، وحفظ الأصل الخام.
          </p>

          <pre
            style={{
              background: 'var(--bg-deep)',
              padding: '16px',
              borderRadius: '8px',
              border: '1px solid var(--border)',
              direction: 'ltr',
              textAlign: 'left',
              fontSize: '12.5px',
              overflowX: 'auto',
              maxHeight: '400px',
            }}
          >
{`{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "$id": "https://sime.soc.local/schemas/handoff-event.v1.schema.json",
  "title": "SOC Handoff Event v1",
  "type": "object",
  "required": [
    "handoff_id",
    "delivery_timestamp",
    "consumer",
    "event"
  ],
  "properties": {
    "handoff_id": { "type": "string", "format": "uuid" },
    "delivery_timestamp": { "type": "string", "format": "date-time" },
    "consumer": { "type": "string", "enum": ["project_1", "project_2", "project_3", "audit"] },
    "event": {
      "$ref": "./normalized-event.v1.schema.json"
    },
    "alert": {
      "type": ["object", "null"],
      "description": "التنبيه الأولي المرتبط بالحدث إن وُجد"
    },
    "raw_ref": {
      "type": "object",
      "properties": {
        "raw_index": { "type": "string" },
        "raw_id": { "type": "string" },
        "sha256": { "type": "string" }
      }
    }
  }
}`}
          </pre>
        </section>
      )}
    </div>
  )
}
