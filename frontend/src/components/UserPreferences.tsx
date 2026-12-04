import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'

export type Theme = 'dark' | 'light' | 'fusion'

export type FontChoice = 'default' | 'cairo' | 'plex' | 'naskh' | 'script' | 'mono'

export const THEME_CYCLE: Theme[] = ['dark', 'light', 'fusion']

export const FONT_CYCLE: FontChoice[] = ['default', 'cairo', 'plex', 'naskh', 'script', 'mono']

export const THEME_LABELS: Record<Theme, string> = {
  dark: 'الوضع الليلي — Cyber Dark',
  light: 'الوضع النهاري — Light',
  fusion: 'وضع الاندماج — Fusion (سايان + ماجنتا)',
}

export const FONT_LABELS: Record<FontChoice, string> = {
  default: 'الخط الافتراضي — Segoe UI',
  cairo: 'Cairo — عربي حديث واضح',
  plex: 'IBM Plex Sans Arabic — احترافي',
  naskh: 'Noto Naskh Arabic — نسخ تقليدي',
  script: 'Aref Ruqaa — خط عربي كاليغرافي (شبيه بأدوات التحليل)',
  mono: 'JetBrains Mono — خط برمجي/أحادي المسافة',
}

export const REFRESH_INTERVALS = [
  { value: 5000, label: '5 ثوانٍ' },
  { value: 15000, label: '15 ثانية' },
  { value: 30000, label: '30 ثانية' },
] as const

interface UserPreferences {
  theme: Theme
  font: FontChoice
  refreshIntervalMs: number
  setTheme: (theme: Theme) => void
  setFont: (font: FontChoice) => void
  setRefreshIntervalMs: (interval: number) => void
  toggleTheme: () => void
  cycleFont: () => void
}

const PreferencesContext = createContext<UserPreferences | null>(null)

function readTheme(): Theme {
  try {
    const stored = localStorage.getItem('soc-theme')
    return stored === 'light' || stored === 'fusion' ? stored : 'dark'
  } catch {
    return 'dark'
  }
}

function readFont(): FontChoice {
  try {
    const stored = localStorage.getItem('soc-font')
    return FONT_CYCLE.includes(stored as FontChoice) ? (stored as FontChoice) : 'default'
  } catch {
    return 'default'
  }
}

function readRefreshInterval(): number {
  try {
    const stored = Number(localStorage.getItem('soc-refresh-interval-ms'))
    return REFRESH_INTERVALS.some((option) => option.value === stored) ? stored : 5000
  } catch {
    return 5000
  }
}

export function UserPreferencesProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<Theme>(readTheme)
  const [font, setFont] = useState<FontChoice>(readFont)
  const [refreshIntervalMs, setRefreshIntervalMs] = useState(readRefreshInterval)

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
    try {
      localStorage.setItem('soc-theme', theme)
    } catch {
      // Preferences remain active for this page session when storage is unavailable.
    }
  }, [theme])

  useEffect(() => {
    document.documentElement.setAttribute('data-font', font)
    try {
      localStorage.setItem('soc-font', font)
    } catch {
      // Preferences remain active for this page session when storage is unavailable.
    }
  }, [font])

  useEffect(() => {
    try {
      localStorage.setItem('soc-refresh-interval-ms', String(refreshIntervalMs))
    } catch {
      // Preferences remain active for this page session when storage is unavailable.
    }
  }, [refreshIntervalMs])

  const value = useMemo<UserPreferences>(
    () => ({
      theme,
      font,
      refreshIntervalMs,
      setTheme,
      setFont,
      setRefreshIntervalMs,
      toggleTheme: () =>
        setTheme((current) => THEME_CYCLE[(THEME_CYCLE.indexOf(current) + 1) % THEME_CYCLE.length]),
      cycleFont: () =>
        setFont((current) => FONT_CYCLE[(FONT_CYCLE.indexOf(current) + 1) % FONT_CYCLE.length]),
    }),
    [theme, font, refreshIntervalMs]
  )

  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>
}

export function useUserPreferences(): UserPreferences {
  const preferences = useContext(PreferencesContext)
  if (!preferences) {
    throw new Error('useUserPreferences must be used within UserPreferencesProvider')
  }
  return preferences
}
