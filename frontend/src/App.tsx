import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import './index.css'

const API_URL = import.meta.env.VITE_API_URL || (import.meta.env.DEV ? 'http://127.0.0.1:8000' : '')

type Page = 'dashboard' | 'assets' | 'findings' | 'scans' | 'integrations' | 'reports' | 'audit' | 'users' | 'settings'
type Item = Record<string, unknown>
type ApiPayload = Record<string, unknown>

function isRecord(value: unknown): value is ApiPayload {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function itemsFrom(payload: ApiPayload): Item[] {
  return Array.isArray(payload.items) ? payload.items.filter(isRecord) : []
}

const PAGE_CONTEXT: Record<Page, string> = {
  dashboard: 'Live security operations overview',
  assets: 'Organization inventory and ownership',
  findings: 'Normalized vulnerability and remediation records',
  scans: 'Authorized scan jobs and execution status',
  integrations: 'External service configuration and health',
  reports: 'Persisted summaries and CSV exports',
  audit: 'Organization security activity trail',
  users: 'Organization users and role assignments',
  settings: 'Account and application context',
}

function apiRequest(path: string, _token: string, options: RequestInit = {}): Promise<ApiPayload> {
  return fetch(`${API_URL}${path}`, {
    ...options,
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...options.headers,
    },
  }).then(async (response) => {
    if (response.status === 204) return {}
    const contentType = response.headers.get('content-type') || ''
    if (!contentType.includes('application/json')) {
      throw new Error(response.ok ? 'The server returned an unexpected response.' : `Request failed (${response.status}).`)
    }
    const payload: unknown = await response.json()
    if (!isRecord(payload)) throw new Error('The server returned an invalid response.')
    if (!response.ok) {
      const detail = payload.detail
      throw new Error(typeof detail === 'string' ? detail : `Request failed (${response.status}).`)
    }
    return payload
  })
}

function getPage(): Page {
  const hash = window.location.hash.replace('#', '')
  return ['dashboard', 'assets', 'findings', 'scans', 'integrations', 'reports', 'audit', 'users', 'settings'].includes(hash)
    ? (hash as Page)
    : 'dashboard'
}

function App() {
  const [authenticated, setAuthenticated] = useState(false)
  const [userRole, setUserRole] = useState('')
  const [authChecking, setAuthChecking] = useState(true)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [logoutError, setLogoutError] = useState('')
  const [loading, setLoading] = useState(false)
  const [page, setPage] = useState<Page>(getPage)
  const [mobileNavOpen, setMobileNavOpen] = useState(false)

  useEffect(() => {
    const onHash = () => setPage(getPage())
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  useEffect(() => {
    fetch(`${API_URL}/api/v1/auth/me`, { credentials: 'include' })
      .then(async (response) => {
        if (!response.ok) throw new Error('Unauthenticated')
        const profile: unknown = await response.json()
        if (!isRecord(profile) || typeof profile.role !== 'string') {
          throw new Error('The session response is invalid.')
        }
        setUserRole(profile.role)
        setAuthenticated(true)
      })
      .catch(() => {
        setUserRole('')
        setAuthenticated(false)
      })
      .finally(() => setAuthChecking(false))
  }, [])

  const login = async (event: FormEvent) => {
    event.preventDefault()
    setError('')
    setLoading(true)
    try {
      const response = await fetch(`${API_URL}/api/v1/auth/login`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      })
      const payload = await response.json()
      if (!response.ok) throw new Error(payload.detail || 'Invalid credentials')
      const profileResponse = await fetch(`${API_URL}/api/v1/auth/me`, { credentials: 'include' })
      if (!profileResponse.ok) throw new Error('Unable to verify the new session.')
      const profile: unknown = await profileResponse.json()
      if (!isRecord(profile) || typeof profile.role !== 'string') {
        throw new Error('The session response is invalid.')
      }
      setPassword('')
      setUserRole(profile.role)
      setAuthenticated(true)
    } catch (loginError) {
      setError(loginError instanceof Error ? loginError.message : 'Login failed')
    } finally {
      setLoading(false)
    }
  }

  const logout = async () => {
    setLogoutError('')
    try {
      const response = await fetch(`${API_URL}/api/v1/auth/logout`, {
        method: 'POST',
        credentials: 'include',
      })
      if (!response.ok) {
        const contentType = response.headers.get('content-type') || ''
        const payload: unknown = contentType.includes('application/json') ? await response.json() : null
        const detail = isRecord(payload) && typeof payload.detail === 'string'
          ? payload.detail
          : `Sign out failed (${response.status}).`
        throw new Error(detail)
      }
      setAuthenticated(false)
      setUserRole('')
    } catch (logoutRequestError) {
      setLogoutError(logoutRequestError instanceof Error ? logoutRequestError.message : 'Unable to sign out. Please retry.')
    }
  }

  if (authChecking) {
    return (
      <main className="login-shell">
        <p className="loading" role="status" aria-live="polite">Checking session...</p>
      </main>
    )
  }

  if (!authenticated) {
    return (
      <main className="login-shell">
        <section className="login-card" aria-labelledby="login-title">
          <p className="eyebrow">Defensive Operations</p>
          <h1 id="login-title">AEGIS Security Platform</h1>
          <p className="subtitle">Authorized security visibility and response</p>
          <form onSubmit={login}>
            <label htmlFor="email">Email</label>
            <input id="email" name="email" type="email" autoComplete="username" value={email} onChange={(event) => setEmail(event.target.value)} required />
            <label htmlFor="password">Password</label>
            <input id="password" name="password" type="password" autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} required />
            {error && <p className="error" role="alert">{error}</p>}
            <button type="submit" disabled={loading}>{loading ? 'Signing in...' : 'Sign in'}</button>
          </form>
        </section>
      </main>
    )
  }

  const navItems: readonly [Page, string][] = [
    ['dashboard', 'Dashboard'],
    ['assets', 'Assets'],
    ['findings', 'Findings'],
    ['scans', 'Scans'],
    ['integrations', 'Integrations'],
    ['reports', 'Reports'],
    ['audit', 'Audit'],
    ['users', 'Users'],
    ['settings', 'Settings'],
  ]
  const allowedPages: Record<Page, string[]> = {
    dashboard: ['organization_admin', 'security_analyst', 'scan_operator', 'auditor'],
    assets: ['organization_admin', 'security_analyst', 'scan_operator', 'auditor'],
    findings: ['organization_admin', 'security_analyst', 'scan_operator', 'auditor'],
    scans: ['organization_admin', 'security_analyst', 'scan_operator', 'auditor'],
    integrations: ['organization_admin', 'security_analyst', 'scan_operator', 'auditor'],
    reports: ['organization_admin', 'security_analyst', 'auditor'],
    audit: ['organization_admin', 'security_analyst', 'auditor'],
    users: ['organization_admin'],
    settings: ['organization_admin', 'security_analyst', 'scan_operator', 'auditor'],
  }
  const pageAllowed = allowedPages[page]?.includes(userRole) === true

  return (
    <main className="dashboard-shell">
      <a className="skip-link" href="#main-content">Skip to main content</a>
      <aside className="sidebar" aria-label="Workspace navigation">
        <div className="sidebar-brand">
          <strong>AEGIS</strong>
          <button
            className="mobile-nav-toggle"
            type="button"
            aria-expanded={mobileNavOpen}
            aria-controls="primary-navigation"
            onClick={() => setMobileNavOpen((open) => !open)}
          >
            {mobileNavOpen ? 'Close' : 'Menu'}
          </button>
        </div>
        <nav id="primary-navigation" className={mobileNavOpen ? 'open' : ''} aria-label="Primary navigation">
          {navItems.filter(([route]) => allowedPages[route].includes(userRole)).map(([route, label]) => (
            <a
              key={route}
              className={page === route ? 'active' : ''}
              aria-current={page === route ? 'page' : undefined}
              href={`#${route}`}
              onClick={() => setMobileNavOpen(false)}
            >
              {label}
            </a>
          ))}
        </nav>
      </aside>
      <section className="dashboard" id="main-content" tabIndex={-1}>
        <header>
          <div>
            <p className="eyebrow">Security Operations</p>
            <h1>{page.charAt(0).toUpperCase() + page.slice(1)}</h1>
            <p className="dashboard-header-context">{PAGE_CONTEXT[page]}</p>
          </div>
          <button className="secondary" type="button" onClick={logout}>Sign out</button>
        </header>
        {logoutError && <p className="error" role="alert">{logoutError}</p>}
        {pageAllowed
          ? <WorkspacePage key={page} page={page} token="" userRole={userRole} />
          : <p className="notice error" role="alert">Your role does not have permission to access this page.</p>}
      </section>
    </main>
  )
}

function WorkspacePage({ page, token, userRole }: { page: Page; token: string; userRole: string }) {
  const [items, setItems] = useState<Item[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [refresh, setRefresh] = useState(0)

  useEffect(() => {
    const paths: Record<Page, string> = {
      dashboard: '/api/v1/assets',
      assets: '/api/v1/assets',
      findings: '/api/v1/findings',
      scans: '/api/v1/scans',
      integrations: '/api/v1/integrations',
      reports: '/api/v1/reports',
      audit: '/api/v1/audit',
      users: '/api/v1/users',
      settings: '/api/v1/auth/me',
    }
    apiRequest(paths[page], token)
      .then((payload) => setItems(Array.isArray(payload.items) ? itemsFrom(payload) : [payload]))
      .catch((requestError) => setError(requestError instanceof Error ? requestError.message : 'Unable to load data'))
      .finally(() => setLoading(false))
  }, [page, token, refresh])

  const retry = () => setRefresh((value) => value + 1)

  if (loading) return <p className="loading" role="status">Loading {page}...</p>
  if (error) return <div className="notice error"><p role="alert">{error}</p><button type="button" onClick={retry}>Retry</button></div>

  if (page === 'dashboard') return <Dashboard items={items} token={token} />
  if (page === 'assets') return <Assets items={items} token={token} onChange={retry} canWrite={['organization_admin', 'security_analyst'].includes(userRole)} />
  if (page === 'findings') return <Findings items={items} token={token} onChange={retry} canWrite={['organization_admin', 'security_analyst'].includes(userRole)} />
  if (page === 'scans') return <Scans items={items} token={token} onChange={retry} canWrite={['organization_admin', 'security_analyst', 'scan_operator'].includes(userRole)} />
  if (page === 'integrations') return <Integrations items={items} />
  if (page === 'reports') return <Reports items={items} token={token} onChange={retry} canWrite={['organization_admin', 'security_analyst'].includes(userRole)} />
  if (page === 'audit') return <Audit items={items} />
  if (page === 'users') return <Users items={items} token={token} onChange={retry} />
  return <Settings items={items} />
}

function Dashboard({ items, token }: { items: Item[]; token: string }) {
  const [secondary, setSecondary] = useState<Record<string, Item[]>>({})
  const [loadError, setLoadError] = useState('')
  const [refresh, setRefresh] = useState(0)
  useEffect(() => {
    let active = true
    Promise.all([
      apiRequest('/api/v1/findings', token).then((value) => ['findings', itemsFrom(value)] as const),
      apiRequest('/api/v1/scans', token).then((value) => ['scans', itemsFrom(value)] as const),
      apiRequest('/api/v1/events', token).then((value) => ['events', itemsFrom(value)] as const),
      apiRequest('/api/v1/integrations', token).then((value) => ['integrations', itemsFrom(value)] as const),
    ]).then((entries) => {
      if (active) setSecondary(Object.fromEntries(entries))
    }).catch((dashboardError: unknown) => {
      if (active) setLoadError(dashboardError instanceof Error ? dashboardError.message : 'Unable to load dashboard data.')
    })
    return () => { active = false }
  }, [token, refresh])
  const findings = secondary.findings || []
  const critical = findings.filter((finding) => finding.severity === 'critical').length
  const high = findings.filter((finding) => finding.severity === 'high').length
  const activeScans = (secondary.scans || []).filter((scan) => ['queued', 'running', 'pending'].includes(String(scan.status))).length
  const severityRows = [
    ['Critical', critical, 'critical'],
    ['High', high, 'high'],
    ['Medium', findings.filter((finding) => finding.severity === 'medium').length, 'medium'],
    ['Low', findings.filter((finding) => finding.severity === 'low').length, 'low'],
  ] as const
  return (
    <>
      {loadError && (
        <div className="notice error" role="alert">
          <p>Dashboard data could not be loaded: {loadError}</p>
          <button type="button" onClick={() => {
            setLoadError('')
            setRefresh((value) => value + 1)
          }}>Retry dashboard data</button>
        </div>
      )}
      <section className="metrics" aria-label="Security metrics">
        <article><span>Assets</span><strong>{items.length}</strong></article>
        <article><span>Findings</span><strong>{findings.length}</strong></article>
        <article><span>Critical / High</span><strong>{critical} / {high}</strong></article>
        <article><span>Active scans</span><strong>{activeScans}</strong></article>
      </section>
      <section className="panels">
        <article><h2>Finding severity</h2>
          {findings.length === 0 ? <p className="empty">No findings have been ingested.</p> :
            <div className="severity-summary">{severityRows.map(([label, count, severity]) => (
              <div key={label}>
                <span className={`severity ${severity}`}>{label}</span>
                <strong>{count}</strong>
              </div>
            ))}</div>}
        </article>
        <article><h2>Recent security events</h2>
          {(secondary.events || []).length === 0 ? <p className="empty">No security events ingested.</p> :
            <ul>{(secondary.events || []).slice(0, 8).map((event) => <li key={String(event.id)}><strong>{String(event.title)}</strong><span>{String(event.source)} · {String(event.severity)}</span></li>)}</ul>}
        </article>
        <article><h2>Integration health</h2>
          {(secondary.integrations || []).map((integration) => <div className="status-row" key={String(integration.name)}><strong>{String(integration.name)}</strong><span className={`status ${integration.status}`}>{String(integration.status).replace('_', ' ')}</span></div>)}
        </article>
      </section>
    </>
  )
}

function Assets({ items, token, onChange, canWrite }: { items: Item[]; token: string; onChange: () => void; canWrite: boolean }) {
  const [name, setName] = useState('')
  const [hostname, setHostname] = useState('')
  const [kind, setKind] = useState('server')
  const [message, setMessage] = useState('')
  const [actionError, setActionError] = useState('')
  const [saving, setSaving] = useState(false)
  const [search, setSearch] = useState('')
  const visibleItems = items.filter((asset) =>
    `${asset.name || ''} ${asset.hostname || ''} ${asset.kind || ''}`
      .toLowerCase()
      .includes(search.toLowerCase())
  )
  const createAsset = async (event: FormEvent) => {
    event.preventDefault()
    setMessage('')
    setActionError('')
    setSaving(true)
    try {
      await apiRequest('/api/v1/assets', token, { method: 'POST', body: JSON.stringify({ name, kind, hostname }) })
      setName('')
      setHostname('')
      setMessage('Asset registered.')
      onChange()
    } catch (createError) {
      setActionError(createError instanceof Error ? createError.message : 'Unable to register asset')
    } finally {
      setSaving(false)
    }
  }
  const deleteAsset = async (id: unknown) => {
    if (!window.confirm('Delete this asset? This action is recorded in the audit log.')) return
    setActionError('')
    try {
      await apiRequest(`/api/v1/assets/${String(id)}`, token, { method: 'DELETE' })
      setMessage('Asset deleted.')
      onChange()
    } catch (deleteError) {
      setActionError(deleteError instanceof Error ? deleteError.message : 'Unable to delete asset')
    }
  }
  return <section className="content-grid">
    {canWrite && <article className="form-panel"><h2>Register asset</h2><form onSubmit={createAsset}>
      <label htmlFor="asset-name">Asset name</label><input id="asset-name" value={name} onChange={(event) => setName(event.target.value)} required />
      <label htmlFor="asset-host">Hostname</label><input id="asset-host" value={hostname} onChange={(event) => setHostname(event.target.value)} />
      <label htmlFor="asset-kind">Type</label><select id="asset-kind" value={kind} onChange={(event) => setKind(event.target.value)}><option>server</option><option>workstation</option><option>network</option><option>application</option></select>
      {message && <p role="status">{message}</p>}
      {actionError && <p role="alert">{actionError}</p>}
      <button type="submit" disabled={saving}>{saving ? 'Registering…' : 'Register asset'}</button>
    </form></article>}
    <article className="table-panel"><h2>Asset inventory</h2>
      {items.length > 0 && <div className="table-toolbar"><label htmlFor="asset-search">Search assets</label><input id="asset-search" type="search" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Name, host, or type" /></div>}
      {items.length === 0 ? <p className="empty">No assets have been registered.</p> : visibleItems.length === 0 ? <p className="empty">No assets match this search.</p> : <div className="table-wrap" role="region" aria-label="Asset inventory table" tabIndex={0}><table className="asset-table"><thead><tr><th scope="col">Name</th><th scope="col">Type</th><th scope="col">Hostname</th><th scope="col">Status</th>{canWrite && <th scope="col">Action</th>}</tr></thead><tbody>{visibleItems.map((asset) => <tr key={String(asset.id)}><td>{String(asset.name)}</td><td>{String(asset.kind)}</td><td>{String(asset.hostname || '-')}</td><td>{String(asset.status || 'active')}</td>{canWrite && <td><button className="danger" type="button" onClick={() => deleteAsset(asset.id)}>Delete</button></td>}</tr>)}</tbody></table></div>}</article>
  </section>
}

function Findings({ items, token, onChange, canWrite }: { items: Item[]; token: string; onChange: () => void; canWrite: boolean }) {
  const [severityFilter, setSeverityFilter] = useState('all')
  const [actionError, setActionError] = useState('')
  const [updatingId, setUpdatingId] = useState<unknown>(null)
  const visibleItems = severityFilter === 'all'
    ? items
    : items.filter((finding) => finding.severity === severityFilter)
  const updateStatus = async (id: unknown, status: string) => {
    setActionError('')
    setUpdatingId(id)
    try {
      await apiRequest(`/api/v1/findings/${String(id)}`, token, { method: 'PATCH', body: JSON.stringify({ status }) })
      onChange()
    } catch (updateError) {
      setActionError(updateError instanceof Error ? updateError.message : 'Unable to update finding')
    } finally {
      setUpdatingId(null)
    }
  }
  return <article className="table-panel"><h2>Vulnerability findings</h2>
    {actionError && <p role="alert">{actionError}</p>}
    {items.length > 0 && <div className="table-toolbar"><label htmlFor="severity-filter">Severity</label><select id="severity-filter" value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="informational">Informational</option></select></div>}
    {items.length === 0 ? <p className="empty">No findings have been ingested.</p> : visibleItems.length === 0 ? <p className="empty">No findings match this filter.</p> : <div className="table-wrap" role="region" aria-label="Findings table" tabIndex={0}><table className="finding-table"><thead><tr><th scope="col">Finding</th><th scope="col">Severity</th><th scope="col">Source</th><th scope="col">Risk</th><th scope="col">Status</th>{canWrite && <th scope="col">Action</th>}</tr></thead><tbody>{visibleItems.map((finding) => <tr key={String(finding.id)}><td>{String(finding.title)}</td><td><span className={`severity ${finding.severity}`}>{String(finding.severity)}</span></td><td>{String(finding.source)}</td><td>{String(finding.risk_score)}</td><td>{String(finding.status)}</td>{canWrite && <td><button type="button" disabled={updatingId === finding.id} onClick={() => updateStatus(finding.id, 'resolved')}>{updatingId === finding.id ? 'Updating…' : 'Resolve'}</button></td>}</tr>)}</tbody></table></div>}</article>
}

function Scans({ items, token, onChange, canWrite }: { items: Item[]; token: string; onChange: () => void; canWrite: boolean }) {
  const [target, setTarget] = useState('https://127.0.0.1')
  const [approved, setApproved] = useState(false)
  const [message, setMessage] = useState('')
  const [actionError, setActionError] = useState('')
  const [saving, setSaving] = useState(false)
  const create = async (event: FormEvent) => {
    event.preventDefault()
    setMessage('')
    setActionError('')
    setSaving(true)
    try {
      await apiRequest('/api/v1/scans', token, { method: 'POST', body: JSON.stringify({ target, engine: 'nuclei', approved }) })
      setMessage('Scan queued for execution. Results will appear when it completes.')
      onChange()
    } catch (createError) {
      setActionError(createError instanceof Error ? createError.message : 'Unable to create scan')
    } finally {
      setSaving(false)
    }
  }
  const cancel = async (id: unknown) => {
    setActionError('')
    try {
      await apiRequest(`/api/v1/scans/${String(id)}/cancel`, token, { method: 'POST' })
      setMessage('Scan cancelled.')
      onChange()
    } catch (cancelError) {
      setActionError(cancelError instanceof Error ? cancelError.message : 'Unable to cancel scan')
    }
  }
  return <section className="content-grid">{canWrite && <article className="form-panel"><h2>Create authorized scan</h2><form onSubmit={create}>
    <label htmlFor="scan-target">Approved target</label><input id="scan-target" value={target} onChange={(event) => setTarget(event.target.value)} required aria-describedby="scan-scope-help" />
    <p id="scan-scope-help" className="field-help">Only loopback targets (localhost or 127.0.0.1) are accepted.</p>
    <label className="checkbox"><input type="checkbox" checked={approved} onChange={(event) => setApproved(event.target.checked)} /> I confirm authorization and scope</label>
    {message && <p role="status">{message}</p>}
    {actionError && <p role="alert">{actionError}</p>}
    <button type="submit" disabled={saving}>{saving ? 'Queueing…' : 'Create scan'}</button>
  </form></article>}<article className="table-panel"><h2>Scan history</h2>{items.length === 0 ? <p className="empty">No scan jobs exist.</p> : <ul className="list">{items.map((scan) => {
    const findings = Array.isArray(scan.findings) ? scan.findings as Item[] : []
    return <li key={String(scan.id)}>
      <strong>{String(scan.target)}</strong>
      <span>{String(scan.status)}</span>
      {typeof scan.error_reason === 'string' && <span role="status">Execution issue: {scan.error_reason}</span>}
      {findings.length > 0 && <ul aria-label="Scan findings">{findings.map((finding, index) => <li key={`${String(finding.source_identifier)}-${index}`}><strong>{String(finding.title)}</strong><span>{String(finding.severity)}</span></li>)}</ul>}
      {scan.status === 'completed' && findings.length === 0 && <span>No findings returned.</span>}
      {canWrite && ['queued', 'running'].includes(String(scan.status)) && <button type="button" onClick={() => cancel(scan.id)}>Cancel</button>}
    </li>
  })}</ul>}</article></section>
}

function Integrations({ items }: { items: Item[] }) {
  return <section className="content-grid">{items.map((integration) => <article className="integration-card" key={String(integration.name)}><h2>{String(integration.name)}</h2><span className={`status ${integration.status}`}>{String(integration.status).replace('_', ' ')}</span><p>{String(integration.diagnostic)}</p></article>)}</section>
}

function Reports({ items, token, onChange, canWrite }: { items: Item[]; token: string; onChange: () => void; canWrite: boolean }) {
  const [title, setTitle] = useState('Security Summary')
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const [exportingId, setExportingId] = useState<unknown>(null)
  const create = async (event: FormEvent) => {
    event.preventDefault()
    setMessage('')
    setError('')
    setSaving(true)
    try {
      await apiRequest('/api/v1/reports', token, { method: 'POST', body: JSON.stringify({ title }) })
      setMessage('Report generated.')
      onChange()
    } catch (createError) {
      setError(createError instanceof Error ? createError.message : 'Unable to generate report')
    } finally {
      setSaving(false)
    }
  }
  const exportReport = async (reportId: unknown) => {
    setError('')
    setExportingId(reportId)
    try {
      const response = await fetch(`${API_URL}/api/v1/reports/${String(reportId)}/export`, {
        credentials: 'include',
      })
      if (!response.ok) throw new Error(`Report export failed (${response.status}).`)
      const blob = await response.blob()
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `aegis-report-${String(reportId)}.csv`
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 0)
    } catch (exportError) {
      setError(exportError instanceof Error ? exportError.message : 'Unable to export report')
    } finally {
      setExportingId(null)
    }
  }
  return <section className="content-grid">
    {canWrite && <article className="form-panel"><h2>Generate report</h2><form onSubmit={create}>
      <label htmlFor="report-title">Report title</label><input id="report-title" value={title} onChange={(event) => setTitle(event.target.value)} required />
      {message && <p role="status">{message}</p>}
      {error && <p role="alert">{error}</p>}
      <button type="submit" disabled={saving}>{saving ? 'Generating…' : 'Generate'}</button>
    </form></article>}
    <article className="table-panel"><h2>Reports</h2>
      {items.length === 0 ? <p className="empty">No reports have been generated.</p> : <ul className="list">{items.map((report) => <li key={String(report.id)}><strong>{String(report.title)}</strong><span>{String(report.asset_count)} assets · {String(report.finding_count)} findings</span><button type="button" disabled={exportingId === report.id} onClick={() => exportReport(report.id)}>{exportingId === report.id ? 'Exporting…' : 'Export CSV'}</button></li>)}</ul>}
    </article>
  </section>
}

function Audit({ items }: { items: Item[] }) {
  return <article className="table-panel"><h2>Audit history</h2>{items.length === 0 ? <p className="empty">No audit events exist.</p> : <div className="table-wrap" role="region" aria-label="Audit history table" tabIndex={0}><table className="audit-table"><thead><tr><th scope="col">Action</th><th scope="col">Actor</th><th scope="col">Target</th><th scope="col">Result</th></tr></thead><tbody>{items.map((event) => <tr key={String(event.id)}><td>{String(event.action)}</td><td>{String(event.actor)}</td><td>{String(event.target_type || '-')}</td><td>{String(event.result)}</td></tr>)}</tbody></table></div>}</article>
}

function Users({ items, token, onChange }: { items: Item[]; token: string; onChange: () => void }) {
  const [roles, setRoles] = useState<Item[]>([])
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState('')
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    let active = true
    apiRequest('/api/v1/roles', token)
      .then((payload) => {
        if (active) setRoles(itemsFrom(payload))
      })
      .catch((roleError: unknown) => {
        if (active) setError(roleError instanceof Error ? roleError.message : 'Unable to load available roles.')
      })
    return () => { active = false }
  }, [token])

  const createUser = async (event: FormEvent) => {
    event.preventDefault()
    setMessage('')
    setError('')
    setSaving(true)
    try {
      await apiRequest('/api/v1/users', token, {
        method: 'POST',
        body: JSON.stringify({ email, password, role }),
      })
      setEmail('')
      setPassword('')
      setRole('')
      setMessage('User created.')
      onChange()
    } catch (createError) {
      setError(createError instanceof Error ? createError.message : 'Unable to create user.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <section className="content-grid">
      <article className="form-panel">
        <h2>Create organization user</h2>
        <form onSubmit={createUser}>
          <label htmlFor="user-email">Email address</label>
          <input id="user-email" type="email" autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} required />
          <label htmlFor="user-password">Temporary password</label>
          <input id="user-password" type="password" autoComplete="new-password" minLength={12} maxLength={128} value={password} onChange={(event) => setPassword(event.target.value)} required />
          <label htmlFor="user-role">Role</label>
          <select id="user-role" value={role} onChange={(event) => setRole(event.target.value)} required>
            <option value="">Select a role</option>
            {roles.map((availableRole) => (
              <option key={String(availableRole.name)} value={String(availableRole.name)}>{String(availableRole.name).replaceAll('_', ' ')}</option>
            ))}
          </select>
          <p className="field-help">Share the temporary password through an approved secure channel.</p>
          {message && <p role="status">{message}</p>}
          {error && <p role="alert">{error}</p>}
          <button type="submit" disabled={saving || roles.length === 0}>{saving ? 'Creating…' : 'Create user'}</button>
        </form>
      </article>
      <article className="table-panel">
        <h2>Organization users</h2>
        {items.length === 0 ? (
          <p className="empty">No organization users are available.</p>
        ) : (
          <div className="table-wrap" role="region" aria-label="Organization users table" tabIndex={0}>
            <table className="user-table">
              <thead><tr><th scope="col">Email</th><th scope="col">Role</th><th scope="col">Status</th></tr></thead>
              <tbody>
                {items.map((account) => (
                  <tr key={String(account.id)}>
                    <td>{String(account.email)}</td>
                    <td>{String(account.role).replaceAll('_', ' ')}</td>
                    <td>{account.active ? 'active' : 'inactive'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </article>
    </section>
  )
}

function Settings({ items }: { items: Item[] }) {
  const profile = items[0] || {}
  return <section className="content-grid"><article className="integration-card"><h2>Account</h2><p><strong>Email:</strong> {String(profile.email || '-')}</p><p><strong>Organization:</strong> {String(profile.organization || '-')}</p><p>Application configuration is managed by your deployment administrator.</p></article></section>
}

export default App
