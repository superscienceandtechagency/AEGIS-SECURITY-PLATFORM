import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import './index.css'

type Asset = {
  id: string
  name: string
  kind: string
  hostname: string | null
}

type Finding = {
  id: string
  title: string
  severity: string
  source: string
  risk_score: number
  status: string
}

const API_URL = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'

function App() {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem('aegis_token'))
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [assets, setAssets] = useState<Asset[]>([])
  const [findings, setFindings] = useState<Finding[]>([])
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (!token) return

    const headers = { Authorization: `Bearer ${token}` }
    Promise.all([
      fetch(`${API_URL}/api/v1/assets`, { headers }),
      fetch(`${API_URL}/api/v1/findings`, { headers }),
    ])
      .then(async ([assetResponse, findingResponse]) => {
        if (!assetResponse.ok || !findingResponse.ok) throw new Error('Unable to load AEGIS data')
        const [assetPayload, findingPayload] = await Promise.all([
          assetResponse.json(),
          findingResponse.json(),
        ])
        setAssets(assetPayload.items)
        setFindings(findingPayload.items)
      })
      .catch((loadError: unknown) => {
        setError(loadError instanceof Error ? loadError.message : 'Unable to load AEGIS data')
      })
  }, [token])

  const submitLogin = async (event: FormEvent) => {
    event.preventDefault()
    setError('')
    setLoading(true)
    try {
      const response = await fetch(`${API_URL}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      })
      if (!response.ok) throw new Error('Invalid credentials')
      const payload = await response.json()
      localStorage.setItem('aegis_token', payload.access_token)
      setToken(payload.access_token)
    } catch (loginError: unknown) {
      setError(loginError instanceof Error ? loginError.message : 'Login failed')
    } finally {
      setLoading(false)
    }
  }

  const logout = () => {
    localStorage.removeItem('aegis_token')
    setToken(null)
  }

  if (!token) {
    return (
      <main className="login-shell">
        <section className="login-card" aria-labelledby="login-title">
          <p className="eyebrow">Defensive Operations</p>
          <h1 id="login-title">AEGIS Security Platform</h1>
          <p className="subtitle">Authorized security visibility and response</p>
          <form onSubmit={submitLogin}>
            <label htmlFor="email">Email</label>
            <input
              id="email"
              type="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              required
            />
            <label htmlFor="password">Password</label>
            <input
              id="password"
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
            />
            {error && <p className="error" role="alert">{error}</p>}
            <button type="submit" disabled={loading}>
              {loading ? 'Signing in...' : 'Sign in'}
            </button>
          </form>
        </section>
      </main>
    )
  }

  const criticalFindings = findings.filter((finding) => finding.severity === 'critical').length

  return (
    <main className="dashboard-shell">
      <aside className="sidebar">
        <strong>AEGIS</strong>
        <nav aria-label="Primary navigation">
          <a className="active" href="#dashboard">Dashboard</a>
          <a href="#assets">Assets</a>
          <a href="#findings">Findings</a>
          <a href="#integrations">Integrations</a>
        </nav>
      </aside>
      <section className="dashboard" id="dashboard">
        <header>
          <div>
            <p className="eyebrow">Security Operations</p>
            <h1>Dashboard</h1>
          </div>
          <button className="secondary" type="button" onClick={logout}>Sign out</button>
        </header>
        {error && <p className="error" role="alert">{error}</p>}
        <section className="metrics" aria-label="Security metrics">
          <article><span>Assets</span><strong>{assets.length}</strong></article>
          <article><span>Findings</span><strong>{findings.length}</strong></article>
          <article><span>Critical</span><strong>{criticalFindings}</strong></article>
        </section>
        <section className="panels">
          <article id="assets">
            <h2>Assets</h2>
            {assets.length === 0 ? (
              <p className="empty">No assets have been registered.</p>
            ) : (
              <ul>{assets.map((asset) => <li key={asset.id}>{asset.name} - {asset.kind}</li>)}</ul>
            )}
          </article>
          <article id="findings">
            <h2>Recent findings</h2>
            {findings.length === 0 ? (
              <p className="empty">No findings have been ingested.</p>
            ) : (
              <ul>{findings.map((finding) => (
                <li key={finding.id}>
                  <strong>{finding.title}</strong>
                  <span>{finding.severity} · {finding.source} · Risk {finding.risk_score}</span>
                </li>
              ))}</ul>
            )}
          </article>
        </section>
      </section>
    </main>
  )
}

export default App
