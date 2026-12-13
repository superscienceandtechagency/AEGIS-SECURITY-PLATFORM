import { fireEvent, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { cleanup } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import App from './App'

afterEach(() => {
  cleanup()
  window.location.hash = ''
})

describe('AEGIS application shell', () => {
  it('renders the login screen with accessible fields', async () => {
    globalThis.fetch = () => Promise.resolve(new Response(null, { status: 401 }))
    render(<App />)
    expect(await screen.findByRole('heading', { name: 'AEGIS Security Platform' })).toBeInTheDocument()
    expect(await screen.findByLabelText('Email')).toBeInTheDocument()
    expect(await screen.findByLabelText('Password')).toBeInTheDocument()
  })

  it('does not expose demo operational metrics on the login screen', () => {
    render(<App />)
    expect(screen.queryByText('DEMO DATA')).not.toBeInTheDocument()
  })

  it('exposes SOC navigation as accessible links after login', async () => {
    globalThis.fetch = (input: RequestInfo | URL) => {
      if (String(input).endsWith('/auth/me')) {
        return Promise.resolve(new Response(JSON.stringify({ email: 'demo@local.invalid', organization: 'local-org', role: 'organization_admin' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }))
      }
      return Promise.resolve(new Response(JSON.stringify({ items: [], total: 0 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }))
    }
    render(<App />)
    expect(await screen.findByRole('navigation', { name: 'Primary navigation' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Assets' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Skip to main content' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Dashboard' })).toHaveAttribute('aria-current', 'page')
  })

  it('hides administrative navigation from non-admin roles', async () => {
    globalThis.fetch = (input: RequestInfo | URL) => {
      if (String(input).endsWith('/auth/me')) {
        return Promise.resolve(new Response(JSON.stringify({ role: 'auditor' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }))
      }
      return Promise.resolve(new Response(JSON.stringify({ items: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }))
    }

    render(<App />)

    expect(await screen.findByRole('navigation', { name: 'Primary navigation' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Users' })).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Reports' })).toBeInTheDocument()
  })

  it('hides asset write actions from read-only roles', async () => {
    window.location.hash = '#assets'
    globalThis.fetch = (input: RequestInfo | URL) => {
      if (String(input).endsWith('/auth/me')) {
        return Promise.resolve(new Response(JSON.stringify({ role: 'auditor' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }))
      }
      return Promise.resolve(new Response(JSON.stringify({
        items: [{ id: 'asset-1', name: 'Audit host', kind: 'server', hostname: 'audit.local', status: 'active' }],
      }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }))
    }

    render(<App />)

    expect(await screen.findByText('Audit host')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Register asset' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument()
  })

  it('keeps report export available while hiding report creation from auditors', async () => {
    window.location.hash = '#reports'
    globalThis.fetch = (input: RequestInfo | URL) => {
      if (String(input).endsWith('/auth/me')) {
        return Promise.resolve(new Response(JSON.stringify({ role: 'auditor' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }))
      }
      return Promise.resolve(new Response(JSON.stringify({
        items: [{ id: 'report-1', title: 'Quarterly review', asset_count: 4, finding_count: 2 }],
      }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }))
    }

    render(<App />)

    expect(await screen.findByText('Quarterly review')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Generate' })).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Export CSV' })).toBeInTheDocument()
  })

  it('shows authorized scan actions to scan operators', async () => {
    window.location.hash = '#scans'
    globalThis.fetch = (input: RequestInfo | URL) => {
      if (String(input).endsWith('/auth/me')) {
        return Promise.resolve(new Response(JSON.stringify({ role: 'scan_operator' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }))
      }
      return Promise.resolve(new Response(JSON.stringify({
        items: [{ id: 'scan-1', target: 'https://127.0.0.1', status: 'queued', findings: [] }],
      }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }))
    }

    render(<App />)

    expect(await screen.findByRole('button', { name: 'Create scan' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeInTheDocument()
  })

  it('creates users using roles returned by the API', async () => {
    window.location.hash = '#users'
    globalThis.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input)
      if (path.endsWith('/auth/me')) {
        return Promise.resolve(new Response(JSON.stringify({ role: 'organization_admin' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }))
      }
      if (path.endsWith('/api/v1/roles')) {
        return Promise.resolve(new Response(JSON.stringify({
          items: [{ name: 'security_analyst', description: 'Security operations' }],
        }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }))
      }
      if (path.endsWith('/api/v1/users') && init?.method === 'POST') {
        return Promise.resolve(new Response(JSON.stringify({ id: 'user-1' }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        }))
      }
      return Promise.resolve(new Response(JSON.stringify({ items: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }))
    }

    render(<App />)
    await screen.findByRole('heading', { name: 'Organization users' })
    fireEvent.change(screen.getByLabelText('Email address'), { target: { value: 'analyst@local.invalid' } })
    fireEvent.change(screen.getByLabelText('Temporary password'), { target: { value: 'ValidPassword123!' } })
    fireEvent.change(screen.getByLabelText('Role'), { target: { value: 'security_analyst' } })
    screen.getByRole('button', { name: 'Create user' }).click()

    expect(await screen.findByRole('status')).toHaveTextContent('User created.')
  })

  it('shows persisted scan findings and explicit execution failures', async () => {
    window.location.hash = '#scans'
    globalThis.fetch = (input: RequestInfo | URL) => {
      const payload = String(input).endsWith('/auth/me')
        ? { email: 'operator@local.invalid', organization: 'local-org', role: 'scan_operator' }
        : {
            items: [
              {
                id: 'scan-complete',
                target: 'http://127.0.0.1',
                status: 'completed',
                findings: [{
                  title: 'Local test finding',
                  severity: 'high',
                  source_identifier: 'local-template',
                }],
              },
              {
                id: 'scan-failed',
                target: 'http://localhost',
                status: 'failed',
                error_reason: 'binary_missing',
                findings: [],
              },
            ],
            total: 2,
          }
      return Promise.resolve(new Response(JSON.stringify(payload), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }))
    }

    render(<App />)
    expect(await screen.findByText('Local test finding')).toBeInTheDocument()
    expect(screen.getByText('Execution issue: binary_missing')).toBeInTheDocument()
  })

  it('does not present a failed logout request as a successful sign-out', async () => {
    globalThis.fetch = (input: RequestInfo | URL) => {
      if (String(input).endsWith('/auth/me')) {
        return Promise.resolve(new Response(JSON.stringify({ role: 'organization_admin' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }))
      }
      if (String(input).endsWith('/auth/logout')) {
        return Promise.resolve(new Response(JSON.stringify({ detail: 'Session revocation unavailable' }), {
          status: 503,
          headers: { 'Content-Type': 'application/json' },
        }))
      }
      return Promise.resolve(new Response(JSON.stringify({ items: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }))
    }

    render(<App />)
    await screen.findByRole('navigation', { name: 'Primary navigation' })
    screen.getByRole('button', { name: 'Sign out' }).click()

    expect(await screen.findByRole('alert')).toHaveTextContent('Session revocation unavailable')
    expect(screen.getByRole('navigation', { name: 'Primary navigation' })).toBeInTheDocument()
  })

  it('surfaces dashboard API failures instead of showing empty operational data', async () => {
    window.location.hash = '#dashboard'
    globalThis.fetch = (input: RequestInfo | URL) => {
      if (String(input).endsWith('/auth/me')) {
        return Promise.resolve(new Response(JSON.stringify({ role: 'organization_admin' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }))
      }
      if (String(input).endsWith('/api/v1/findings')) {
        return Promise.resolve(new Response(JSON.stringify({ detail: 'Findings service unavailable' }), {
          status: 503,
          headers: { 'Content-Type': 'application/json' },
        }))
      }
      return Promise.resolve(new Response(JSON.stringify({ items: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }))
    }

    render(<App />)

    expect(await screen.findByRole('alert')).toHaveTextContent('Findings service unavailable')
  })

  it('surfaces finding update failures to the operator', async () => {
    window.location.hash = '#findings'
    globalThis.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith('/auth/me')) {
        return Promise.resolve(new Response(JSON.stringify({ role: 'organization_admin' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }))
      }
      if (init?.method === 'PATCH') {
        return Promise.resolve(new Response(JSON.stringify({ detail: 'Finding update denied' }), {
          status: 403,
          headers: { 'Content-Type': 'application/json' },
        }))
      }
      return Promise.resolve(new Response(JSON.stringify({
        items: [{
          id: 'finding-1',
          title: 'Test finding',
          severity: 'high',
          source: 'nuclei',
          risk_score: 7,
          status: 'open',
        }],
      }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }))
    }

    render(<App />)
    await screen.findByText('Test finding')
    screen.getByRole('button', { name: 'Resolve' }).click()

    expect(await screen.findByRole('alert')).toHaveTextContent('Finding update denied')
  })
})
