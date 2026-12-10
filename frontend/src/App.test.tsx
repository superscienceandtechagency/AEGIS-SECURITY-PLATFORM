import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import App from './App'

describe('AEGIS application shell', () => {
  it('renders the login screen with accessible fields', () => {
    render(<App />)
    expect(screen.getByRole('heading', { name: 'AEGIS Security Platform' })).toBeInTheDocument()
    expect(screen.getByLabelText('Email')).toBeInTheDocument()
    expect(screen.getByLabelText('Password')).toBeInTheDocument()
  })

  it('does not expose demo operational metrics on the login screen', () => {
    render(<App />)
    expect(screen.queryByText('DEMO DATA')).not.toBeInTheDocument()
  })
})
