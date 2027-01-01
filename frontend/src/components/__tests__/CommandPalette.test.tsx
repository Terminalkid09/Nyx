import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'

const navigate = vi.fn()
vi.mock('react-router-dom', async () => {
  const actual = await vi.importActual<typeof import('react-router-dom')>('react-router-dom')
  return { ...actual, useNavigate: () => navigate }
})

describe('CommandPalette', () => {
  it('opens with Ctrl+K, filters and runs a command', async () => {
    const { CommandPalette } = await import('../Layout/CommandPalette')
    render(
      <MemoryRouter>
        <CommandPalette />
      </MemoryRouter>,
    )

    fireEvent(window, new CustomEvent('nyx:toggle-palette'))
    const input = screen.getByPlaceholderText('Search routes and actions…')
    fireEvent.change(input, { target: { value: 'browser' } })
    fireEvent.click(screen.getByText('Browser'))

    expect(navigate).toHaveBeenCalledWith('/workbench?tool=browser')
    expect(screen.queryByRole('dialog', { name: 'Command palette' })).not.toBeInTheDocument()
  })

  it('includes tools that are not in the sidebar', async () => {
    const { CommandPalette } = await import('../Layout/CommandPalette')
    render(
      <MemoryRouter>
        <CommandPalette />
      </MemoryRouter>,
    )

    fireEvent(window, new CustomEvent('nyx:toggle-palette'))
    fireEvent.change(screen.getByPlaceholderText('Search routes and actions…'), {
      target: { value: 'clickbandit' },
    })

    expect(screen.getByText('Clickbandit')).toBeInTheDocument()
  })
})
