/*
Copyright (C) 2023-2026 QuantumNous

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please contact support@quantumnous.com
*/
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'

import { SettingsPageProvider } from '../../components/settings-page-context'
import { FrontendStylesSection } from '../frontend-styles-section'

afterEach(() => vi.restoreAllMocks())

it('saves classic as the site default and limits the enabled list when personal switching is turned off', async () => {
  vi.spyOn(api, 'get').mockResolvedValue({
    data: { success: true, data: { default_style: 'team', allow_all: true } },
  })
  const saved = {
    default_style: 'default',
    allow_all: false,
    enabled_styles: ['default'],
  }
  const put = vi
    .spyOn(api, 'put')
    .mockResolvedValue({ data: { success: true, data: saved } })
  const actions = document.createElement('div')
  document.body.append(actions)
  const user = userEvent.setup()
  try {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <SettingsPageProvider actionsContainer={actions}>
          <FrontendStylesSection />
        </SettingsPageProvider>
      </QueryClientProvider>
    )
    const field = await screen.findByRole('combobox', {
      name: 'Site default frontend style',
    })
    expect(field).toHaveTextContent('Team layout')
    await user.click(field)
    await user.click(
      await screen.findByRole('option', { name: 'Classic layout' })
    )
    await user.click(
      screen.getByRole('switch', { name: 'Allow personal layout switching' })
    )
    await user.click(screen.getByRole('button', { name: 'Save Changes' }))
    await waitFor(() =>
      expect(put).toHaveBeenCalledWith('/api/frontend/admin/config', saved)
    )
    expect(field).toHaveTextContent('Classic layout')
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'false')
  } finally {
    actions.remove()
  }
})
