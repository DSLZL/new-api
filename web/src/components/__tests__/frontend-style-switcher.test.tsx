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
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'

import { FrontendStyleProvider } from '@/context/frontend-style-provider'
import { PlaygroundEmptyState } from '@/features/playground/components/chat/playground-empty-state'
import { api } from '@/lib/api'

import { FrontendStyleSwitcher } from '../frontend-style-switcher'

afterEach(() => vi.restoreAllMocks())

function renderSwitcher() {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <FrontendStyleProvider>
        <FrontendStyleSwitcher />
        <PlaygroundEmptyState onSelectPrompt={() => {}} />
      </FrontendStyleProvider>
    </QueryClientProvider>
  )
}

it('hides the switch when the site only allows the team layout', async () => {
  vi.spyOn(api, 'get').mockResolvedValue({
    data: { success: true, data: { active: 'team', styles: [{ id: 'team' }] } },
  })
  renderSwitcher()
  expect(
    await screen.findByRole('heading', { name: 'Start a conversation' })
  ).toBeVisible()
  expect(
    screen.queryByRole('button', { name: 'Switch frontend style' })
  ).toBeNull()
})

it('keeps the classic console usable when the layout service is unavailable', async () => {
  vi.spyOn(api, 'get').mockRejectedValue(new Error('Offline'))
  renderSwitcher()
  expect(
    await screen.findByRole('button', { name: 'Analyze data' })
  ).toBeVisible()
  expect(
    screen.queryByRole('button', { name: 'Switch frontend style' })
  ).toBeNull()
})

it('switches from the team chat to the classic starter prompts without leaving the page', async () => {
  vi.spyOn(api, 'get').mockResolvedValue({
    data: {
      success: true,
      data: { active: 'team', styles: [{ id: 'team' }, { id: 'default' }] },
    },
  })
  const post = vi.spyOn(api, 'post').mockResolvedValue({
    data: { success: true, data: { active: 'default' } },
  })
  renderSwitcher()
  const trigger = await screen.findByRole('button', {
    name: 'Switch frontend style',
  })
  expect(screen.queryByRole('button', { name: 'Analyze data' })).toBeNull()
  const user = userEvent.setup()
  await user.click(trigger)
  expect(
    await screen.findByRole('menuitemradio', { name: 'Team layout' })
  ).toHaveAttribute('aria-checked', 'true')
  await user.click(
    screen.getByRole('menuitemradio', { name: 'Classic layout' })
  )
  expect(
    await screen.findByRole('button', { name: 'Analyze data' })
  ).toBeInTheDocument()
  expect(post).toHaveBeenCalledWith('/api/frontend/select', { id: 'default' })
})
