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
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  RouterProvider,
} from '@tanstack/react-router'
import { cleanup, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'

import { AffiliateRewardsCard } from '../components/affiliate-rewards-card'

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

async function openWallet(path: string, loading = false): Promise<HTMLElement> {
  vi.spyOn(window, 'scrollTo').mockImplementation(() => {})
  const root = createRootRoute()
  const wallet = createRoute({
    getParentRoute: () => root,
    path: 'wallet',
    component: () => (
      <div className='flex flex-col'>
        <h2>Wallet</h2>
        <AffiliateRewardsCard
          user={null}
          affiliateLink='https://example.com/sign-up?aff=demo'
          onTransfer={() => {}}
          loading={loading}
        />
      </div>
    ),
  })
  const router = createRouter({
    routeTree: root.addChildren([wallet]),
    history: createMemoryHistory({ initialEntries: [path] }),
  })
  await router.load()
  render(<RouterProvider router={router} />)
  return screen.findByRole('region', { name: 'Referral Program' })
}

it('brings the invitation card to the top and lets keyboard users reach the link and copy button', async () => {
  const user = userEvent.setup()
  const card = await openWallet('/wallet#wallet-referrals')
  expect(card).toHaveClass('order-first')
  expect(card).toHaveFocus()
  await user.tab()
  expect(
    screen.getByRole('textbox', { name: 'Your Referral Link' })
  ).toHaveFocus()
  await user.tab()
  expect(
    screen.getByRole('button', { name: 'Copy referral link' })
  ).toHaveFocus()
})

it('keeps the invitation target at the top while the link is loading', async () => {
  const card = await openWallet('/wallet#wallet-referrals', true)
  expect(card).toHaveAttribute('id', 'wallet-referrals')
  expect(card).toHaveClass('order-first')
  expect(card).toHaveAttribute('aria-busy', 'true')
  expect(screen.queryByRole('textbox')).not.toBeInTheDocument()
})

it.each(['/wallet', '/wallet#wallet-add-funds'])(
  'preserves the default order and focus on %s',
  async (path) => {
    const card = await openWallet(path)
    expect(card).not.toHaveClass('order-first')
    expect(card).not.toHaveFocus()
  }
)
