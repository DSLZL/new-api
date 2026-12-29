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
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  RouterProvider,
} from '@tanstack/react-router'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactElement } from 'react'
import { afterEach, expect, it, vi } from 'vitest'

import { AuthenticatedLayout } from '@/components/layout/components/authenticated-layout'
import { DirectionProvider } from '@/context/direction-provider'
import { ROLE } from '@/lib/roles'
import { STATUS_QUERY_KEY } from '@/lib/status-query'
import { Route as ErrorRoute } from '@/routes/_authenticated/errors/$error'
import { useAuthStore } from '@/stores/auth-store'

function renderPage(
  component: () => ReactElement,
  path = '/'
): ReturnType<typeof createMemoryHistory> {
  vi.spyOn(window, 'scrollTo').mockImplementation(() => {})
  const client = new QueryClient()
  client.setQueryData(STATUS_QUERY_KEY, { system_name: 'New API' })
  client.setQueryData(['notice'], { success: true, data: '' })
  const history = createMemoryHistory({ initialEntries: [path] })
  const root = createRootRoute({ component })
  const wallet = createRoute({ getParentRoute: () => root, path: 'wallet' })
  const error = createRoute({
    getParentRoute: () => root,
    path: 'errors/$error',
    component: ErrorRoute.options.component,
  })
  const router = createRouter({
    routeTree: root.addChildren([wallet, error]),
    history,
  })
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  )
  return history
}

afterEach(() => {
  vi.restoreAllMocks()
  useAuthStore.setState(useAuthStore.getInitialState(), true)
})

function renderConsole(
  sidebarModules?: string,
  quota = 58250000
): ReturnType<typeof createMemoryHistory> {
  useAuthStore.getState().auth.setUser({
    id: 1,
    username: 'demo',
    role: ROLE.USER,
    quota,
    sidebar_modules: sidebarModules,
  })
  return renderPage(() => (
    <DirectionProvider>
      <AuthenticatedLayout>
        <div />
      </AuthenticatedLayout>
    </DirectionProvider>
  ))
}

it('shows only the console header on team error pages', async () => {
  useAuthStore
    .getState()
    .auth.setUser({ id: 1, username: 'demo', role: ROLE.USER })
  renderPage(
    () => (
      <DirectionProvider>
        <AuthenticatedLayout />
      </DirectionProvider>
    ),
    '/errors/not-found'
  )
  expect(await screen.findByRole('heading', { name: '404' })).toBeVisible()
  expect(screen.getAllByRole('button', { name: 'Search' })).toHaveLength(1)
})

it('links directly to referrals before the balance and keeps an accessible label on narrow screens', async () => {
  renderConsole()
  const header = within(await screen.findByRole('banner'))
  const invite = header.getByRole('link', { name: 'Invite friends' })
  expect(invite).toHaveAttribute('href', '/wallet#wallet-referrals')
  expect(invite).toAppearBefore(header.getByText('Balance'))
  expect(header.getByText('Balance').parentElement).toHaveClass(
    'flex-col',
    'sm:flex-row'
  )
  expect(header.getByText('New API')).toHaveClass(
    '@max-[8rem]/system-brand:sr-only'
  )
  expect(within(invite).getByText('Invite friends')).toHaveClass(
    'sr-only',
    'xl:not-sr-only'
  )
})

it('opens the wallet recharge section when the displayed balance is clicked', async () => {
  const user = userEvent.setup()
  const history = renderConsole()
  const header = within(await screen.findByRole('banner'))
  const amount = header.getByRole('link', { name: /Recharge.*\$116\.5/ })
  expect(amount).toHaveAttribute('href', '/wallet#wallet-add-funds')
  expect(amount).toHaveClass('min-w-6', 'pt-2', 'sm:py-1', 'truncate')
  await user.click(header.getByText('$116.5'))
  await waitFor(() =>
    expect(history.location.href).toBe('/wallet#wallet-add-funds')
  )
})

it('allows keyboard recharge even when the balance is zero', async () => {
  const user = userEvent.setup()
  const history = renderConsole(undefined, 0)
  const header = within(await screen.findByRole('banner'))
  header.getByRole('link', { name: 'Invite friends' }).focus()
  await user.tab()
  expect(header.getByRole('link', { name: /Recharge.*\$0/ })).toHaveFocus()
  await user.keyboard('{Enter}')
  await waitFor(() =>
    expect(history.location.href).toBe('/wallet#wallet-add-funds')
  )
})

it('keeps the amount visible without recharge or referral links when wallet navigation is disabled', async () => {
  renderConsole(JSON.stringify({ personal: { topup: false } }))
  const header = within(await screen.findByRole('banner'))
  expect(
    header.queryByRole('link', { name: 'Invite friends' })
  ).not.toBeInTheDocument()
  expect(header.getByText('Balance')).toBeVisible()
  expect(header.getByText('$116.5').closest('a')).toBeNull()
  expect(
    header.queryByRole('link', { name: /Recharge/ })
  ).not.toBeInTheDocument()
})

it('lists Model Square after Playground and combines the two dashboard destinations', async () => {
  renderConsole()
  const header = within(await screen.findByRole('banner'))
  expect(
    header.queryByRole('link', { name: 'Model Square' })
  ).not.toBeInTheDocument()
  const destinations = screen
    .getAllByRole('link')
    .map((link) => link.getAttribute('href'))
  const start = destinations.indexOf('/playground')
  expect(start).toBeGreaterThanOrEqual(0)
  expect(destinations.slice(start, start + 3)).toEqual([
    '/playground',
    '/pricing',
    '/dashboard/overview',
  ])
  expect(destinations).not.toContain('/dashboard/models')
  expect(screen.queryByText('General')).not.toBeInTheDocument()
  expect(screen.queryByText('Chat')).not.toBeInTheDocument()
})

it('keeps personal destinations in the profile menu when the personal sidebar group is removed', async () => {
  const user = userEvent.setup()
  renderConsole()
  const avatar = await screen.findByRole('button', { name: 'Profile' })
  expect(screen.queryByText('Personal')).not.toBeInTheDocument()
  await user.click(avatar)
  for (const name of ['Wallet', 'Profile', 'Security & Access']) {
    expect(screen.queryByRole('link', { name })).not.toBeInTheDocument()
    expect(await screen.findByRole('menuitem', { name })).toBeVisible()
  }
})

it('opens theme settings from the profile menu and restores focus on Escape', async () => {
  const user = userEvent.setup()
  renderConsole()
  const avatar = await screen.findByRole('button', { name: 'Profile' })
  expect(
    screen.queryByRole('button', { name: 'Open theme settings' })
  ).not.toBeInTheDocument()
  avatar.focus()
  await user.keyboard('{Enter}')
  const settings = await screen.findByRole('menuitem', {
    name: 'Theme Settings',
  })
  settings.focus()
  await user.keyboard('{Enter}')
  expect(
    await screen.findByRole('dialog', { name: 'Theme Settings' })
  ).toBeVisible()
  await user.keyboard('{Escape}')
  await waitFor(() => expect(avatar).toHaveFocus())
})

it('exposes the checked language through the avatar submenu and supports keyboard navigation', async () => {
  const user = userEvent.setup()
  renderConsole()
  const avatar = await screen.findByRole('button', { name: 'Profile' })
  expect(
    screen.queryByRole('button', { name: 'Change language' })
  ).not.toBeInTheDocument()
  await user.click(avatar)
  const language = await screen.findByRole('menuitem', {
    name: 'Change language',
  })
  language.focus()
  await user.keyboard('{ArrowRight}')
  expect(language).toHaveAttribute('aria-expanded', 'true')
  expect(
    await screen.findByRole('menuitemradio', { name: 'English', checked: true })
  ).toBeVisible()
})
