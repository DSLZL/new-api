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
import { cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import { ROLE } from '@/lib/roles'
import { STATUS_QUERY_KEY } from '@/lib/status-query'
import { useAuthStore } from '@/stores/auth-store'

import { Dashboard } from '..'

// jsdom cannot draw the chart canvas. Keep the dashboard and its controls mounted.
vi.mock('@visactor/react-vchart', () => ({ VChart: () => null }))

const client = new QueryClient({
  defaultOptions: { queries: { retry: false } },
})

afterEach(() => {
  cleanup()
  client.clear()
  localStorage.clear()
  useAuthStore.setState(useAuthStore.getInitialState(), true)
})

async function openConsole(path: string, role: number): Promise<void> {
  vi.spyOn(window, 'scrollTo').mockImplementation(() => {})
  useAuthStore.getState().auth.setUser({
    id: 1,
    username: 'tester',
    role,
    quota: 1200,
    request_count: 1,
  })
  client.setQueryData(STATUS_QUERY_KEY, {
    api_info_enabled: false,
    announcements_enabled: false,
    faq_enabled: false,
    uptime_kuma_enabled: false,
  })
  vi.spyOn(api, 'get').mockImplementation(async (url) => {
    if (url.startsWith('/api/token/')) {
      return {
        data: {
          success: true,
          data: {
            items: [{ id: 1, name: 'App key', key: 'masked', status: 1 }],
          },
        },
      }
    }
    if (url === '/api/user/models') {
      return { data: { success: true, data: ['gpt-4o-mini'] } }
    }
    if (url.startsWith('/api/data')) {
      return { data: { success: true, data: [] } }
    }
    return { data: { success: true, data: {} } }
  })
  const root = createRootRoute()
  const auth = createRoute({ getParentRoute: () => root, id: '_authenticated' })
  const dashboard = createRoute({
    getParentRoute: () => auth,
    path: 'dashboard/$section',
    component: Dashboard,
  })
  const router = createRouter({
    routeTree: root.addChildren([auth.addChildren([dashboard])]),
    history: createMemoryHistory({ initialEntries: [path] }),
  })
  await router.load()
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  )
  await screen.findByRole('heading', { name: 'Console' })
}

it('opens analytics beneath the usage summary and keeps the summary visible when switching to flow', async () => {
  const user = userEvent.setup()
  await openConsole('/dashboard/overview', ROLE.USER)
  const usage = screen.getByRole('heading', { name: 'Usage at a glance' })
  const tabs = screen.getByRole('tablist', { name: 'Dashboard' })
  expect(usage).toAppearBefore(tabs)
  expect(
    within(tabs).getByRole('tab', {
      name: 'Model Call Analytics',
      selected: true,
    })
  ).toBeVisible()
  await user.click(within(tabs).getByRole('tab', { name: 'Flow' }))
  expect(
    await screen.findByRole('tab', { name: 'Flow', selected: true })
  ).toBeVisible()
  expect(usage).toBeVisible()
})

it('keeps the old model URL inside the console and offers user analytics to administrators', async () => {
  await openConsole('/dashboard/models', ROLE.ADMIN)
  expect(
    screen.getByRole('heading', { name: 'Usage at a glance' })
  ).toBeVisible()
  expect(screen.getByRole('tab', { name: 'User Analytics' })).toBeVisible()
})

it('falls back to model analytics for a regular user opening an administrator link', async () => {
  await openConsole('/dashboard/users', ROLE.USER)
  expect(
    screen.queryByRole('tab', { name: 'User Analytics' })
  ).not.toBeInTheDocument()
  expect(
    screen.getByRole('tab', { name: 'Model Call Analytics', selected: true })
  ).toBeVisible()
})
