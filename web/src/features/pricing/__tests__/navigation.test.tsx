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
import {
  act,
  cleanup,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createInstance } from 'i18next'
import { I18nextProvider, initReactI18next } from 'react-i18next'
import { afterEach, expect, it, vi } from 'vitest'

import { AuthenticatedLayout } from '@/components/layout'
import { DirectionProvider } from '@/context/direction-provider'
import en from '@/i18n/locales/en.json'
import zh from '@/i18n/locales/zh.json'
import { removeCookie, setCookie } from '@/lib/cookies'
import { ROLE } from '@/lib/roles'
import { STATUS_QUERY_KEY } from '@/lib/status-query'
import { useAuthStore } from '@/stores/auth-store'

import { Pricing } from '..'
import { PricingLayout } from '../components/pricing-layout'

// The details drawer's chart needs a browser canvas, which jsdom lacks.
vi.mock('@visactor/react-vchart', () => ({ VChart: () => null }))

const client = new QueryClient({
  defaultOptions: { queries: { retry: false } },
})

afterEach(() => {
  cleanup()
  client.clear()
  removeCookie('sidebar_state')
  useAuthStore.setState(useAuthStore.getInitialState(), true)
  localStorage.clear()
})

async function openCatalog(signedIn = true) {
  vi.spyOn(window, 'scrollTo').mockImplementation(() => {})
  const i18n = createInstance()
  await i18n.use(initReactI18next).init({
    lng: 'en',
    fallbackLng: false,
    nsSeparator: false,
    resources: { en, zhCN: zh },
  })
  if (signedIn) {
    useAuthStore
      .getState()
      .auth.setUser({ id: 1, username: 'tester', role: ROLE.USER, quota: 0 })
  }
  client.setQueryData(STATUS_QUERY_KEY, { system_name: 'New API' })
  client.setQueryData(['notice'], { success: true, data: '' })
  const vendors = [
    { id: 1, name: 'Alpha' },
    { id: 2, name: 'Beta' },
  ]
  client.setQueryData(['pricing'], {
    success: true,
    vendors,
    data: vendors.map((vendor) => ({
      id: vendor.id,
      model_name: `${vendor.name}-chat`,
      vendor_id: vendor.id,
      quota_type: 0,
      model_ratio: 1,
      completion_ratio: 1,
      enable_groups: ['default'],
    })),
  })
  const root = createRootRoute()
  const catalog = createRoute({
    getParentRoute: () => root,
    path: 'pricing',
    component: PricingLayout,
  })
  const list = createRoute({
    getParentRoute: () => catalog,
    path: '/',
    component: Pricing,
  })
  const chat = createRoute({
    getParentRoute: () => root,
    path: 'playground',
    component: () => (
      <AuthenticatedLayout>
        <h2>Start a playground chat</h2>
      </AuthenticatedLayout>
    ),
  })
  const router = createRouter({
    routeTree: root.addChildren([catalog.addChildren([list]), chat]),
    history: createMemoryHistory({ initialEntries: ['/pricing'] }),
  })
  await router.load()
  render(
    <I18nextProvider i18n={i18n}>
      <DirectionProvider>
        <QueryClientProvider client={client}>
          <RouterProvider router={router} />
        </QueryClientProvider>
      </DirectionProvider>
    </I18nextProvider>
  )
  await screen.findByRole('textbox', { name: 'Search models' })
  return i18n
}

it('centers the localized model total below the indented title when the language changes', async () => {
  const i18n = await openCatalog()
  const title = screen.getByRole('heading', { name: 'Model Square', level: 1 })
  expect(title.parentElement).toHaveClass(
    'ms-[1em]',
    'flex-col',
    'items-center'
  )
  expect(title.closest('header')).toHaveClass(
    'text-left',
    'justify-between',
    'overflow-x-clip'
  )
  expect(
    screen.queryByText(/Discover curated AI models/)
  ).not.toBeInTheDocument()
  await act(async () => {
    await i18n.changeLanguage('zhCN')
  })
  const total = screen.getByText('本站当前已启用模型共 2 个')
  expect(total).toHaveClass('text-center')
  expect(title.parentElement).toContainElement(total)
  expect(title).toAppearBefore(total)
})

it('filters the list and sidebar by logo without changing the site-wide model total', async () => {
  const user = userEvent.setup()
  await openCatalog()
  const logos = within(screen.getByRole('group', { name: 'All Vendors' }))
  await user.click(logos.getByRole('button', { name: 'Beta' }))
  expect(screen.getByText('Beta-chat')).toBeVisible()
  expect(screen.queryByText('Alpha-chat')).not.toBeInTheDocument()
  expect(
    screen.getByRole('button', { name: /Beta.*1/, pressed: true })
  ).toBeVisible()
  expect(screen.getByText('This site has 2 models enabled')).toBeVisible()
  await user.click(logos.getByRole('button', { name: 'Beta' }))
  expect(screen.getByText('Alpha-chat')).toBeVisible()
})

it('opens the signed-in catalog with a collapsed sidebar and lets the user expand it by keyboard', async () => {
  const user = userEvent.setup()
  await openCatalog()
  const toggle = screen.getByRole('button', {
    name: 'Toggle Sidebar',
    expanded: false,
  })
  expect(screen.getByRole('button', { name: 'Search' })).toBeVisible()
  expect(
    screen.getByRole('main').querySelector('[data-slot="pricing-scroll"]')
  ).toHaveClass('overflow-auto', '[--pricing-toolbar-top:0px]')
  expect(screen.queryByText('Points')).not.toBeInTheDocument()
  toggle.focus()
  await user.keyboard('{Enter}')
  expect(toggle).toHaveAttribute('aria-expanded', 'true')
  await user.keyboard('{Control>}b{/Control}')
  expect(toggle).toHaveAttribute('aria-expanded', 'false')
})

it('expands the sidebar on leaving Model Square even when it was collapsed before the visit', async () => {
  const user = userEvent.setup()
  setCookie('sidebar_state', 'false')
  await openCatalog()
  await user.click(screen.getByRole('link', { name: 'Start a chat' }))
  await screen.findByRole('heading', { name: 'Start a playground chat' })
  expect(
    screen.getByRole('button', { name: 'Toggle Sidebar', expanded: true })
  ).toBeVisible()
  await user.click(screen.getByRole('link', { name: 'Model Square' }))
  await screen.findByRole('textbox', { name: 'Search models' })
  expect(
    screen.getByRole('button', { name: 'Toggle Sidebar', expanded: false })
  ).toBeVisible()
})

it('retains public model search for a guest without exposing console navigation', async () => {
  const user = userEvent.setup()
  await openCatalog(false)
  expect(screen.getByRole('main')).toHaveClass('[--pricing-toolbar-top:4rem]')
  expect(
    screen.queryByRole('button', { name: 'Toggle Sidebar' })
  ).not.toBeInTheDocument()
  await user.keyboard('{Control>}k{/Control}')
  await waitFor(() =>
    expect(screen.getByRole('textbox', { name: 'Search models' })).toHaveFocus()
  )
})
