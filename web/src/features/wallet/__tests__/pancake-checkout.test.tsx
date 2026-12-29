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
  act,
  fireEvent,
  render,
  renderHook,
  screen,
  waitFor,
} from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createInstance } from 'i18next'
import { I18nextProvider, initReactI18next } from 'react-i18next'
import { afterEach, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'

import { PancakeCheckoutDialog } from '../components/dialogs/pancake-checkout-dialog'
import { PaymentConfirmDialog } from '../components/dialogs/payment-confirm-dialog'
import { useWaffoPancakePayment } from '../hooks/use-waffo-pancake-payment'

afterEach(() => {
  vi.restoreAllMocks()
  vi.useRealTimers()
})

it('shows the non-exchange USD price and lets buyers switch away from mainland billing', async () => {
  const useHosted = vi.fn()
  const user = userEvent.setup()
  render(
    <PaymentConfirmDialog
      open
      onOpenChange={vi.fn()}
      onUseHosted={useHosted}
      onCheckout={vi.fn()}
      onConfirm={vi.fn()}
      processing={false}
      calculating={false}
      paymentAmount={10}
      topupAmount={10}
      paymentMethod={{
        type: 'waffo_pancake',
        name: 'WeChat Pay',
        pancakeMethod: 'wechat',
      }}
    />
  )
  expect(screen.getByText(/USD\s*10\.00/)).toBeVisible()
  await user.click(
    screen.getByRole('button', { name: 'Other region or business' })
  )
  expect(useHosted).toHaveBeenCalledOnce()
})

it('keeps the USD order unit through locale changes without changing the amount', async () => {
  const locale = createInstance()
  const langs = ['zhCN', 'zhTW', 'en', 'fr', 'ja', 'ru', 'vi', 'bad_locale']
  await locale.use(initReactI18next).init({
    lng: 'zhCN',
    fallbackLng: false,
    resources: Object.fromEntries(langs.map((l) => [l, { translation: {} }])),
  })
  render(
    <I18nextProvider i18n={locale}>
      <PaymentConfirmDialog
        open
        onOpenChange={vi.fn()}
        onUseHosted={vi.fn()}
        onCheckout={vi.fn()}
        onConfirm={vi.fn()}
        processing={false}
        calculating={false}
        paymentAmount={9.99}
        topupAmount={10}
        paymentMethod={{
          type: 'waffo_pancake',
          name: 'Alipay',
          pancakeMethod: 'alipay',
        }}
      />
    </I18nextProvider>
  )
  for (const language of langs) {
    await act(async () => {
      await locale.changeLanguage(language)
    })
    const total = screen.getByText(/USD/)
    expect(total).toHaveTextContent(/9[.,]99/)
    if (language === 'fr') expect(total).toHaveTextContent('9,99')
  }
})

it.each([
  'blob:https://cashier.waffo.com/unsafe',
  'https://cashier.waffo.com.evil.invalid/pay',
  'https://user@pancake.waffo.ai/',
])('refuses untrusted checkout URL %s', async (url) => {
  vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      message: 'success',
      data: {
        order_id: 'wallet-42',
        checkout_url: url,
        expires_at: '2099-01-01T00:00:00Z',
      },
    },
  })
  const start = vi.fn()
  const hook = renderHook(() => useWaffoPancakePayment(start, 'wechat'))
  await act(async () => {
    await hook.result.current.processWaffoPancakePayment(10)
  })
  expect(start).not.toHaveBeenCalled()
})

function history(
  status: string,
  trade = 'wallet-42',
  method = 'waffo_pancake'
) {
  return {
    data: {
      success: true,
      data: { items: [{ status, trade_no: trade, payment_method: method }] },
    },
  }
}

function openCheckout(url?: string) {
  const onPaid = vi.fn()
  const onClose = vi.fn()
  const client = new QueryClient()
  const view = render(
    <QueryClientProvider client={client}>
      <PancakeCheckoutDialog
        checkout={{
          method: 'wechat',
          url,
          orderId: 'wallet-42',
          expiresAt: Date.now() + 60_000,
        }}
        onPaid={onPaid}
        onClose={onClose}
      />
    </QueryClientProvider>
  )
  return { onPaid, onClose, unmount: view.unmount }
}

it('keeps checkout inside the wallet and only refreshes after this Pancake credit succeeds', async () => {
  const user = userEvent.setup()
  const get = vi
    .spyOn(api, 'get')
    .mockResolvedValueOnce(history('success', 'different'))
    .mockResolvedValueOnce(history('success', 'wallet-42', 'stripe'))
    .mockResolvedValueOnce(history('paid'))
    .mockResolvedValue(history('success'))
  const url = 'https://cashier.waffo.com/pay'
  const { onPaid } = openCheckout(url)
  const frame = screen.getByTitle('Waffo Pancake')
  expect(frame).toHaveAttribute('src', url)
  expect(frame).toHaveAttribute('referrerpolicy', 'no-referrer')
  expect(
    screen.getByRole('button', { name: 'Open in new tab' })
  ).toHaveAttribute('href', url)
  fireEvent.load(frame)
  await waitFor(() =>
    expect(get).toHaveBeenCalledWith(
      '/api/user/topup/self?p=1&page_size=1&keyword=wallet-42'
    )
  )
  expect(onPaid).not.toHaveBeenCalled()
  const refresh = screen.getByRole('button', { name: 'Refresh' })
  await user.click(refresh)
  expect(onPaid).not.toHaveBeenCalled()
  await user.click(refresh)
  expect(await screen.findByText('Paid, awaiting credit')).toBeVisible()
  expect(screen.queryByTitle('Waffo Pancake')).toBeNull()
  expect(onPaid).not.toHaveBeenCalled()
  await user.click(refresh)
  await waitFor(() => expect(onPaid).toHaveBeenCalledOnce())
})

it('checks an uncertain order without creating another checkout and stops after closing', async () => {
  vi.useFakeTimers({
    toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'],
  })
  const get = vi.spyOn(api, 'get').mockResolvedValue(history('pending'))
  const post = vi.spyOn(api, 'post')
  const { onPaid, onClose, unmount } = openCheckout()
  expect(screen.queryByTitle('Waffo Pancake')).toBeNull()
  expect(screen.queryByRole('button', { name: 'Open in new tab' })).toBeNull()
  await act(async () => vi.advanceTimersByTimeAsync(5500))
  expect(get.mock.calls.length).toBeGreaterThan(1)
  expect(post).not.toHaveBeenCalled()
  fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' })
  expect(onClose).toHaveBeenCalled()
  unmount()
  const count = get.mock.calls.length
  await act(async () => vi.advanceTimersByTimeAsync(5500))
  expect(get).toHaveBeenCalledTimes(count)
  expect(onPaid).not.toHaveBeenCalled()
})
