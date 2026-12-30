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
import {
  usePancakeCheckout,
  useWaffoPancakePayment,
} from '../hooks/use-waffo-pancake-payment'

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  sessionStorage.clear()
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

it('opens only the WeChat app and keeps the QR in memory if the phone returns to the wallet', async () => {
  const assign = vi.fn()
  vi.stubGlobal('innerWidth', 390)
  vi.stubGlobal('location', { ...window.location, assign })
  const code = 'weixin://wxpay/bizpayurl?pr=test_payment'
  const expiresAt = Date.now() + 60000
  const post = vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      message: 'success',
      data: {
        order_id: 'wallet-42',
        payment_code: code,
        qr_expires_at: Math.floor(expiresAt / 1000),
        expires_at: new Date(expiresAt).toISOString(),
      },
    },
  })
  const wallet = renderHook(() => {
    const { onCheckout, checkout } = usePancakeCheckout(7)
    return { ...useWaffoPancakePayment(onCheckout, 'wechat'), checkout }
  })
  await act(async () => {
    await wallet.result.current.processWaffoPancakePayment(10)
  })
  expect(assign).toHaveBeenCalledWith(code)
  expect(wallet.result.current.checkout?.paymentCode).toEqual(code)
  const stored = sessionStorage.getItem(sessionStorage.key(0) ?? '')
  expect(JSON.parse(stored ?? 'null')).toEqual({
    orderId: 'wallet-42',
    expiresAt,
  })
  fireEvent(window, new PageTransitionEvent('pageshow', { persisted: true }))
  expect(wallet.result.current.checkout?.paymentCode).toEqual(code)
  wallet.unmount()

  const other = renderHook(() => usePancakeCheckout(8))
  expect(other.result.current.checkout).toBeUndefined()
  other.unmount()
  const back = renderHook(() => usePancakeCheckout(7))
  expect(back.result.current.checkout).toEqual({
    orderId: 'wallet-42',
    expiresAt,
  })
  act(() => back.result.current.closeCheckout())
  back.unmount()
  expect(
    renderHook(() => usePancakeCheckout(7)).result.current.checkout
  ).toBeUndefined()
  expect(post).toHaveBeenCalledOnce()
  expect(assign).toHaveBeenCalledOnce()
})

it.each([
  ['https://qr.alipay.com/order123', true],
  ['AlipayQR1234567890', true],
  ['000201010212PAYLOAD6304ABCD', true],
  ['https://qr.alipay.com.attacker.invalid/order123', false],
  ['javascript:alert(1)', false],
  ['weixin://wxpay/bizpayurl?pr=other', false],
] as const)(
  'keeps Alipay in the wallet when a phone blocks the app (%s)',
  async (code, launch) => {
    const assign = vi.fn(() => {
      throw new Error('Blocked by browser')
    })
    vi.stubGlobal('innerWidth', 390)
    vi.stubGlobal('location', { ...window.location, assign })
    const wallet = renderHook(() => usePancakeCheckout(7))
    act(() =>
      wallet.result.current.onCheckout({
        orderId: 'wallet-alipay',
        method: 'alipay',
        paymentCode: code,
        expiresAt: Date.now() + 60000,
      })
    )
    if (launch) {
      expect(assign).toHaveBeenCalledWith(
        `alipays://platformapi/startapp?appId=10000007&actionType=route&qrcode=${encodeURIComponent(code)}`
      )
    } else {
      expect(assign).not.toHaveBeenCalled()
    }
    expect(wallet.result.current.checkout?.paymentCode).toEqual(code)
  }
)

it('does not resubmit a confirmation while waiting for its code', async () => {
  const post = vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      message: 'success',
      data: {
        order_id: 'order-pending',
        checkout_pending: true,
        expires_at: '2099-01-01T00:00:00Z',
      },
    },
  })
  const start = vi.fn()
  const hook = renderHook(() => useWaffoPancakePayment(start, 'wechat'))
  await act(async () => {
    await Promise.all([
      hook.result.current.processWaffoPancakePayment(10),
      hook.result.current.processWaffoPancakePayment(10),
    ])
  })
  expect(post).toHaveBeenCalledOnce()
  expect(start).toHaveBeenCalledWith(
    expect.objectContaining({ orderId: 'order-pending', method: 'wechat' })
  )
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

function openCheckout(url?: string, inline = false, paymentCode?: string) {
  const onPaid = vi.fn()
  const onClose = vi.fn()
  const client = new QueryClient()
  const view = render(
    <QueryClientProvider client={client}>
      <PancakeCheckoutDialog
        inline={inline}
        checkout={{
          method: paymentCode ? 'wechat' : undefined,
          url,
          paymentCode,
          qrExpiresAt: Date.now() + 20_000,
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

it.each([false, true])(
  'shows the code without a cashier and hides it at expiry (mobile=%s)',
  async (mobile) => {
    vi.useFakeTimers({
      toFake: [
        'Date',
        'setTimeout',
        'clearTimeout',
        'setInterval',
        'clearInterval',
      ],
    })
    vi.spyOn(api, 'get').mockResolvedValue(history('pending'))
    const post = vi.spyOn(api, 'post')
    const { unmount } = openCheckout(
      undefined,
      mobile,
      'weixin://wxpay/bizpayurl?pr=test_payment'
    )
    expect(
      screen.getByRole('img', { name: 'Scan with WeChat Pay' })
    ).toBeVisible()
    expect(screen.queryByTitle('Waffo Pancake')).toBeNull()
    expect(screen.queryByRole('link')).toBeNull()
    await act(async () => vi.advanceTimersByTimeAsync(20_100))
    expect(
      screen.queryByRole('img', { name: 'Scan with WeChat Pay' })
    ).toBeNull()
    expect(screen.getByText('Payment QR code expired')).toBeVisible()
    expect(post).not.toHaveBeenCalled()
    unmount()
  }
)

it('keeps other methods inside the wallet and only refreshes after this Pancake credit succeeds', async () => {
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

it('shows a returned mobile order in the wallet without a second dialog and waits for credit', async () => {
  const user = userEvent.setup()
  let respond!: (order: ReturnType<typeof history>) => void
  const first = new Promise<ReturnType<typeof history>>((resolve) => {
    respond = resolve
  })
  vi.spyOn(api, 'get')
    .mockReturnValueOnce(first)
    .mockResolvedValueOnce(history('paid'))
    .mockResolvedValue(history('success'))
  const { onPaid } = openCheckout(undefined, true)
  expect(
    screen.getByText('Checking this order. Please do not pay again.')
  ).toBeVisible()
  expect(screen.queryByRole('dialog')).toBeNull()
  expect(screen.queryByTitle('Waffo Pancake')).toBeNull()
  expect(screen.getByRole('button', { name: 'Refresh' })).toBeDisabled()
  respond(history('pending'))
  await waitFor(() =>
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled()
  )
  await user.click(screen.getByRole('button', { name: 'Refresh' }))
  expect(await screen.findByText('Paid, awaiting credit')).toBeVisible()
  expect(onPaid).not.toHaveBeenCalled()
  await user.click(screen.getByRole('button', { name: 'Refresh' }))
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
