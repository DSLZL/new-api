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
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createInstance } from 'i18next'
import type { ReactElement } from 'react'
import { I18nextProvider, initReactI18next } from 'react-i18next'
import { afterEach, expect, it, vi } from 'vitest'

import en from '@/i18n/locales/en.json'
import fr from '@/i18n/locales/fr.json'
import zh from '@/i18n/locales/zh.json'
import { api } from '@/lib/api'
import { formatOrderAmount } from '@/lib/currency'

import { BillingHistoryDialog } from '../components/dialogs/billing-history-dialog'
import { PancakeExchangeDialog } from '../components/dialogs/pancake-exchange-dialog'
import { PancakeQuoteDetails } from '../components/pancake-quote-details'
import { preferredPancakeCurrency } from '../lib/pancake-currency'
import type { PancakeQuote } from '../types'

vi.mock('@/hooks/use-admin', () => ({ useIsAdmin: () => true }))

const quote: PancakeQuote = {
  exchange: true,
  environment: 'prod',
  price: '1.39',
  currency: 'USD',
  credit: '10.008',
  quota: 5004000,
  source: 'manual',
  rate: '7.2',
  cny: '10.008',
  tax_included: false,
}
const preview = { quote, confirmation: 'original' }
const success = (data: unknown) => ({ data: { message: 'success', data } })

function renderExchange(dialog: ReactElement, client = new QueryClient()) {
  return render(
    <QueryClientProvider client={client}>{dialog}</QueryClientProvider>
  )
}

afterEach(() => {
  vi.restoreAllMocks()
  vi.useRealTimers()
  localStorage.removeItem('pancake.currency.11')
})

it('prefers a valid account choice, then the trusted country, explicit browser region, USD or the only remaining currency', () => {
  const list = ['HKD', 'USD', 'JPY', 'EUR']
  const choose = (country: string, languages: string[], id = 11) =>
    preferredPancakeCurrency(list, country, languages, id)
  expect(choose('HK', ['ja-JP'])).toBe('HKD')
  expect(choose('', ['bad_locale', 'ja-JP'])).toBe('JPY')
  expect(choose('', ['fr-FR'])).toBe('EUR')
  expect(choose('', ['ja'])).toBe('USD')
  localStorage.setItem('pancake.currency.11', 'USD')
  expect(choose('HK', [])).toBe('USD')
  expect(choose('HK', [], 12)).toBe('HKD')
  expect(preferredPancakeCurrency(['CNY'], 'US', ['ja-JP'], 11)).toBe('CNY')
})

it('reuses a recent currency list only for the same account and always requests a new quote', async () => {
  const client = new QueryClient()
  const post = vi.spyOn(api, 'post').mockImplementation(async (_url, body) => {
    if ((body as { direction: string }).direction === 'currencies') {
      return success({ currencies: ['USD'], country: 'US' })
    }
    return success(preview)
  })
  for (const userId of [11, 11, 12]) {
    const view = renderExchange(
      <PancakeExchangeDialog
        userId={userId}
        initialAmount={10}
        onUseHosted={vi.fn()}
        onCheckout={vi.fn()}
        onOpenChange={vi.fn()}
      />,
      client
    )
    expect(await screen.findByText('10.008')).toBeVisible()
    view.unmount()
  }
  expect(
    post.mock.calls.map(([, body]) => (body as { direction: string }).direction)
  ).toEqual(['currencies', 'target', 'target', 'currencies', 'target'])
})

it('quotes the initial value immediately but coalesces edits and never confirms the previous amount', async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  const post = vi
    .spyOn(api, 'post')
    .mockResolvedValueOnce(success({ currencies: ['USD'], country: 'US' }))
    .mockResolvedValueOnce(success(preview))
    .mockResolvedValueOnce(
      success({ quote: { ...quote, credit: '12.00' }, confirmation: 'updated' })
    )
  renderExchange(
    <PancakeExchangeDialog
      userId={11}
      initialAmount={10}
      onUseHosted={vi.fn()}
      onCheckout={vi.fn()}
      onOpenChange={vi.fn()}
    />
  )
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0)
  })
  const confirm = screen.getByRole('button', { name: 'Confirm Payment' })
  expect(confirm).toBeEnabled()
  expect(screen.getByText('10.008')).toBeVisible()
  const amount = screen.getByLabelText('Wallet credit')
  fireEvent.change(amount, { target: { value: '1' } })
  fireEvent.change(amount, { target: { value: '12' } })
  expect(confirm).toBeDisabled()
  expect(screen.queryByText('10.008')).toBeNull()
  expect(post).toHaveBeenCalledTimes(2)
  await act(async () => {
    await vi.advanceTimersByTimeAsync(350)
  })
  expect(post).toHaveBeenCalledTimes(3)
  expect(post.mock.calls[2][1]).toEqual({
    direction: 'target',
    value: '12',
    currency: 'USD',
  })
  expect(screen.getByText('12.00')).toBeVisible()
})

it('confirms the personal billing region before submitting a wallet checkout with the current quote', async () => {
  const user = userEvent.setup()
  const onCheckout = vi.fn()
  const other = vi.fn()
  const post = vi
    .spyOn(api, 'post')
    .mockResolvedValueOnce(success({ currencies: ['USD'], country: 'US' }))
    .mockResolvedValueOnce(success(preview))
    .mockResolvedValueOnce(
      success({
        order_id: 'trade-1',
        payment_code: 'https://qr.alipay.com/test-order',
        qr_expires_at: 4070908800,
        expires_at: '2099-01-01T00:00:00Z',
      })
    )
  renderExchange(
    <PancakeExchangeDialog
      userId={11}
      initialAmount={10}
      pancakeMethod='alipay'
      onUseHosted={other}
      onCheckout={onCheckout}
      onOpenChange={vi.fn()}
    />
  )
  expect(
    await screen.findByText('Personal billing · Mainland China')
  ).toBeVisible()
  expect(
    screen.getByRole('button', { name: 'Other region or business' })
  ).toBeEnabled()
  await screen.findByText('10.008')
  await user.click(screen.getByRole('button', { name: 'Confirm Payment' }))
  expect(post.mock.calls[2][1]).toEqual({
    direction: 'target',
    value: '10',
    currency: 'USD',
    confirmation: 'original',
    checkout_method: 'alipay',
    billing_country: 'CN',
    inline_qr: true,
  })
  expect(onCheckout).toHaveBeenCalledWith(
    expect.objectContaining({
      orderId: 'trade-1',
      paymentCode: 'https://qr.alipay.com/test-order',
      method: 'alipay',
    })
  )
})

it.each([
  ['EUR', '10.00', 'alipay'],
  ['USD', '420.01', 'wechat'],
  ['CNY', '3000.01', 'wechat'],
] as const)(
  'blocks direct checkout for an unsupported %s %s quote via %s',
  async (currency, price, method) => {
    const user = userEvent.setup()
    const other = vi.fn()
    const post = vi
      .spyOn(api, 'post')
      .mockResolvedValueOnce(success({ currencies: [currency], country: '' }))
      .mockResolvedValueOnce(
        success({ ...preview, quote: { ...quote, currency, price } })
      )
    renderExchange(
      <PancakeExchangeDialog
        initialAmount={10}
        userId={11}
        pancakeMethod={method}
        onCheckout={vi.fn()}
        onUseHosted={other}
        onOpenChange={vi.fn()}
      />
    )
    await screen.findByText('10.008')
    expect(
      screen.getByRole('button', { name: 'Confirm Payment' })
    ).toBeDisabled()
    await user.click(
      screen.getByRole('button', { name: 'Other payment methods' })
    )
    expect(other).toHaveBeenCalledOnce()
    expect(post).toHaveBeenCalledTimes(2)
  }
)

it('ignores a late quote, preserves decimal input and asks again when the price changes', async () => {
  const user = userEvent.setup()
  let finishEarlier!: (value: ReturnType<typeof success>) => void
  const pending = new Promise<ReturnType<typeof success>>((resolve) => {
    finishEarlier = resolve
  })
  let finishCurrency!: (value: ReturnType<typeof success>) => void
  const nextCurrency = new Promise<ReturnType<typeof success>>((resolve) => {
    finishCurrency = resolve
  })
  const post = vi
    .spyOn(api, 'post')
    .mockResolvedValueOnce(
      success({ currencies: ['USD', 'CNY'], country: 'US' })
    )
    .mockReturnValueOnce(pending)
    .mockResolvedValueOnce(success(preview))
    .mockResolvedValueOnce({
      data: {
        message: 'error',
        message_key: 'Payment quote changed. Please confirm again.',
        data: { quote: { ...quote, credit: '9.999' }, confirmation: 'changed' },
      },
    })
    .mockReturnValueOnce(nextCurrency)
  renderExchange(
    <PancakeExchangeDialog
      initialAmount={8}
      onCheckout={vi.fn()}
      onUseHosted={vi.fn()}
      userId={11}
      onOpenChange={vi.fn()}
    />
  )
  await waitFor(() => expect(post).toHaveBeenCalledTimes(2))
  const pay = screen.getByRole('button', { name: 'You Pay' })
  const credit = screen.getByRole('button', { name: 'Wallet credit' })
  expect(pay).toAppearBefore(credit)
  expect(credit).toHaveAttribute('aria-pressed', 'true')
  expect(screen.getByLabelText('Wallet credit')).toHaveValue('8')
  pay.focus()
  await user.keyboard('{Enter}')
  const input = screen.getByLabelText('You Pay USD')
  fireEvent.change(input, { target: { value: '1.39' } })
  const confirm = screen.getByRole('button', { name: 'Confirm Payment' })
  expect(confirm).toBeDisabled()
  expect(await screen.findByText('10.008')).toBeVisible()
  await act(async () =>
    finishEarlier(
      success({ quote: { ...quote, credit: '999' }, confirmation: 'stale' })
    )
  )
  expect(screen.queryByText('999')).toBeNull()
  await user.click(confirm)
  expect(post.mock.calls[3][1]).toEqual({
    direction: 'pay',
    value: '1.39',
    currency: 'USD',
    confirmation: 'original',
  })
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'Payment quote changed'
  )
  expect(screen.getByText('9.999')).toBeVisible()
  expect(post).toHaveBeenCalledTimes(4)
  const combo = screen.getByRole('combobox', { name: 'Currency' })
  await user.click(combo)
  await user.click(await screen.findByRole('option', { name: 'CNY' }))
  expect(confirm).toBeDisabled()
  expect(localStorage.getItem('pancake.currency.11')).toBe('CNY')
  expect(screen.queryByText('9.999')).toBeNull()
  expect(post.mock.calls[4][1]).toEqual({
    direction: 'pay',
    value: '1.39',
    currency: 'CNY',
  })
  await act(async () =>
    finishCurrency(
      success({
        quote: { ...quote, currency: 'CNY', credit: '1.39' },
        confirmation: 'next',
      })
    )
  )
  expect(confirm).toBeEnabled()
  expect(screen.getByText(/CNY\s*1\.39/)).toBeVisible()
})

it('uses the original quota for token display and clears the confirmation after a failed checkout', async () => {
  const user = userEvent.setup()
  const post = vi
    .spyOn(api, 'post')
    .mockResolvedValueOnce(success({ currencies: ['USD'], country: 'US' }))
    .mockResolvedValueOnce(success(preview))
    .mockResolvedValueOnce(success(preview))
    .mockResolvedValueOnce(success(preview))
    .mockResolvedValueOnce({
      data: { message: 'error', data: 'Failed to start payment' },
    })
  renderExchange(
    <PancakeExchangeDialog
      initialAmount={5004000}
      onCheckout={vi.fn()}
      onUseHosted={vi.fn()}
      userId={11}
      targetInTokens
      onOpenChange={vi.fn()}
    />
  )
  expect(await screen.findByText('10.008')).toBeVisible()
  await user.click(screen.getByRole('button', { name: 'You Pay' }))
  expect(screen.getByLabelText('You Pay USD')).toHaveValue('1.39')
  await screen.findByText('10.008')
  await user.click(screen.getByRole('button', { name: 'Wallet credit' }))
  expect(screen.getByLabelText('Wallet credit')).toHaveValue('5004000')
  await screen.findByText('10.008')
  const confirm = screen.getByRole('button', { name: 'Confirm Payment' })
  await user.click(confirm)
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'Payment request failed'
  )
  expect(confirm).toBeDisabled()
  expect(post).toHaveBeenCalledTimes(5)
})

it('keeps payment disabled on catalog failure and fetches fresh currencies on retry', async () => {
  const user = userEvent.setup()
  vi.spyOn(api, 'post')
    .mockRejectedValueOnce(new Error('offline'))
    .mockResolvedValueOnce(success({ currencies: ['USD'], country: 'US' }))
    .mockResolvedValueOnce(success(preview))
  renderExchange(
    <PancakeExchangeDialog
      initialAmount={10}
      onCheckout={vi.fn()}
      onUseHosted={vi.fn()}
      userId={11}
      onOpenChange={vi.fn()}
    />
  )
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'Failed to fetch the catalog'
  )
  expect(screen.getByRole('button', { name: 'Confirm Payment' })).toBeDisabled()
  await user.click(screen.getByRole('button', { name: 'Retry' }))
  expect(await screen.findByText('10.008')).toBeVisible()
  expect(screen.getByRole('button', { name: 'Confirm Payment' })).toBeEnabled()
})

it('formats the order currency independently of the site rate and follows locale changes', async () => {
  const i18n = createInstance()
  await i18n
    .use(initReactI18next)
    .init({ lng: 'zh', fallbackLng: 'en', resources: { en, fr, zh } })
  render(
    <I18nextProvider i18n={i18n}>
      <PancakeQuoteDetails quote={quote} />
    </I18nextProvider>
  )
  expect(screen.getByText('到账额度')).toBeVisible()
  expect(screen.getByText(/USD\s*1\.39/)).toBeVisible()
  await act(() => i18n.changeLanguage('fr'))
  expect(screen.getByText(/1,39\s*USD/)).toBeVisible()
  await act(() => i18n.changeLanguage('en'))
  expect(screen.getByText('Wallet credit')).toBeVisible()
  await act(() => i18n.changeLanguage('bad_locale'))
  expect(screen.getByText('10.008')).toBeVisible()
  expect(formatOrderAmount('213', 'JPY', 'en')).toMatch(/JPY\s*213$/)
  expect(formatOrderAmount('900719925474099.91', 'USD', 'en')).toContain(
    '900,719,925,474,099.91'
  )
})

it('counts down to expiry and limits manual completion to verified production payments', async () => {
  vi.useFakeTimers({ toFake: ['Date', 'setInterval', 'clearInterval'] })
  const now = Math.floor(Date.now() / 1000)
  const items = ['pending', 'test', 'failed', 'review', 'paid'].map(
    (status, id) => ({
      id,
      status,
      trade_no: `order-${id}`,
      payment_method: 'waffo_pancake',
      create_time: now - 1799,
      expires_at: now + 1,
      pancake: { ...quote, environment: status === 'test' ? 'test' : 'prod' },
      pancake_review: status === 'review' ? 'currency' : '',
    })
  )
  vi.spyOn(api, 'get').mockResolvedValue(
    success({ items, total: items.length })
  )
  render(<BillingHistoryDialog open onOpenChange={vi.fn()} />)
  expect(await screen.findByText('order-0')).toBeVisible()
  expect(screen.getByText('0:01')).toBeVisible()
  expect(screen.getAllByText('10.01')).toHaveLength(5)
  expect(screen.getByText('Currency mismatch')).toBeVisible()
  expect(screen.getByText('Paid, awaiting credit')).toBeVisible()
  expect(
    screen.getAllByRole('button', { name: 'Complete Order' })
  ).toHaveLength(1)
  fireEvent.click(screen.getAllByText('Payment details')[0])
  expect(screen.getAllByText('10.008')[0]).toBeVisible()
  expect(screen.getAllByText(/7.2 CNY · Manual/)[0]).toBeVisible()
  act(() => vi.advanceTimersByTime(1000))
  expect(screen.getByText('Expired')).toBeVisible()
  expect(screen.queryByText('0:01')).toBeNull()
})
