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
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import { expect, it, vi } from 'vitest'

import { api } from '@/lib/api'

import { WaffoPancakeSettingsSection } from '../waffo-pancake-settings-section'

const defaults = {
  WaffoPancakeMerchantID: 'merchant',
  WaffoPancakePrivateKey: '',
  WaffoPancakeReturnURL: '',
  WaffoPancakeWiseConfigured: 'true',
  WaffoPancakeWiseToken: '',
  WaffoPancakeExchange: JSON.stringify({
    enabled: true,
    environment: 'prod',
    source: 'frankfurter',
    overrides: { USD: '7.2' },
    tax_included: false,
  }),
}
const binding = { storeID: 'store', productID: 'wallet' }

function Fixture() {
  const [values, setValues] = useState(defaults)
  const [selection, setSelection] = useState(binding)
  return (
    <WaffoPancakeSettingsSection
      defaultValues={defaults}
      values={values}
      onValueChange={(key, value) =>
        setValues((prev) => ({ ...prev, [key]: value }))
      }
      savedBinding={binding}
      selectedBinding={selection}
      onSelectedBindingChange={setSelection}
    />
  )
}

it('creates a multi-currency product in the current store without saving over the bound product', async () => {
  const user = userEvent.setup()
  const existing = { id: 'wallet', name: 'Original', currencies: ['CNY'] }
  const created = {
    id: 'new-wallet',
    name: 'Multi-currency',
    currencies: ['CNY', 'EUR', 'GBP', 'HKD', 'JPY', 'USD'],
  }
  const catalog = (products: (typeof existing)[]) => ({
    data: {
      message: 'success',
      data: {
        stores: [
          {
            id: 'store',
            name: 'Shop',
            status: 'active',
            onetimeProducts: products,
          },
        ],
      },
    },
  })
  const post = vi
    .spyOn(api, 'post')
    .mockResolvedValueOnce(catalog([existing]))
    .mockResolvedValueOnce({
      data: {
        message: 'success',
        data: { store_id: 'store', product_id: 'new-wallet' },
      },
    })
    .mockResolvedValueOnce(catalog([existing, created]))
  render(<Fixture />)
  const create = await screen.findByRole('button', {
    name: 'Create multi-currency product',
  })
  expect(screen.getByText(/environment of your API key/)).toBeVisible()
  await user.type(
    screen.getByPlaceholderText('https://example.com/wallet'),
    'https://site.example/wallet'
  )
  await user.click(create)
  expect(await screen.findByText(/CNY, EUR, GBP, HKD, JPY, USD/)).toBeVisible()
  expect(screen.getByText('wallet')).toBeVisible()
  expect(post).toHaveBeenCalledWith('/api/option/waffo-pancake/pair', {
    store_id: 'store',
    merchant_id: '',
    private_key: '',
    return_url: 'https://site.example/wallet',
  })
  expect(post.mock.calls.map(([url]) => url)).toEqual([
    '/api/option/waffo-pancake/catalog',
    '/api/option/waffo-pancake/pair',
    '/api/option/waffo-pancake/catalog',
  ])
})

it('lists only the bound product currencies, permits manual rates and never reveals a saved credential or offers unverified tax', async () => {
  const post = vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      message: 'success',
      data: {
        stores: [
          {
            id: 'store',
            name: 'store',
            onetimeProducts: [
              { id: 'wallet', name: 'wallet', currencies: ['CNY', 'USD'] },
              { id: 'other', name: 'other', currencies: ['JPY'] },
            ],
          },
        ],
      },
    },
  })
  const user = userEvent.setup()
  render(<Fixture />)
  expect(await screen.findByText(/CNY, USD/)).toBeVisible()
  expect(post).toHaveBeenCalledWith('/api/option/waffo-pancake/catalog', {
    merchant_id: '',
    private_key: '',
  })
  expect(screen.queryByText(/JPY/)).toBeNull()
  expect(screen.queryByLabelText('CNY → CNY')).toBeNull()
  const rate = screen.getByLabelText('USD → CNY')
  expect(rate).toHaveValue('7.2')
  await user.clear(rate)
  await user.type(rate, '7.16')
  expect(rate).toHaveValue('7.16')
  const token = screen.getByLabelText(/Wise API token · Configured/)
  expect(token).toHaveAttribute('type', 'password')
  expect(token).toHaveValue('')
  expect(screen.getByText(/Tax-inclusive totals/)).toBeVisible()
  const tax = screen.getByRole('switch', {
    name: 'Include tax in the quoted price',
  })
  expect(tax).toHaveAttribute('aria-checked', 'false')
  expect(tax).toHaveAttribute('data-disabled')
  await user.click(
    screen.getByRole('switch', { name: 'CNY-based wallet top-ups' })
  )
  expect(screen.queryByLabelText('USD → CNY')).toBeNull()
})

it('previews the user ID address and resets the switch when the fallback is cleared', async () => {
  const user = userEvent.setup()
  vi.spyOn(api, 'post').mockResolvedValue({
    data: { message: 'success', data: { stores: [] } },
  })
  render(<Fixture />)
  await user.click(
    screen.getByRole('switch', { name: 'CNY-based wallet top-ups' })
  )
  const email = screen.getByLabelText('Fallback billing email')
  const useID = screen.getByRole('switch', { name: 'Use the user ID before @' })
  expect(useID).toHaveAttribute('data-disabled')
  await user.type(email, 'orders@example.com')
  expect(useID).toHaveAttribute('aria-checked', 'false')
  await user.click(useID)
  expect(screen.getByText(/12345@example.com/)).toBeVisible()
  await user.clear(email)
  expect(useID).toHaveAttribute('data-disabled')
  expect(useID).toHaveAttribute('aria-checked', 'false')
  expect(screen.queryByText(/12345@example.com/)).toBeNull()
})
