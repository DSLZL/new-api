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
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it, vi } from 'vitest'

import { ModelGlobe } from '../components/model-globe'
import type { PricingModel } from '../types'

function model(id: number, vendor?: string): PricingModel {
  return {
    id,
    model_name: `model-${id}`,
    vendor_name: vendor,
    quota_type: 0,
    model_ratio: 1,
    completion_ratio: 1,
    enable_groups: ['default'],
  }
}

it('offers one filter per available provider even when several models share its logo', () => {
  const models = [model(1, 'A'), model(2), model(3, 'A'), model(4, 'B')]
  render(
    <ModelGlobe models={models} vendorFilter='B' onVendorChange={vi.fn()} />
  )
  const globe = within(screen.getByRole('group', { name: 'All Vendors' }))
  expect(globe.getAllByRole('button')).toHaveLength(2)
  for (const button of globe.getAllByRole('button')) {
    expect(button).toHaveClass('border-0', 'bg-transparent', 'shadow-none')
  }
  expect(globe.getByRole('button', { name: 'A', pressed: false })).toBeVisible()
  expect(globe.getByRole('button', { name: 'B', pressed: true })).toBeVisible()
})

it('switches the selected provider by clicking its logo and clears it when activated again by keyboard', async () => {
  const user = userEvent.setup()
  const onVendorChange = vi.fn()
  const models = [model(1, 'A'), model(2, 'B')]
  const { rerender } = render(
    <ModelGlobe
      models={models}
      vendorFilter='A'
      onVendorChange={onVendorChange}
    />
  )
  const second = screen.getByRole('button', { name: 'B' })
  await user.click(second)
  expect(onVendorChange).toHaveBeenCalledWith('B')
  rerender(
    <ModelGlobe
      models={models}
      vendorFilter='B'
      onVendorChange={onVendorChange}
    />
  )
  expect(second).toHaveFocus()
  expect(second).toHaveAttribute('aria-pressed', 'true')
  expect(screen.getByRole('button', { name: 'A' })).toHaveAttribute(
    'aria-pressed',
    'false'
  )
  await user.keyboard('{Enter}')
  expect(onVendorChange).toHaveBeenLastCalledWith('all')
})

it('does not create empty filters when there are no models or no associated provider', () => {
  const { rerender } = render(
    <ModelGlobe models={[]} vendorFilter='all' onVendorChange={vi.fn()} />
  )
  expect(screen.queryByRole('button')).not.toBeInTheDocument()
  rerender(
    <ModelGlobe
      models={[model(1)]}
      vendorFilter='all'
      onVendorChange={vi.fn()}
    />
  )
  expect(screen.queryByRole('button')).not.toBeInTheDocument()
})

it('keeps a single logo keyboard accessible and limits large provider lists to ten controls', async () => {
  const user = userEvent.setup()
  const onVendorChange = vi.fn()
  const { rerender } = render(
    <ModelGlobe
      models={[model(1, 'First')]}
      vendorFilter='all'
      onVendorChange={onVendorChange}
    />
  )
  await user.tab()
  await user.keyboard(' ')
  expect(onVendorChange).toHaveBeenCalledWith('First')
  const many = Array.from({ length: 20 }, (_, i) => model(i, `Provider ${i}`))
  rerender(
    <ModelGlobe
      models={many}
      vendorFilter='all'
      onVendorChange={onVendorChange}
    />
  )
  expect(screen.getAllByRole('button')).toHaveLength(10)
})
