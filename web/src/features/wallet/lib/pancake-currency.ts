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
import type { PancakeMethod } from '../types'

export function supportsPancakeMethod(
  method: PancakeMethod | undefined,
  currency: string,
  price: number
) {
  if (!method) return true
  if (currency !== 'CNY' && currency !== 'USD') return false
  if (method === 'wechat') return price <= (currency === 'CNY' ? 3000 : 420)
  return currency !== 'CNY' || price <= 300000
}

const euro = new Set(
  'AT BE BG CY DE EE ES FI FR GR HR IE IT LT LU LV MT NL PT SI SK'.split(' ')
)
const regional: Record<string, string> = {
  CN: 'CNY',
  HK: 'HKD',
  JP: 'JPY',
  GB: 'GBP',
  US: 'USD',
}

export function preferredPancakeCurrency(
  available: string[],
  country: string,
  languages: readonly string[],
  userId: number
) {
  if (userId) {
    try {
      const saved = localStorage.getItem(`pancake.currency.${userId}`)
      if (saved && available.includes(saved)) return saved
    } catch {
      // Storage is optional in private browsing.
    }
  }
  const regions = [country]
  for (const language of languages) {
    try {
      const region = new Intl.Locale(language).region
      if (region) regions.push(region)
    } catch {
      continue
    }
  }
  for (const region of regions) {
    const code = euro.has(region) ? 'EUR' : regional[region]
    if (available.includes(code)) return code
  }
  return available.includes('USD') ? 'USD' : available[0]
}
