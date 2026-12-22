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
import { useTranslation } from 'react-i18next'

import { toIntlLocale } from '@/i18n/languages'
import { formatOrderAmount } from '@/lib/currency'
import { formatTimestampToDate } from '@/lib/format'

import type { PancakeQuote } from '../types'

export function PancakeQuoteDetails({ quote }: { quote: PancakeQuote }) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const sources = {
    CNY: 'CNY',
    manual: t('Manual'),
    wise: 'Wise',
    frankfurter: 'Frankfurter',
    legacy: 'USD',
  }
  return (
    <div className='space-y-2 text-sm tabular-nums'>
      {quote.environment === 'test' && (
        <p className='font-semibold'>{t('Test key · no wallet credit')}</p>
      )}
      <div className='flex flex-wrap justify-between gap-2'>
        {t('You Pay')}
        <strong>
          {formatOrderAmount(quote.price, quote.currency, locale)}
        </strong>
      </div>
      <div className='flex flex-wrap justify-between gap-2'>
        {t('Wallet credit')}
        <strong>{quote.credit}</strong>
      </div>
      {quote.exchange && (
        <div className='text-muted-foreground space-y-1 text-xs'>
          <p>
            1 {quote.currency} = {quote.rate} CNY · {sources[quote.source]}{' '}
            {quote.cached && t('Cached')} {quote.rate_date}
          </p>
          {quote.fetched_at && (
            <p>
              {t('Rate retrieved')} · {formatTimestampToDate(quote.fetched_at)}
            </p>
          )}
          <p>
            {t('CNY equivalent')} · {quote.cny} CNY
          </p>
        </div>
      )}
      <p className='text-muted-foreground text-xs'>
        {quote.tax_included
          ? t('Tax included')
          : t(
              'Tax may be added at checkout. Taxes and fees do not change your credit.'
            )}
      </p>
    </div>
  )
}
