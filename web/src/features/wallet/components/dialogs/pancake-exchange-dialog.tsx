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
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { Dialog } from '@/components/dialog'
import { Button } from '@/components/ui/button'
import { Combobox } from '@/components/ui/combobox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

import { calculateWaffoPancakeAmount, isApiSuccess } from '../../api'
import { useWaffoPancakePayment } from '../../hooks/use-waffo-pancake-payment'
import { preferredPancakeCurrency } from '../../lib/pancake-currency'
import { getPaymentErrorTranslation } from '../../lib/payment'
import type { PancakeInput, PancakePreview } from '../../types'
import { PancakeQuoteDetails } from '../pancake-quote-details'

interface Props {
  userId: number
  initialAmount: number
  targetInTokens?: boolean
  onOpenChange: (open: boolean) => void
}

export function PancakeExchangeDialog({
  userId,
  initialAmount,
  targetInTokens,
  onOpenChange,
}: Props) {
  const { t } = useTranslation()
  const { processing, processWaffoPancakePayment } = useWaffoPancakePayment()
  const [currencies, setCurrencies] = useState<string[]>([])
  const [input, setInput] = useState<PancakeInput>({
    direction: 'target',
    currency: '',
    value: initialAmount ? String(initialAmount) : '',
  })
  const [preview, setPreview] = useState<PancakePreview>()
  const [error, setError] = useState('')
  const [retry, setRetry] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    async function load() {
      try {
        const response = await calculateWaffoPancakeAmount(
          { direction: 'currencies' },
          controller.signal
        )
        if (controller.signal.aborted) return
        const data = response.data
        if (
          !isApiSuccess(response) ||
          !data ||
          typeof data === 'string' ||
          !data.currencies.length
        ) {
          setError(
            getPaymentErrorTranslation(response) ??
              t('Failed to fetch the catalog')
          )
          return
        }
        setPreview(undefined)
        setError('')
        setCurrencies(data.currencies)
        setInput((prev) => ({
          ...prev,
          currency: preferredPancakeCurrency(
            data.currencies,
            data.country,
            navigator.languages,
            userId
          ),
        }))
      } catch {
        if (!controller.signal.aborted) {
          setError(t('Failed to fetch the catalog'))
        }
      }
    }
    void load()
    return () => controller.abort()
  }, [userId, retry, t])

  useEffect(() => {
    if (!input.currency || !input.value) return
    const controller = new AbortController()
    const timer = setTimeout(async () => {
      try {
        const response = await calculateWaffoPancakeAmount(
          input,
          controller.signal
        )
        if (controller.signal.aborted) return
        if (
          isApiSuccess(response) &&
          response.data &&
          typeof response.data !== 'string'
        ) {
          setPreview(response.data)
        } else {
          setError(
            getPaymentErrorTranslation(response) ?? t('Invalid top-up amount')
          )
        }
      } catch {
        if (!controller.signal.aborted) setError(t('Payment request failed'))
      }
    }, 350)
    return () => {
      clearTimeout(timer)
      controller.abort()
    }
  }, [input, t])

  function change(fields: Partial<PancakeInput>) {
    setPreview(undefined)
    setError('')
    setInput((prev) => ({ ...prev, ...fields }))
  }

  const target = input.direction === 'target'
  const targetAmount = targetInTokens
    ? preview?.quote.quota
    : preview?.quote.credit
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!processing) onOpenChange(open)
      }}
      title={t('Confirm Payment')}
      description={t('You have 30 minutes to pay after creating the order.')}
      contentClassName='sm:max-w-md'
      footer={
        <>
          <Button
            variant='outline'
            disabled={processing}
            onClick={() => onOpenChange(false)}
          >
            {t('Cancel')}
          </Button>
          <Button
            disabled={!preview || processing}
            onClick={async () => {
              if (!preview) return
              let changedQuote = false
              const success = await processWaffoPancakePayment(
                { ...input, confirmation: preview.confirmation },
                (changed) => {
                  changedQuote = true
                  setPreview(changed)
                  setError(t('Payment quote changed. Please confirm again.'))
                }
              )
              if (success) {
                onOpenChange(false)
              } else if (!changedQuote) {
                setPreview(undefined)
                setError(t('Payment request failed'))
              }
            }}
          >
            {t('Confirm Payment')}
          </Button>
        </>
      }
    >
      <div className='space-y-4'>
        <div className='grid grid-cols-2 gap-2'>
          <Button
            variant={target ? 'outline' : 'default'}
            aria-pressed={!target}
            disabled={processing}
            onClick={() => {
              if (target) {
                change({ direction: 'pay', value: preview?.quote.price ?? '' })
              }
            }}
          >
            {t('You Pay')}
          </Button>
          <Button
            variant={target ? 'default' : 'outline'}
            aria-pressed={target}
            disabled={processing}
            onClick={() => {
              if (!target) {
                change({
                  direction: 'target',
                  value: String(targetAmount ?? ''),
                })
              }
            }}
          >
            {t('Wallet credit')}
          </Button>
        </div>
        <div className='grid grid-cols-[1fr_7rem] gap-3'>
          <div className='grid gap-1.5'>
            <Label htmlFor='pancake-amount'>
              {target
                ? t('Wallet credit')
                : `${t('You Pay')} ${input.currency}`}
            </Label>
            <Input
              id='pancake-amount'
              inputMode='decimal'
              maxLength={33}
              value={input.value}
              disabled={processing}
              onChange={(e) =>
                change({ value: e.target.value.replace(',', '.') })
              }
            />
          </div>
          <div className='grid gap-1.5'>
            <Label htmlFor='pancake-currency'>{t('Currency')}</Label>
            <Combobox
              id='pancake-currency'
              aria-label={t('Currency')}
              disabled={processing || currencies.length < 2}
              options={currencies.map((value) => ({ label: value, value }))}
              value={input.currency}
              onValueChange={(currency) => {
                if (!currency || !currencies.includes(currency)) return
                change({ currency })
                if (userId) {
                  try {
                    localStorage.setItem(`pancake.currency.${userId}`, currency)
                  } catch {
                    // The current selection still works without persistent storage.
                  }
                }
              }}
            />
          </div>
        </div>
        {error && (
          <div role='alert' className='text-destructive text-sm'>
            {error}
            {!preview && (
              <Button
                size='sm'
                variant='link'
                onClick={() => {
                  setCurrencies([])
                  change({ currency: '' })
                  setRetry((n) => n + 1)
                }}
              >
                {t('Retry')}
              </Button>
            )}
          </div>
        )}
        <div aria-live='polite' className='bg-muted/50 rounded-lg p-3'>
          {preview && <PancakeQuoteDetails quote={preview.quote} />}
          {!preview && !error && (
            <p className='text-muted-foreground text-sm'>
              {input.value ? t('Loading...') : t('Enter an amount')}
            </p>
          )}
        </div>
      </div>
    </Dialog>
  )
}
