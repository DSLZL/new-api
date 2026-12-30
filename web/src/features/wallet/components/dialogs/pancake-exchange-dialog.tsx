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
import { useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { Dialog } from '@/components/dialog'
import { Button } from '@/components/ui/button'
import { Combobox } from '@/components/ui/combobox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

import {
  calculateWaffoPancakeAmount,
  isApiSuccess,
  pancakeCurrenciesQuery,
} from '../../api'
import { useWaffoPancakePayment } from '../../hooks/use-waffo-pancake-payment'
import {
  preferredPancakeCurrency,
  supportsPancakeMethod,
} from '../../lib/pancake-currency'
import { getPaymentErrorTranslation } from '../../lib/payment'
import type {
  PancakeCheckoutProps,
  PancakeInput,
  PancakePreview,
} from '../../types'
import { PancakeBillingRegion } from '../pancake-billing-region'
import { PancakeQuoteDetails } from '../pancake-quote-details'

interface Props extends PancakeCheckoutProps {
  userId: number
  initialAmount: number
  targetInTokens?: boolean
  onOpenChange: (open: boolean) => void
}

export function PancakeExchangeDialog({
  pancakeMethod,
  onUseHosted,
  onCheckout,
  userId,
  initialAmount,
  targetInTokens,
  onOpenChange,
}: Props) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const { processing, processWaffoPancakePayment } = useWaffoPancakePayment(
    onCheckout,
    pancakeMethod
  )
  const [currencies, setCurrencies] = useState<string[]>([])
  const [input, setInput] = useState<PancakeInput>({
    direction: 'target',
    currency: '',
    value: initialAmount ? String(initialAmount) : '',
  })
  const [preview, setPreview] = useState<PancakePreview>()
  const [typing, setTyping] = useState(false)
  const [error, setError] = useState('')
  const [retry, setRetry] = useState(0)

  useEffect(() => {
    let cancelled = false
    async function load() {
      try {
        const data = await queryClient.fetchQuery(
          pancakeCurrenciesQuery(userId)
        )
        if (cancelled) return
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
      } catch (err) {
        if (!cancelled) {
          setError(
            getPaymentErrorTranslation(
              err instanceof Error ? err.cause : undefined
            ) ?? t('Failed to fetch the catalog')
          )
        }
      }
    }
    void load()
    return () => {
      cancelled = true
    }
  }, [queryClient, userId, retry, t])

  useEffect(() => {
    if (!input.currency || !input.value) return
    const controller = new AbortController()
    async function quote() {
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
    }
    let timer: ReturnType<typeof setTimeout> | undefined
    if (typing) timer = setTimeout(quote, 350)
    else void quote()
    return () => {
      clearTimeout(timer)
      controller.abort()
    }
  }, [input, typing, t])

  function change(fields: Partial<PancakeInput>) {
    setTyping(fields.value !== undefined && !fields.direction)
    setPreview(undefined)
    setError('')
    setInput((prev) => ({ ...prev, ...fields }))
  }

  const target = input.direction === 'target'
  const available = supportsPancakeMethod(
    pancakeMethod,
    input.currency,
    Number(preview?.quote.price ?? 0)
  )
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
      description={
        pancakeMethod
          ? t('Review your payment details')
          : t('You have 30 minutes to pay after creating the order.')
      }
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
            disabled={!preview || processing || !available}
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
                void queryClient.invalidateQueries(
                  pancakeCurrenciesQuery(userId)
                )
                setPreview(undefined)
                setError(t('Payment request failed'))
              }
            }}
          >
            {processing && pancakeMethod
              ? t('Preparing QR code…')
              : t('Confirm Payment')}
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
        {pancakeMethod && input.currency && (
          <PancakeBillingRegion
            method={pancakeMethod}
            available={available}
            processing={processing}
            onUseHosted={onUseHosted}
          />
        )}
        {error && (
          <div role='alert' className='text-destructive text-sm'>
            {error}
            {!preview && (
              <Button
                size='sm'
                variant='link'
                onClick={() => {
                  void queryClient.invalidateQueries(
                    pancakeCurrenciesQuery(userId)
                  )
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
