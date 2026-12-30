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
import { Loader2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Skeleton } from '@/components/ui/skeleton'
import { toIntlLocale } from '@/i18n/languages'
import { formatLocalCurrencyAmount, formatOrderAmount } from '@/lib/currency'

import { DEFAULT_DISCOUNT_RATE, PAYMENT_TYPES } from '../../constants'
import { formatCurrency, getPaymentIcon } from '../../lib'
import { supportsPancakeMethod } from '../../lib/pancake-currency'
import type { PancakeCheckoutProps, PaymentMethod } from '../../types'
import { PancakeBillingRegion } from '../pancake-billing-region'
import { PancakeExchangeDialog } from './pancake-exchange-dialog'

interface PaymentConfirmDialogProps extends Omit<
  PancakeCheckoutProps,
  'pancakeMethod'
> {
  open: boolean
  exchangeUserId?: number
  targetInTokens?: boolean
  onOpenChange: (open: boolean) => void
  onConfirm: () => void
  topupAmount: number
  paymentAmount: number
  paymentMethod: PaymentMethod | undefined
  calculating: boolean
  processing: boolean
  discountRate?: number
  usdExchangeRate?: number
}

export function PaymentConfirmDialog({
  onCheckout,
  onUseHosted,
  open,
  exchangeUserId,
  targetInTokens,
  onOpenChange,
  onConfirm,
  topupAmount,
  paymentAmount,
  paymentMethod,
  calculating,
  processing,
  discountRate = DEFAULT_DISCOUNT_RATE,
  usdExchangeRate = 1,
}: PaymentConfirmDialogProps) {
  const { t, i18n } = useTranslation()
  if (exchangeUserId !== undefined) {
    return open ? (
      <PancakeExchangeDialog
        pancakeMethod={paymentMethod?.pancakeMethod}
        onCheckout={onCheckout}
        onUseHosted={onUseHosted}
        key={exchangeUserId}
        userId={exchangeUserId}
        targetInTokens={targetInTokens}
        initialAmount={topupAmount}
        onOpenChange={onOpenChange}
      />
    ) : null
  }
  const pancake = paymentMethod?.type === PAYMENT_TYPES.WAFFO_PANCAKE
  const available = supportsPancakeMethod(
    paymentMethod?.pancakeMethod,
    'USD',
    paymentAmount
  )
  const hasDiscount = discountRate > 0 && discountRate < 1 && paymentAmount > 0
  const originalAmount = hasDiscount ? paymentAmount / discountRate : 0
  const discountAmount = hasDiscount ? originalAmount - paymentAmount : 0

  return (
    <AlertDialog
      open={open}
      onOpenChange={(next) => {
        if (!processing) onOpenChange(next)
      }}
    >
      <AlertDialogContent className='max-sm:w-[calc(100vw-1.5rem)] sm:max-w-md'>
        <AlertDialogHeader>
          <AlertDialogTitle className='text-xl font-semibold'>
            {t('Confirm Payment')}
          </AlertDialogTitle>
          <AlertDialogDescription>
            {t('Review your payment details')}
          </AlertDialogDescription>
        </AlertDialogHeader>

        <div className='space-y-3 py-3 sm:space-y-4 sm:py-4'>
          <div className='flex items-center justify-between'>
            <span className='text-muted-foreground text-sm'>
              {t('Topup Amount')}
            </span>
            <span className='text-lg font-semibold'>
              {formatLocalCurrencyAmount(topupAmount * usdExchangeRate, {
                digitsLarge: 2,
                digitsSmall: 2,
                abbreviate: false,
              })}
            </span>
          </div>

          <div className='flex items-center justify-between'>
            <span className='text-muted-foreground text-sm'>
              {t('You Pay')}
            </span>
            {calculating ? (
              <Skeleton className='h-6 w-24' />
            ) : (
              <div className='flex items-baseline gap-2'>
                <span className='text-2xl font-semibold'>
                  {pancake
                    ? formatOrderAmount(
                        paymentAmount.toFixed(2),
                        'USD',
                        toIntlLocale(i18n.resolvedLanguage || i18n.language)
                      )
                    : formatCurrency(paymentAmount)}
                </span>
                {hasDiscount && (
                  <span className='text-muted-foreground text-sm line-through'>
                    {formatCurrency(originalAmount)}
                  </span>
                )}
              </div>
            )}
          </div>

          {hasDiscount && !calculating && (
            <div className='bg-muted/50 rounded-lg p-3'>
              <div className='flex items-center justify-between text-sm'>
                <span className='text-muted-foreground'>{t('You save')}</span>
                <span className='font-semibold text-green-600'>
                  {formatCurrency(discountAmount)}
                </span>
              </div>
            </div>
          )}

          {paymentMethod?.pancakeMethod ? (
            <PancakeBillingRegion
              method={paymentMethod.pancakeMethod}
              available={available}
              processing={processing}
              onUseHosted={onUseHosted}
            />
          ) : (
            <div className='border-t pt-4'>
              <div className='flex items-center justify-between'>
                <span className='text-muted-foreground text-sm'>
                  {t('Payment Method')}
                </span>
                <div className='flex items-center gap-2'>
                  {getPaymentIcon(
                    paymentMethod?.type,
                    'h-4 w-4',
                    paymentMethod?.icon,
                    paymentMethod?.name
                  )}
                  <span className='font-medium'>{paymentMethod?.name}</span>
                </div>
              </div>
            </div>
          )}
        </div>

        <AlertDialogFooter className='grid grid-cols-2 gap-2 sm:flex'>
          <AlertDialogCancel disabled={processing}>
            {t('Cancel')}
          </AlertDialogCancel>
          <AlertDialogAction
            onClick={onConfirm}
            disabled={
              processing ||
              (pancake && (calculating || !available || paymentAmount <= 0))
            }
          >
            {processing && <Loader2 className='mr-2 h-4 w-4 animate-spin' />}
            {processing && paymentMethod?.pancakeMethod
              ? t('Preparing QR code…')
              : t('Confirm Payment')}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
