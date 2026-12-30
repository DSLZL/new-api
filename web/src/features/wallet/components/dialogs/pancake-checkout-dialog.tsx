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
import { useQuery } from '@tanstack/react-query'
import { Clock3, ExternalLink, RefreshCw } from 'lucide-react'
import { QRCodeSVG } from 'qrcode.react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'

import {
  WebPreview,
  WebPreviewBody,
} from '@/components/ai-elements/web-preview'
import { Dialog } from '@/components/dialog'
import { LoadingState } from '@/components/loading-state'
import { StatusBadge } from '@/components/status-badge'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { formatTimeStr } from '@/lib/format'

import { getUserBillingHistory, isApiSuccess } from '../../api'
import { PAYMENT_TYPES } from '../../constants'
import { getPaymentIcon } from '../../lib'
import { getStatusConfig } from '../../lib/billing'
import type { PancakeCheckout } from '../../types'

interface Props {
  checkout: PancakeCheckout
  inline?: boolean
  onClose: () => void
  onPaid: () => void
}

export function PancakeCheckoutDialog(props: Props) {
  const { t } = useTranslation()
  const { orderId, method, expiresAt, url, paymentCode, qrExpiresAt } =
    props.checkout
  const [expired, setExpired] = useState(false)
  const [qrExpired, setQrExpired] = useState(
    () => qrExpiresAt !== undefined && qrExpiresAt <= Date.now()
  )
  const [loading, setLoading] = useState(true)
  const { onPaid } = props
  useEffect(() => {
    const timer = setTimeout(
      () => setExpired(true),
      Math.max(0, expiresAt - Date.now())
    )
    return () => clearTimeout(timer)
  }, [expiresAt])

  // A channel's code can expire before the wallet order. Keep checking credit.
  useEffect(() => {
    if (!qrExpiresAt) return
    const timer = setTimeout(
      () => setQrExpired(true),
      Math.max(0, qrExpiresAt - Date.now())
    )
    return () => clearTimeout(timer)
  }, [qrExpiresAt])

  // The provider page and return URL cannot establish that quota was credited.
  const order = useQuery({
    queryKey: ['pancake-checkout', orderId],
    queryFn: async () => {
      const result = await getUserBillingHistory(1, 1, orderId)
      if (!isApiSuccess(result)) {
        throw new Error('Failed to load billing history')
      }
      return (
        result.data?.items.find(
          (item) =>
            item.trade_no === orderId &&
            item.payment_method === PAYMENT_TYPES.WAFFO_PANCAKE
        )?.status ?? 'pending'
      )
    },
    retry: false,
    meta: { errorToast: false },
    gcTime: 0,
    refetchInterval: (query) => {
      const status = query.state.data ?? 'pending'
      if (expired || (status !== 'pending' && status !== 'paid')) return false
      return query.state.error ? 15000 : 5000
    },
  })
  useEffect(() => {
    if (order.data === 'success') onPaid()
  }, [order.data, onPaid])

  let status = order.data ?? 'pending'
  if (expired && status === 'pending') status = 'expired'
  const badge = getStatusConfig(status)
  const frameUrl = !method && status === 'pending' ? url : undefined
  let title = 'Waffo Pancake'
  if (method === 'wechat') title = t('WeChat Pay')
  if (method === 'alipay') title = t('Alipay')
  const refresh = (
    <Button
      size='sm'
      variant='ghost'
      onClick={() => void order.refetch()}
      disabled={order.isFetching}
    >
      <RefreshCw className='size-4' />
      {t('Refresh')}
    </Button>
  )
  const statusBadge = (
    <StatusBadge
      label={t(badge.label)}
      variant={badge.variant}
      showDot
      copyable={false}
    />
  )
  const scan =
    method === 'wechat' ? t('Scan with WeChat Pay') : t('Scan with Alipay')
  if (
    method &&
    paymentCode &&
    qrExpiresAt &&
    !qrExpired &&
    status === 'pending'
  ) {
    return (
      <Dialog
        open
        onOpenChange={(open) => {
          if (!open) props.onClose()
        }}
        title={
          <span className='flex items-center justify-center gap-2'>
            <span aria-hidden>
              {getPaymentIcon(
                method === 'wechat' ? 'wxpay' : 'alipay',
                'size-6'
              )}
            </span>
            {scan}
          </span>
        }
        description={t('Valid until {{time}}', {
          time: formatTimeStr(new Date(qrExpiresAt)),
        })}
        contentClassName='w-[calc(100vw-2rem)] max-w-sm gap-4 sm:max-w-sm'
        headerClassName='items-center gap-2 pt-2 text-center'
        bodyClassName='flex flex-col items-center gap-4 pb-2'
      >
        <div className='rounded-2xl bg-white shadow-sm ring-1 ring-black/10'>
          <QRCodeSVG
            role='img'
            aria-label={scan}
            value={paymentCode}
            size={240}
            marginSize={4}
            level='M'
            className='size-[min(15rem,68vw,48dvh)] rounded-2xl'
          />
        </div>
        <div
          role='status'
          className='text-muted-foreground flex items-center gap-2 text-sm'
        >
          <Clock3 className='size-4' aria-hidden />
          {order.isError
            ? t('Failed to load billing history')
            : t('Waiting for payment')}
        </div>
      </Dialog>
    )
  }
  let checking =
    status === 'pending' && t('Checking this order. Please do not pay again.')
  if (method && status === 'pending') {
    checking = paymentCode
      ? t('Payment QR code expired')
      : t('Payment QR code unavailable. Checking this order.')
  }
  if (props.inline && !url && !method) {
    if (status === 'success') return null
    return (
      <Alert role='status' className='gap-2'>
        <AlertTitle className='flex flex-wrap items-center gap-2'>
          {title}
          {statusBadge}
        </AlertTitle>
        {(checking || order.isError) && (
          <AlertDescription>
            {order.isError ? t('Failed to load billing history') : checking}
          </AlertDescription>
        )}
        <div className='flex items-center justify-between'>
          {refresh}
          <Button size='sm' variant='ghost' onClick={props.onClose}>
            {t('Close')}
          </Button>
        </div>
      </Alert>
    )
  }
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) props.onClose()
      }}
      title={
        <span className='flex items-center gap-2'>
          <span aria-hidden>
            {getPaymentIcon(
              method === 'wechat'
                ? 'wxpay'
                : (method ?? PAYMENT_TYPES.WAFFO_PANCAKE),
              'size-5'
            )}
          </span>
          {title}
        </span>
      }
      description={orderId}
      descriptionClassName='truncate font-mono text-xs'
      headerClassName='pr-8'
      contentClassName='gap-3 max-sm:top-auto max-sm:bottom-0 max-sm:max-w-full max-sm:translate-y-0 max-sm:rounded-b-none sm:max-w-xl'
      contentHeight={frameUrl ? 'min(70dvh, 42rem)' : 'auto'}
      bodyClassName='h-full'
      footerClassName='flex-row items-center justify-between sm:justify-between sm:py-4'
      footer={
        <>
          {refresh}
          {frameUrl && (
            <Button
              size='sm'
              variant='outline'
              render={
                <a href={frameUrl} target='_blank' rel='noopener noreferrer' />
              }
            >
              {t('Open in new tab')}
              <ExternalLink className='size-4' />
            </Button>
          )}
        </>
      }
    >
      {order.isError && (
        <p className='text-destructive text-sm' role='alert'>
          {t('Failed to load billing history')}
        </p>
      )}
      {frameUrl ? (
        <WebPreview className='relative overflow-hidden bg-white'>
          {loading && (
            <LoadingState className='bg-background pointer-events-none absolute inset-0' />
          )}
          <WebPreviewBody
            title='Waffo Pancake'
            className='size-full border-0'
            referrerPolicy='no-referrer'
            src={frameUrl}
            onLoad={() => setLoading(false)}
          />
        </WebPreview>
      ) : (
        <div
          role='status'
          className='flex flex-col items-center gap-3 py-8 text-center'
        >
          {statusBadge}
          {checking && (
            <p className='text-muted-foreground text-sm'>{checking}</p>
          )}
        </div>
      )}
    </Dialog>
  )
}
