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
import i18next from 'i18next'
import { useState, useCallback, useEffect, useRef } from 'react'
import { toast } from 'sonner'

import { useIsMobile } from '@/hooks/use-mobile'
import { handleServerError } from '@/lib/handle-server-error'

import { requestWaffoPancakePayment, isApiSuccess } from '../api'
import { getPaymentErrorTranslation } from '../lib'
import type {
  PancakeCheckout,
  PancakeMethod,
  PancakePreview,
  WaffoPancakePaymentRequest,
} from '../types'

const checkoutOrigins = new Set([
  'https://pancake.waffo.ai',
  'https://cashier.waffo.com',
  'https://cashier-sandbox.waffo.com',
])

function isSafeCheckoutUrl(value: string): boolean {
  try {
    const u = new URL(value)
    return (
      u.protocol === 'https:' &&
      !u.username &&
      !u.password &&
      u.origin !== window.location.origin &&
      checkoutOrigins.has(u.origin)
    )
  } catch {
    return false
  }
}

// Only request an external app for known payment payloads. Never navigate to
// a QR's web address, or treat an arbitrary scheme as an app launch.
function paymentAppUrl(method: PancakeMethod, code: string) {
  if (method === 'wechat') {
    return /^weixin:\/\/wxpay\/bizpayurl\?pr=[\w-]+$/.test(code)
      ? code
      : undefined
  }
  if (
    /^[a-zA-Z0-9_-]{6,128}$/.test(code) ||
    /^https:\/\/(?:qr\.alipay(?:plus)?\.com|global\.alipay\.com)\/[\w-]+(?:\?[^\s#]*)?$/.test(
      code
    ) ||
    /^000201[\x20-\x7e]+6304[0-9a-f]{4}$/i.test(code)
  ) {
    return `alipays://platformapi/startapp?appId=10000007&actionType=route&qrcode=${encodeURIComponent(code)}`
  }
}

function getErrorMessage(message: string | undefined, data: unknown): string {
  if (typeof data === 'string' && data.trim()) {
    return data
  }

  return (
    (message && message !== 'success' ? message : undefined) ||
    i18next.t('Payment request failed')
  )
}

export function usePancakeCheckout(userId: number) {
  const isMobile = useIsMobile()
  const sameTab =
    isMobile || window.matchMedia('(hover: none) and (pointer: coarse)').matches
  const [checkout, setCheckout] = useState<PancakeCheckout>()
  const key = `wallet:pancake:${userId}`

  useEffect(() => {
    function resume(event?: PageTransitionEvent) {
      if (event && !event.persisted) return
      let pending: PancakeCheckout | undefined
      try {
        const raw = sessionStorage.getItem(key)
        if (raw) {
          const { orderId, expiresAt } = JSON.parse(raw)
          if (
            typeof orderId === 'string' &&
            orderId &&
            Number.isFinite(expiresAt) &&
            expiresAt > Date.now()
          ) {
            // A return can only resume a lookup, never reopen a URL or mark a payment successful.
            pending = { orderId, expiresAt }
          } else {
            sessionStorage.removeItem(key)
          }
        }
      } catch {
        // Storage may be blocked by the browser.
      }
      setCheckout((active) =>
        active && active.orderId === pending?.orderId ? active : pending
      )
    }
    resume()
    window.addEventListener('pageshow', resume)
    return () => window.removeEventListener('pageshow', resume)
  }, [key])

  function onCheckout(order: PancakeCheckout) {
    const { url, orderId, expiresAt, method, paymentCode } = order
    if (method || !url || !sameTab) {
      setCheckout(order)
      if (!sameTab || !method || !paymentCode) return
    }
    try {
      sessionStorage.setItem(key, JSON.stringify({ orderId, expiresAt }))
    } catch {
      // Checkout still works without storage. The wallet refreshes on load.
    }
    if (method && paymentCode) {
      const appUrl = paymentAppUrl(method, paymentCode)
      if (appUrl) {
        try {
          window.location.assign(appUrl)
        } catch {
          // Some browsers block app launches. Keep the same QR visible.
        }
      }
    } else if (!method && url) {
      window.location.assign(url)
    }
  }

  function closeCheckout() {
    setCheckout(undefined)
    try {
      sessionStorage.removeItem(key)
    } catch {
      // The browser may deny storage access.
    }
  }

  return { checkout, onCheckout, closeCheckout, sameTab }
}

export function useWaffoPancakePayment(
  onCheckout: (checkout: PancakeCheckout) => void,
  method?: PancakeMethod
) {
  const [processing, setProcessing] = useState(false)
  const busy = useRef(false)

  const processWaffoPancakePayment = useCallback(
    async (
      request: number | WaffoPancakePaymentRequest,
      onChange?: (preview: PancakePreview) => void
    ) => {
      if (busy.current) return false
      busy.current = true
      setProcessing(true)

      try {
        const input =
          typeof request === 'number'
            ? { amount: Math.floor(request) }
            : request
        const response = await requestWaffoPancakePayment(
          method
            ? {
                ...input,
                checkout_method: method,
                billing_country: 'CN',
                inline_qr: true,
              }
            : input
        )
        if (
          onChange &&
          response.data &&
          typeof response.data === 'object' &&
          'quote' in response.data
        ) {
          onChange(response.data)
          return false
        }

        if (isApiSuccess(response)) {
          const data = response.data
          if (
            data &&
            typeof data === 'object' &&
            'order_id' in data &&
            data.order_id
          ) {
            const url = data.checkout_pending ? undefined : data.checkout_url
            const expiresAt =
              typeof data.expires_at === 'string'
                ? Date.parse(data.expires_at)
                : Number(data.expires_at) * 1000
            if (Number.isFinite(expiresAt) && expiresAt > Date.now()) {
              const order = { orderId: data.order_id, expiresAt, method }
              if (data.checkout_pending) {
                onCheckout(order)
                return true
              }
              if (
                method &&
                typeof data.payment_code === 'string' &&
                data.payment_code.length > 0 &&
                data.payment_code.length <= 2048
              ) {
                const qrExpiresAt = Math.min(
                  expiresAt,
                  Number(data.qr_expires_at) * 1000
                )
                if (qrExpiresAt > Date.now()) {
                  onCheckout({
                    ...order,
                    paymentCode: data.payment_code,
                    qrExpiresAt,
                  })
                } else {
                  onCheckout(order)
                }
                return true
              }
              if (!method && url && isSafeCheckoutUrl(url)) {
                onCheckout({ ...order, url })
                return true
              }
            }
          }
          toast.error(i18next.t('Invalid payment redirect URL'))
          return false
        }

        handleServerError(response, undefined, {
          title:
            getPaymentErrorTranslation(response) ??
            getErrorMessage(response.message, response.data),
        })
        return false
      } catch (_error) {
        handleServerError(_error, i18next.t('Payment request failed'))
        return false
      } finally {
        busy.current = false
        setProcessing(false)
      }
    },
    [method, onCheckout]
  )

  return { processing, processWaffoPancakePayment }
}
