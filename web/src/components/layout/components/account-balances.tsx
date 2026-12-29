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
import { Link } from '@tanstack/react-router'
import { useTranslation } from 'react-i18next'

import { formatQuota } from '@/lib/format'
import { useAuthStore } from '@/stores/auth-store'

type AccountBalancesProps = {
  isWalletVisible: boolean
}

export function AccountBalances(props: AccountBalancesProps) {
  const { t } = useTranslation()
  const user = useAuthStore((state) => state.auth.user)
  if (!user) return null

  const balance = user.quota == null ? '—' : formatQuota(user.quota)
  const rechargeLabel = `${t('Recharge')} ${balance}`

  return (
    <dl className='text-xs leading-4 tabular-nums sm:ms-2 sm:text-sm'>
      <div
        data-slot='account-balance'
        className='flex flex-col items-center sm:flex-row sm:items-baseline sm:gap-1.5'
      >
        <dt className='text-muted-foreground max-w-14 truncate sm:max-w-none'>
          {t('Balance')}
        </dt>
        <dd className='max-w-14 font-medium min-[360px]:max-w-20 sm:max-w-28'>
          {props.isWalletVisible && user.quota != null ? (
            <Link
              to='/wallet'
              hash='wallet-add-funds'
              title={rechargeLabel}
              aria-label={rechargeLabel}
              className='hover:text-primary focus-visible:text-primary -mt-2 block min-w-6 truncate rounded-sm pt-2 text-end underline-offset-2 hover:underline focus-visible:underline sm:-my-1 sm:py-1'
            >
              {balance}
            </Link>
          ) : (
            <span className='block truncate' title={balance}>
              {balance}
            </span>
          )}
        </dd>
      </div>
    </dl>
  )
}
