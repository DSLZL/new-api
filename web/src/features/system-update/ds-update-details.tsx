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

import { Button } from '@/components/ui/button'
import { formatTimestampToDate } from '@/lib/format'

import type { useSystemUpdate } from './use-system-update'

type DSUpdate = NonNullable<ReturnType<typeof useSystemUpdate>['ds']>

export function DSUpdateDetails(props: { ds: DSUpdate }) {
  const { t } = useTranslation()
  const ds = props.ds
  const latest = ds.status?.published
  const attempt = ds.status?.attempt
  const sync = {
    noop: t('Up to date'),
    verified: t('Verified'),
    published: t('Published'),
    blocked: t('Review required'),
    retry: t('Retry pending'),
    reconcile: t('Review required'),
    merging: t('Syncing'),
    publishing: t('Publishing'),
  }
  const availabilityText = {
    available: t('DS update available'),
    current: t('Up to date'),
    unknown: t('DS update status unknown'),
  }
  const rows = [
    [t('Current version'), ds.buildVersion],
    [t('Latest version'), latest?.tag],
  ]
  if (ds.root) {
    rows.push(
      [t('Running commit'), ds.revision],
      [t('Published commit'), latest?.revision],
      [t('Recorded image digest'), ds.status?.installed?.digest],
      [t('Published image digest'), latest?.digest],
      [t('Upstream target'), ds.status?.target.tag],
      [t('Sync status'), attempt && sync[attempt.result]],
      [
        t('Last checked'),
        ds.status &&
          formatTimestampToDate(
            Date.parse(ds.status.last_checked_at),
            'milliseconds'
          ),
      ]
    )
  }

  return (
    <section className='space-y-3 rounded-lg border p-4'>
      <h3 className='font-semibold'>{t('DS builds')}</h3>
      <dl className='grid min-w-0 gap-3 text-sm sm:grid-cols-2'>
        {rows.map(([label, value]) => (
          <div className='min-w-0' key={label}>
            <dt className='text-muted-foreground'>{label}</dt>
            <dd className='font-medium break-all'>
              {value && /^[a-f0-9]{40}$/.test(value) ? (
                <a
                  className='underline underline-offset-4'
                  href={`https://github.com/DSLZL/new-api/commit/${value}`}
                  title={value}
                  target='_blank'
                  rel='noopener noreferrer'
                >
                  {value.slice(0, 9)}
                </a>
              ) : (
                value || t('Unknown')
              )}
            </dd>
          </div>
        ))}
      </dl>
      <p role='status' aria-live='polite' className='text-sm'>
        {availabilityText[ds.availability]}
      </p>
      {ds.availability === 'available' && (
        <Button
          type='button'
          variant='outline'
          size='sm'
          onClick={() => ds.setIgnored(!ds.ignored)}
        >
          {ds.ignored ? t('Restore DS reminders') : t('Ignore this DS build')}
        </Button>
      )}
      {ds.root && attempt?.pr && (
        <Button
          variant='link'
          role='link'
          nativeButton={false}
          render={
            <a
              href={`https://github.com/DSLZL/new-api/pull/${attempt.pr}`}
              target='_blank'
              rel='noopener noreferrer'
            />
          }
        >
          {t('View repair PR')}
        </Button>
      )}
    </section>
  )
}
