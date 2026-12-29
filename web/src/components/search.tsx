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
import { SearchIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'

import { useFrontendStyle } from '@/context/frontend-style'
import { useSearch } from '@/context/search-provider'
import { cn } from '@/lib/utils'

import { Button } from './ui/button'

type SearchProps = {
  className?: string
  type?: React.HTMLInputTypeAttribute
  placeholder?: string
}

export function Search({ className = '', placeholder }: SearchProps) {
  const { t } = useTranslation()
  const team = useFrontendStyle().active === 'team'
  const { setOpen } = useSearch()
  const resolvedPlaceholder = placeholder ?? t('Search')
  return (
    <Button
      variant={team ? 'ghost' : 'outline'}
      className={cn(
        team
          ? 'text-muted-foreground relative h-8 w-8 min-w-8 shrink justify-start rounded-none border-0 px-2 text-sm font-normal shadow-none transition-colors hover:bg-transparent sm:w-40 md:w-52 xl:w-64 dark:hover:bg-transparent'
          : 'bg-muted/25 group text-muted-foreground hover:bg-accent relative h-8 w-full flex-1 justify-start rounded-md text-sm font-normal shadow-none sm:w-40 sm:pe-12 md:flex-none lg:w-52 xl:w-64',
        team &&
          'after:pointer-events-none after:absolute after:inset-x-0 after:bottom-0 after:h-px after:bg-linear-to-r after:from-foreground/40 after:to-transparent hover:after:from-foreground/70',
        className
      )}
      onClick={() => setOpen(true)}
      aria-label={resolvedPlaceholder}
    >
      <SearchIcon
        aria-hidden='true'
        size={16}
        className={
          team ? undefined : 'absolute start-1.5 top-1/2 -translate-y-1/2'
        }
      />
      <span className={team ? 'hidden truncate sm:inline' : 'ms-4'}>
        {resolvedPlaceholder}
      </span>
      <kbd
        className={
          team
            ? 'pointer-events-none ms-auto hidden items-center gap-1 font-mono text-[10px] font-medium select-none sm:flex'
            : 'bg-muted group-hover:bg-accent pointer-events-none absolute end-[0.3rem] top-[0.3rem] hidden h-5 items-center gap-1 rounded border px-1.5 font-mono text-[10px] font-medium opacity-100 select-none sm:flex'
        }
      >
        <span className='text-xs'>⌘</span>
        {t('K')}
      </kbd>
    </Button>
  )
}
