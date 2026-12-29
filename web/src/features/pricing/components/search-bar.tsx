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
import { Search, X } from 'lucide-react'
import { useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'

import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useFrontendStyle } from '@/context/frontend-style'
import { cn } from '@/lib/utils'
import { useAuthStore } from '@/stores/auth-store'

export interface SearchBarProps {
  value: string
  onChange: (value: string) => void
  onClear: () => void
  placeholder?: string
  className?: string
}

export function SearchBar(props: SearchBarProps) {
  const { t } = useTranslation()
  const inputRef = useRef<HTMLInputElement>(null)
  const team = useFrontendStyle().active === 'team'
  const hasConsoleSearch = useAuthStore(
    (state) => team && Boolean(state.auth.user)
  )

  useEffect(() => {
    function handleKeyDown(e: KeyboardEvent) {
      if (!hasConsoleSearch && (e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault()
        inputRef.current?.focus()
      }
      if (e.key === 'Escape' && document.activeElement === inputRef.current) {
        inputRef.current?.blur()
      }
    }
    document.addEventListener('keydown', handleKeyDown)
    return () => document.removeEventListener('keydown', handleKeyDown)
  }, [hasConsoleSearch])

  return (
    <div data-slot='model-search' className={cn('relative', props.className)}>
      <Search
        aria-hidden='true'
        className={cn(
          'text-muted-foreground/70 pointer-events-none absolute top-1/2 size-4 -translate-y-1/2',
          team ? 'left-2.5' : 'left-3.5'
        )}
      />
      <Input
        ref={inputRef}
        type='text'
        placeholder={props.placeholder || t('Search models...')}
        value={props.value}
        onChange={(e) => props.onChange(e.target.value)}
        className={
          team
            ? cn(
                'border-border/80 bg-muted/30 placeholder:text-muted-foreground/80 h-8 pl-8 text-sm placeholder:text-ellipsis',
                hasConsoleSearch || props.value ? 'pr-8' : 'pr-2 sm:pr-12'
              )
            : 'border-border/60 bg-background hover:border-border h-10 w-full rounded-lg border pr-16 pl-10 text-sm'
        }
        aria-label={t('Search models')}
      />
      <div className='absolute top-1/2 right-1 flex -translate-y-1/2 items-center gap-1'>
        {props.value ? (
          <Button
            variant='ghost'
            size='icon'
            onClick={() => {
              props.onClear()
              inputRef.current?.focus()
            }}
            className='text-muted-foreground/60 hover:text-foreground size-7'
            aria-label={t('Clear search')}
          >
            <X className='size-4' />
          </Button>
        ) : null}
        {!props.value && !hasConsoleSearch && (
          <kbd className='bg-muted text-muted-foreground pointer-events-none hidden rounded border px-1.5 py-0.5 font-mono text-[10px] sm:inline-block'>
            ⌘K
          </kbd>
        )}
      </div>
    </div>
  )
}
