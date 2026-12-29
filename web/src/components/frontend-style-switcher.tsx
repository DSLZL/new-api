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
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { LayoutTemplate } from 'lucide-react'
import { useTranslation } from 'react-i18next'

import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import {
  frontendStylesQuery,
  useFrontendStyle,
  type FrontendStyle,
} from '@/context/frontend-style'
import { api } from '@/lib/api'
import { handleServerError } from '@/lib/handle-server-error'
import { requireServerSuccess } from '@/lib/server-error-message'

export function FrontendStyleSwitcher() {
  const { t } = useTranslation()
  const { active, styles } = useFrontendStyle()
  const client = useQueryClient()
  const selection = useMutation({
    mutationFn: async (id: FrontendStyle) => {
      const res = await api.post('/api/frontend/select', { id })
      requireServerSuccess(res.data)
      return id
    },
    onSuccess: (id) => {
      client.setQueryData(frontendStylesQuery.queryKey, { active: id, styles })
    },
    onError: (error) => {
      handleServerError(error, t('Failed to switch frontend style'))
      void client.invalidateQueries({ queryKey: frontendStylesQuery.queryKey })
    },
  })

  if (styles.length < 2) return null
  return (
    <DropdownMenu modal={false}>
      <DropdownMenuTrigger
        render={
          <Button
            type='button'
            variant='ghost'
            size='icon'
            className='size-8'
            aria-label={t('Switch frontend style')}
            title={t('Switch frontend style')}
            disabled={selection.isPending}
          />
        }
      >
        <LayoutTemplate className='size-[1.2rem]' aria-hidden='true' />
      </DropdownMenuTrigger>
      <DropdownMenuContent align='end'>
        <DropdownMenuRadioGroup
          value={active}
          onValueChange={(id) => {
            if (id !== active) selection.mutate(id)
          }}
        >
          {styles.map(({ id }) => (
            <DropdownMenuRadioItem key={id} value={id} closeOnClick>
              {id === 'team' ? t('Team layout') : t('Classic layout')}
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
