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
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  frontendStylesQuery,
  type FrontendStyle,
} from '@/context/frontend-style'
import { api } from '@/lib/api'
import { handleServerError } from '@/lib/handle-server-error'
import { requireServerSuccess } from '@/lib/server-error-message'

import {
  SettingsControlGroup,
  SettingsSwitchField,
} from '../components/settings-form-layout'
import { SettingsPageFormActions } from '../components/settings-page-context'
import { SettingsSection } from '../components/settings-section'

type FrontendConfig = {
  default_style: FrontendStyle
  allow_all: boolean
}

const adminStylesKey = ['frontend', 'admin', 'styles'] as const

export function FrontendStylesSection() {
  const { t } = useTranslation()
  const client = useQueryClient()
  const [draft, setDraft] = useState<FrontendConfig | null>(null)
  const query = useQuery({
    queryKey: adminStylesKey,
    queryFn: async () => {
      const res = await api.get('/api/frontend/admin/styles')
      return (requireServerSuccess(res.data) as { data: FrontendConfig }).data
    },
  })
  const save = useMutation({
    mutationFn: async (config: FrontendConfig) => {
      const res = await api.put('/api/frontend/admin/config', {
        default_style: config.default_style,
        allow_all: config.allow_all,
        enabled_styles: config.allow_all ? [] : [config.default_style],
      })
      return (requireServerSuccess(res.data) as { data: FrontendConfig }).data
    },
    onSuccess: (updated) => {
      client.setQueryData(adminStylesKey, updated)
      setDraft(null)
      void client.invalidateQueries({ queryKey: frontendStylesQuery.queryKey })
      toast.success(t('Frontend style settings saved'))
    },
    onError: (error) =>
      handleServerError(error, t('Failed to save frontend style settings')),
  })

  if (query.isPending) return <LoadingState />
  if (!query.data) return <ErrorState onRetry={() => void query.refetch()} />
  const config = draft ?? query.data
  const layouts = [
    { value: 'team', label: t('Team layout') },
    { value: 'default', label: t('Classic layout') },
  ] as const

  return (
    <SettingsSection title={t('Frontend Styles')}>
      <SettingsPageFormActions
        onSave={() => save.mutate(config)}
        isSaving={save.isPending}
        isSaveDisabled={!draft}
      />
      <SettingsControlGroup>
        <div className='flex flex-col gap-3 py-2 sm:flex-row sm:items-center sm:justify-between'>
          <Label htmlFor='default-frontend-style'>
            {t('Site default frontend style')}
          </Label>
          <Select
            items={layouts}
            value={config.default_style}
            disabled={save.isPending}
            onValueChange={(value) => {
              if (value) setDraft({ ...config, default_style: value })
            }}
          >
            <SelectTrigger
              id='default-frontend-style'
              className='w-full sm:w-56'
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent alignItemWithTrigger={false}>
              {layouts.map(({ value, label }) => (
                <SelectItem key={value} value={value}>
                  {label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <SettingsSwitchField
          controlId='allow-all-frontend-styles'
          label={t('Allow personal layout switching')}
          description={t(
            'Visitors can choose a layout for this browser. Turn this off to apply the site default to everyone.'
          )}
          checked={config.allow_all}
          disabled={save.isPending}
          onCheckedChange={(checked) =>
            setDraft({ ...config, allow_all: checked })
          }
        />
      </SettingsControlGroup>
    </SettingsSection>
  )
}
