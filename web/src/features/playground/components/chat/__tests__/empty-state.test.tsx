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
import { act, render, screen, within } from '@testing-library/react'
import { createInstance } from 'i18next'
import { I18nextProvider } from 'react-i18next'
import { expect, it } from 'vitest'

import zhTW from '@/i18n/locales/zh-TW.json'
import zhCN from '@/i18n/locales/zh.json'

import { PlaygroundChat } from '../playground-chat'

it('centers the empty conversation in its available height without suggestions or helper text', () => {
  render(<PlaygroundChat messages={[]} />)
  const log = screen.getByRole('log')
  const heading = within(log).getByRole('heading', {
    name: 'Start a conversation',
  })
  expect(heading.closest('.place-items-center')).toHaveClass(
    'grid',
    'min-h-full'
  )
  expect(log.textContent).toBe(heading.textContent)
  expect(
    within(log).queryByRole('button', {
      name: /Analyze data|Summarize text|Code|Get advice/,
    })
  ).not.toBeInTheDocument()
})

it('shows the empty title only after previous messages finish loading', () => {
  const view = render(<PlaygroundChat messages={[]} isLoadingMessages />)
  expect(screen.getByText('Loading conversation...')).toBeVisible()
  expect(screen.queryByRole('heading')).not.toBeInTheDocument()
  view.rerender(<PlaygroundChat messages={[]} />)
  expect(screen.getByRole('heading')).toBeVisible()
  view.rerender(
    <PlaygroundChat
      messages={[
        { key: '1', from: 'user', versions: [{ id: '1', content: 'Hello' }] },
      ]}
    />
  )
  expect(screen.queryByRole('heading')).not.toBeInTheDocument()
  expect(screen.getByRole('log')).toHaveTextContent('Hello')
})

it('updates the short Chinese chat heading when switching languages', async () => {
  const i18n = createInstance()
  await i18n.init({ lng: 'zhCN', resources: { zhCN, zhTW } })
  render(
    <I18nextProvider i18n={i18n}>
      <PlaygroundChat messages={[]} />
    </I18nextProvider>
  )
  expect(screen.getByRole('heading', { name: '开始一场对话' })).toBeVisible()
  await act(() => i18n.changeLanguage('zhTW'))
  expect(screen.getByRole('heading', { name: '開始一場對話' })).toBeVisible()
})
