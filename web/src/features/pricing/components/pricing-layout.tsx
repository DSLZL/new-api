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
import { Outlet } from '@tanstack/react-router'
import { useEffect } from 'react'

import { AuthenticatedLayout, PublicLayout } from '@/components/layout'
import { useFrontendStyle } from '@/context/frontend-style'
import { getCookie, removeCookie } from '@/lib/cookies'
import { useAuthStore } from '@/stores/auth-store'

export function PricingLayout() {
  const team = useFrontendStyle().active === 'team'
  const signedIn = useAuthStore((state) => Boolean(state.auth.user))
  const showConsole = team && signedIn

  useEffect(() => {
    // The next console visit starts expanded, even after entering with a collapsed rail.
    if (showConsole && getCookie('sidebar_state') === 'false') {
      removeCookie('sidebar_state')
    }
  }, [showConsole])

  if (!showConsole) {
    return (
      <PublicLayout showMainContainer={false}>
        <main
          className={
            team
              ? 'pt-16 [--pricing-toolbar-top:4rem] sm:pt-20'
              : 'pt-16 [--pricing-toolbar-top:5rem] sm:pt-20'
          }
        >
          <Outlet />
        </main>
      </PublicLayout>
    )
  }

  return (
    <AuthenticatedLayout temporarySidebar>
      <div
        data-slot='pricing-scroll'
        className='min-h-0 flex-1 overflow-auto [--pricing-toolbar-top:0px]'
      >
        <Outlet />
      </div>
    </AuthenticatedLayout>
  )
}
