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
import { UserPlus } from 'lucide-react'
import { useTranslation } from 'react-i18next'

import { ConfigDrawer } from '@/components/config-drawer'
import { FrontendStyleSwitcher } from '@/components/frontend-style-switcher'
import { LanguageSwitcher } from '@/components/language-switcher'
import { NotificationPopover } from '@/components/notification-popover'
import { ProfileDropdown } from '@/components/profile-dropdown'
import { Search } from '@/components/search'
import { Button } from '@/components/ui/button'
import { useFrontendStyle } from '@/context/frontend-style'
import { SystemUpdateAction } from '@/features/system-update/system-update-action'
import { WALLET_REFERRALS_ID } from '@/features/wallet/constants'
import { useNotifications } from '@/hooks/use-notifications'
import { useIsSidebarModuleVisible } from '@/hooks/use-sidebar-config'
import { useTopNavLinks } from '@/hooks/use-top-nav-links'

import { defaultTopNavLinks } from '../config/top-nav.config'
import type { TopNavLink } from '../types'
import { AccountBalances } from './account-balances'
import { Header } from './header'
import { SystemBrand } from './system-brand'
import { TopNav } from './top-nav'

/**
 * General application Header component
 * Integrates navigation bar, search, configuration and profile functions
 *
 * @example
 * // Basic usage
 * <AppHeader />
 *
 * @example
 * // Custom navigation links
 * <AppHeader navLinks={customLinks} />
 *
 * @example
 * // Hide navigation bar and search box
 * <AppHeader showTopNav={false} showSearch={false} />
 *
 * @example
 * // Fully customize left and right content
 * <AppHeader
 *   leftContent={<CustomLeft />}
 *   rightContent={<CustomRight />}
 * />
 */
type AppHeaderProps = {
  /**
   * Custom navigation links, uses default global navigation or dynamically generated from backend if not provided
   */
  navLinks?: TopNavLink[]
  /**
   * Whether to show top navigation bar
   * @default true
   */
  showTopNav?: boolean
  /**
   * Left content, overrides TopNav if provided
   */
  leftContent?: React.ReactNode
  /**
   * Whether to show search box
   * @default true
   */
  showSearch?: boolean
  /**
   * Custom right content, overrides default right content if provided
   */
  rightContent?: React.ReactNode
  /**
   * Whether to show notification button
   * @default true
   */
  showNotifications?: boolean
  /**
   * Whether to show config drawer
   * @default true
   */
  showConfigDrawer?: boolean
  /**
   * Whether to show profile dropdown
   * @default true
   */
  showProfileDropdown?: boolean
}

export function AppHeader({
  navLinks = defaultTopNavLinks,
  showTopNav = true,
  leftContent,
  showSearch = true,
  rightContent,
  showNotifications = true,
  showConfigDrawer = true,
  showProfileDropdown = true,
}: AppHeaderProps) {
  const { t } = useTranslation()
  const team = useFrontendStyle().active === 'team'
  const isWalletVisible = useIsSidebarModuleVisible('/wallet')
  // Prioritize dynamically generated links from backend
  const dynamicLinks = useTopNavLinks()
  const links = (dynamicLinks.length > 0 ? dynamicLinks : navLinks).filter(
    (link) => !team || link.href !== '/pricing'
  )

  // Notifications hook
  const notifications = useNotifications()

  const brand = (
    <div className='@container/system-brand flex min-w-0 flex-1 items-center min-[360px]:gap-1'>
      <SystemBrand variant='inline' />
      <SystemUpdateAction presentation='version' />
    </div>
  )
  return (
    <Header brand={team ? brand : undefined}>
      {!team && brand}
      {team && rightContent == null && showSearch && <Search />}

      {leftContent ? (
        <div className='ms-2 flex items-center'>{leftContent}</div>
      ) : null}

      {rightContent ?? (
        <div className='ms-auto flex shrink-0 items-center min-[360px]:gap-1 sm:gap-2'>
          {showTopNav && (
            <div className='me-1 hidden lg:block'>
              <TopNav
                links={links}
                className={team ? 'lg:max-xl:space-x-2' : undefined}
              />
            </div>
          )}
          {!team && showSearch && (
            <Search className='w-8 flex-none [&>span]:hidden sm:[&>span]:inline' />
          )}
          {team && showProfileDropdown && isWalletVisible && (
            <Button
              role='link'
              variant='ghost'
              className='text-muted-foreground size-8 p-0 xl:w-auto xl:px-2'
              render={<Link to='/wallet' hash={WALLET_REFERRALS_ID} />}
            >
              <UserPlus aria-hidden='true' />
              <span className='sr-only xl:not-sr-only'>
                {t('Invite friends')}
              </span>
            </Button>
          )}
          {team && showProfileDropdown && (
            <AccountBalances isWalletVisible={isWalletVisible} />
          )}
          {showNotifications && (
            <NotificationPopover
              open={notifications.popoverOpen}
              onOpenChange={notifications.setPopoverOpen}
              unreadCount={notifications.unreadCount}
              activeTab={notifications.activeTab}
              onTabChange={notifications.setActiveTab}
              notice={notifications.notice}
              announcements={notifications.announcements}
              loading={notifications.loading}
            />
          )}
          <FrontendStyleSwitcher />
          {!team && <LanguageSwitcher />}
          {!team && showConfigDrawer && <ConfigDrawer />}
          {showProfileDropdown && (
            <ProfileDropdown
              showLanguageSwitcher={team}
              theme={team && showConfigDrawer ? 'settings' : undefined}
            />
          )}
        </div>
      )}
    </Header>
  )
}
