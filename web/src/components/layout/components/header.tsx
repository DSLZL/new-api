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
import { SidebarTrigger } from '@/components/ui/sidebar'
import { cn } from '@/lib/utils'

type HeaderProps = React.HTMLAttributes<HTMLElement> & {
  brand?: React.ReactNode
}

export function Header({ brand, className, children, ...props }: HeaderProps) {
  return (
    <header
      className={cn(
        'sticky top-0 z-40 h-[var(--app-header-height,3rem)] w-full shrink-0 bg-transparent',
        className
      )}
      {...props}
    >
      <div className='flex h-full items-center pe-1 min-[360px]:pe-2 sm:pe-3'>
        <div
          className={cn(
            'flex min-w-0 items-center px-1 min-[360px]:gap-1.5 min-[360px]:px-2 sm:gap-2 sm:px-3',
            brand && 'flex-1 md:w-(--sidebar-width) md:flex-none'
          )}
        >
          <SidebarTrigger variant='ghost' className='size-8' />
          {brand}
        </div>
        {children}
      </div>
    </header>
  )
}
