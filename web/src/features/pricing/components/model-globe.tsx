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
import { memo, useMemo } from 'react'
import { useTranslation } from 'react-i18next'

import { Button } from '@/components/ui/button'
import { getLobeIcon } from '@/lib/lobe-icon'

import '@/styles/model-globe.css'

import { FILTER_ALL } from '../constants'
import type { PricingModel } from '../types'

type ModelGlobeProps = {
  models: PricingModel[]
  vendorFilter: string
  onVendorChange: (vendor: string) => void
}

const MAX_LOGOS = 10
const GOLDEN_ANGLE = Math.PI * (3 - Math.sqrt(5))

// Keep each provider on the same point while the result list is filtered.
// Prefer the model's own mark when the catalog only supplies a vendor icon
// for some of that provider's models.
function collectLogos(models: PricingModel[]) {
  const logos = new Map<string, PricingModel>()
  for (const model of models) {
    const vendor = model.vendor_name
    if (!vendor || vendor === FILTER_ALL) continue
    const existing = logos.get(vendor)
    if (!existing && logos.size >= MAX_LOGOS) continue
    if (!existing || (!existing.icon && model.icon)) logos.set(vendor, model)
  }
  return Array.from(logos, ([vendor, model]) => ({
    vendor,
    icon: model.icon || model.vendor_icon || vendor,
  }))
}

// Fibonacci spacing avoids bunching the buttons at either pole.
function positionOnSphere(index: number, count: number): string {
  const y = (2 * index + 1) / count - 1
  const radius = Math.sqrt(1 - y * y)
  const angle = index * GOLDEN_ANGLE + (38 * Math.PI) / 180
  const x = radius * Math.sin(angle)
  const z = radius * Math.cos(angle)
  return `translate3d(${x * 41}cqi, ${y * 41}cqi, ${z * 41}cqi)`
}

export const ModelGlobe = memo(function ModelGlobe(props: ModelGlobeProps) {
  const { t } = useTranslation()
  const logos = useMemo(() => collectLogos(props.models), [props.models])

  return (
    <div
      data-slot='model-globe'
      role='group'
      aria-label={t('All Vendors')}
      className='model-globe @container relative aspect-square w-[clamp(7.75rem,34vw,16rem)] shrink-0'
    >
      <div className='model-globe-stage'>
        <div className='model-globe-axis'>
          <div className='model-globe-turn'>
            {logos.map(({ vendor, icon }, index) => {
              const selected = props.vendorFilter === vendor
              return (
                <div
                  key={vendor}
                  className='model-globe-point'
                  style={{ transform: positionOnSphere(index, logos.length) }}
                >
                  <div className='model-globe-turn model-globe-face'>
                    <Button
                      type='button'
                      size='icon'
                      variant='ghost'
                      className='model-globe-logo pointer-events-auto border-0 bg-transparent p-0 shadow-none hover:bg-transparent dark:hover:bg-transparent'
                      title={vendor}
                      aria-label={vendor}
                      aria-pressed={selected}
                      onClick={() =>
                        props.onVendorChange(selected ? FILTER_ALL : vendor)
                      }
                    >
                      <span
                        aria-hidden='true'
                        className='grid size-3/4 place-items-center'
                      >
                        {getLobeIcon(icon, 32)}
                      </span>
                    </Button>
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      </div>
    </div>
  )
})
