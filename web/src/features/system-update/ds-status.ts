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
import { z } from 'zod'

import { parseSystemVersion } from './releases'

const base = 'https://raw.githubusercontent.com/DSLZL/new-api/ds-status/'
const revision = z.string().regex(/^[a-f0-9]{40}$/)
const upstream = z.object({
  tag: z
    .string()
    .max(84)
    .refine((value) => Boolean(parseSystemVersion(value))),
  sha: revision,
})
const build = z
  .object({
    tag: z.string(),
    upstream,
    revision,
    digest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
    published_at: z.iso.datetime(),
    sequence: z.number().int().positive(),
  })
  .refine((record) => record.tag === `${record.upstream.tag}-DS`)

const status = z.object({
  schema_version: z.literal(1),
  last_checked_at: z.iso.datetime(),
  target: upstream,
  attempt: z.object({
    result: z.enum([
      'noop',
      'published',
      'verified',
      'merging',
      'publishing',
      'blocked',
      'retry',
      'reconcile',
    ]),
    pr: z.number().int().positive().optional(),
  }),
  published: build.nullable(),
})

export function officialBase(version?: string) {
  if (!version?.endsWith('-DS')) return version
  const original = version.slice(0, -3)
  return parseSystemVersion(original) ? original : version
}

async function readRecord(path: string, signal: AbortSignal): Promise<unknown> {
  const response = await fetch(base + path, {
    signal,
    credentials: 'omit',
    referrerPolicy: 'no-referrer',
    redirect: 'error',
    cache: 'no-store',
  })
  if (!response.ok || !response.body) throw new Error('DS record unavailable')
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  let size = 0
  let text = ''
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      size += value.byteLength
      if (size > 32768) throw new Error('DS record too large')
      text += decoder.decode(value, { stream: true })
    }
    return JSON.parse(text + decoder.decode())
  } finally {
    await reader.cancel()
  }
}

export async function fetchDSStatus(
  running: string | undefined,
  version: string | undefined,
  abort: AbortSignal
) {
  const signal = AbortSignal.any([abort, AbortSignal.timeout(10_000)])
  const remote = status.parse(await readRecord('status.json', signal))
  let installed =
    remote.published?.revision === running ? remote.published : null
  if (remote.published && !installed && revision.safeParse(running).success) {
    try {
      const record = build.parse(
        await readRecord(`builds/${running}.json`, signal)
      )
      if (record.revision === running) installed = record
    } catch (error) {
      if (abort.aborted) throw error
      // A custom or older build may not have a published record.
    }
  }
  const identified = installed?.tag === version ? installed : null
  return { ...remote, installed: identified }
}

export function dsAvailability(
  data?: Awaited<ReturnType<typeof fetchDSStatus>>
) {
  if (!data?.published || !data.installed) return 'unknown'
  const elapsed = Date.now() - Date.parse(data.last_checked_at)
  if (elapsed < -60_000 || elapsed > 2 * 60 * 60 * 1000) return 'unknown'
  if (data.published.revision === data.installed.revision) return 'current'
  return data.published.sequence > data.installed.sequence
    ? 'available'
    : 'unknown'
}
