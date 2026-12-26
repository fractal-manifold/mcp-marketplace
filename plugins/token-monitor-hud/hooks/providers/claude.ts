// Claude's model-scoped weekly limit (Fable), the one window Claude Code's own
// session figures leave out. Same request and mapping as `ClaudeFetcher` in
// plugins/tokenmonitor/server/js/src/usage.js, spec in the monorepo's
// compat/USAGE_WIRE.md ("Claude"); a change there belongs here too. Unlike the
// broker, the mod never reads the token: the engine holds the session's
// credential and sets the header itself.

import type { EngineInterface } from 'claude-code'

import type { Window } from '../../types'
import { type Fetched, isObject, parseJSON, retryAfterMs, round1 } from './common'

export const CLAUDE_URL = 'https://api.anthropic.com/api/oauth/usage'
const MODEL = 'Fable'
const WEEKLY_MS = 7 * 86400 * 1000

/** oauth/usage → the Fable window, or none on a plan without that limit. */
export function fableWindows(doc: unknown): Window[] {
  const limits = isObject(doc) && Array.isArray(doc.limits) ? doc.limits : []
  for (const l of limits) {
    if (!isObject(l) || l.kind !== 'weekly_scoped') continue
    const model = isObject(l.scope) && isObject(l.scope.model) ? l.scope.model : {}
    if (model.display_name !== MODEL) continue
    const resetsAt = typeof l.resets_at === 'string' && Number.isFinite(Date.parse(l.resets_at)) ? l.resets_at : undefined
    return [{ kind: 'claude:fable', label: MODEL, percentUsed: round1(Number(l.percent) || 0), resetsAt, windowMs: WEEKLY_MS }]
  }
  return []
}

/** The handle of the session's claude.ai sign-in; undefined for an API key or a third-party provider. */
export async function subscriptionAuth($: EngineInterface): Promise<string | undefined> {
  const auth = await $.session.authorize()
  return auth?.kind === 'bearer' ? auth.handle : undefined
}

export async function fetchClaude($: EngineInterface, auth: string, now: number): Promise<Fetched> {
  const resp = await $.http.fetch(CLAUDE_URL, {
    auth,
    headers: { 'anthropic-beta': 'oauth-2025-04-20', Accept: 'application/json' },
  })
  if (resp.status === 429) return { status: 'rate_limited', retryAfterMs: retryAfterMs(resp.headers, now) }
  // a 401 too: the engine refreshes its own sign-in, so the next try has a new one
  const doc = resp.ok ? parseJSON(resp.text) : undefined
  return isObject(doc) ? { status: 'ok', windows: fableWindows(doc) } : { status: 'unavailable' }
}
