/** Backend address and this browser's private session id. */

export const BACKEND_URL: string = import.meta.env.VITE_WS_URL || 'ws://localhost:8000/ws/chat'

/** Same as max_chat_chars in backend/settings.py. Without it a very long paste would only
 *  make the server drop the connection, which a proxy can report much later. */
export const MAX_CHAT_CHARS = 2000

/** Host shown in the UI; falls back to the raw value if VITE_WS_URL is not a full URL. */
export const BACKEND_LABEL: string = (() => {
  try {
    return new URL(BACKEND_URL).host || BACKEND_URL
  } catch {
    return BACKEND_URL
  }
})()

/** Stable per-browser id, so each visitor gets a private backend session that
 *  survives reloads. Falls back to a per-page id if storage is unavailable. */
function getClientId(): string {
  const fresh = () => (crypto.randomUUID?.() ?? `${Date.now()}-${Math.random()}`).replace(/[^A-Za-z0-9-]/g, '')
  try {
    let id = localStorage.getItem('qg-client-id')
    if (!id || !/^[A-Za-z0-9-]{8,64}$/.test(id)) {
      id = fresh()
      localStorage.setItem('qg-client-id', id)
    }
    return id
  } catch {
    return fresh()
  }
}
const CLIENT_ID = getClientId()

/** Adds the visitor's client id and the optional token. A token in a public bundle
 *  is visible to anyone, so it only protects private deployments. */
export function withToken(url: string): string {
  const params = new URLSearchParams({ client: CLIENT_ID })
  const token = import.meta.env.VITE_WS_TOKEN
  if (token) params.set('token', token)
  return `${url}${url.includes('?') ? '&' : '?'}${params}`
}
