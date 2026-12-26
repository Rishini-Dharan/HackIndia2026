/**
 * Runs the real store in sandbox mode with a stand-in WebSocket and manual timers.
 * Checks that the guided walkthrough works from start to finish, and that nothing
 * simulated appears after the live backend takes over.
 */
import assert from 'node:assert/strict'
import { createServer } from 'vite'

const sockets = []
class FakeSocket {
  static OPEN = 1
  constructor() { sockets.push(this) }
  send() {}
  close() { this.onclose?.() }
}
globalThis.WebSocket = FakeSocket
globalThis.localStorage = { getItem: () => null, setItem: () => {} }

const vite = await createServer({ server: { middlewareMode: true, ws: false }, appType: 'custom', logLevel: 'error' })
const { useWebSocketStore: store } = await vite.ssrLoadModule('/src/store/useWebSocketStore.ts')
await vite.close()

console.log = () => {}
const timers = new Map()
let nextId = 1
globalThis.setTimeout = (run, ms) => (timers.set(nextId, { run, ms }), nextId++)
globalThis.clearTimeout = id => timers.delete(id)
let tick = () => {}  // the latest interval: the simulated traffic
globalThis.setInterval = run => { tick = run; return 0 }
globalThis.clearInterval = () => {}
/** Runs every waiting timer of this length and returns how many there were. */
const fire = ms => {
  const due = [...timers].filter(([, timer]) => timer.ms === ms)
  due.forEach(([id, timer]) => { timers.delete(id); timer.run() })
  return due.length
}
const state = () => store.getState()

// React's development mode connects twice.
state().connect()
state().connect()
sockets.at(-1).onclose()
sockets.at(-2).onclose()
assert.ok(state().isMockMode, 'a failed connection starts the sandbox')
assert.ok(state().isConnected, 'the sandbox stays usable when an older connection fails too')

for (const stage of ['attack', 'triage', 'comparison', 'block', 'false_positive', 'report']) {
  state().triggerDemoStage(stage)
  fire(1500)
  assert.ok(state().activeWorkspace, `the case is still open after "${stage}"`)
  assert.doesNotMatch(state().messages.at(-1).content, /no open case/, `"${stage}" found the case`)
  if (stage === 'triage') {
    const board = state().mountedWidgets.find(w => w.component === 'IncidentTriageBoard')
    assert.ok(board)
    state().dismissWidget(board.id)
  }
  if (stage === 'comparison') {
    assert.ok(!state().mountedWidgets.some(w => w.component === 'IncidentTriageBoard'), 'a closed widget stays closed')
  }
}

state().triggerDemoStage('attack')
state().triggerDemoStage('block')
state().sendMessage('show live traffic')
assert.equal(fire(10_000), 1, 'the sandbox keeps checking for the backend')
sockets.at(-1).onopen()
assert.equal(state().isMockMode, false)
assert.equal(state().isTyping, false)
const messages = state().messages.length
fire(600)
fire(1500)
assert.equal(state().activeWorkspace, null, 'no simulated case after going live')
assert.equal(state().messages.length, messages, 'no simulated replies after going live')

state().disconnect()
state().connect()
sockets.at(-1).onclose()
state().sendAction({ action: 'simulate_attack' })
tick()
fire(800)
assert.ok(state().activeWorkspace, 'a simulated attack opens a case')
state().dismissCase()
tick()
fire(800)
assert.equal(state().activeWorkspace, null, 'a dismissed case stays dismissed during the attack')
state().sendAction({ action: 'simulate_attack' })
tick()
fire(800)
assert.ok(state().activeWorkspace, 'a new simulation opens a new case')

state().sendAction({ action: 'isolate_ip', ips: ['192.168.1.10'], strategy: 'quarantine' })
fire(1500)
assert.notEqual(state().activeWorkspace.status, 'neutralized', 'containing only the target leaves the case open')
assert.match(state().messages.at(-1).content, /45\.33\.12\.99` is not contained/)
state().sendAction({ action: 'isolate_ip', ips: ['45.33.12.99'], strategy: 'block' })
fire(1500)
assert.equal(state().activeWorkspace.status, 'neutralized', 'containing the attacker closes the case')
state().sendAction({ action: 'unblock_ip', ips: ['192.168.1.10'] })
assert.equal(state().activeWorkspace.status, 'neutralized', 'removing another rule leaves the case alone')
state().sendAction({ action: 'unblock_ip', ips: ['45.33.12.99'] })
assert.equal(state().activeWorkspace.status, 'containment_ended', 'removing the rule updates the case')
assert.doesNotMatch(JSON.stringify(state().activeWorkspace), /is contained|Neutralized|BLOCKED/)
state().sendAction({ action: 'isolate_ip', ips: ['45.33.12.99'], strategy: 'block' })
fire(1500)
assert.equal(state().activeWorkspace.status, 'neutralized', 'the source can be contained again')

state().dismissCase()
state().sendAction({ action: 'simulate_attack' })
tick()
fire(800)
state().sendAction({ action: 'isolate_ip', ips: ['45.33.12.99'], strategy: 'block' })
state().sendAction({ action: 'unblock_ip', ips: ['45.33.12.99'] })
fire(1500)
assert.ok(state().activeWorkspace, 'the case is open')
assert.notEqual(state().activeWorkspace.status, 'neutralized', 'a rule removed at once does not close the case')

process.stdout.write('Sandbox walkthrough and switch to live work\n')
process.exit(0)
