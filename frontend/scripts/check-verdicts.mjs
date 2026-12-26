// Runs the sandbox's verdict rules against the phrases the backend tests use.
import { readFileSync } from 'node:fs'
import { createServer } from 'vite'

const phrases = JSON.parse(readFileSync(new URL('../../backend/tests/verdict_phrases.json', import.meta.url), 'utf8'))
const server = await createServer({ server: { middlewareMode: true, ws: false }, appType: 'custom', logLevel: 'error' })
try {
  const { classifyVerdict } = await server.ssrLoadModule('/src/store/verdict.ts')
  const wrong = ['close', 'ask', 'planner'].flatMap(expected => phrases[expected]
    .map(text => ({ text, expected, got: classifyVerdict(text, phrases.caseId, phrases.source) ?? 'planner' }))
    .filter(({ got }) => got !== expected))
  wrong.forEach(w => console.error(`"${w.text}": expected ${w.expected}, got ${w.got}`))
  console.log(wrong.length ? `${wrong.length} verdict phrases failed` : 'All verdict phrases match the backend')
  process.exitCode = wrong.length ? 1 : 0
} finally {
  await server.close()
}
