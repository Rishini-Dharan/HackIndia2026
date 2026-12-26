/**
 * Decides whether a chat message closes the open case as a false positive.
 * Same rules as backend/verdicts.py; `npm test` checks both against the same phrases.
 */

const LEAD_IN = String.raw`^\s*(?:(?:please|ok|okay|yes|yeah|no|confirmed|actually|hey)\b[\s,.:!]*)*`
const POLITE = String.raw`(?:(?:can|could|would|will) you\s+(?:please\s+)?)?`
const NOUN = String.raw`(?:case|alert|detection|activity|traffic|incident|threat|event|one|source|login|session)`
const NAMED = String.raw`INV-\d[\d-]*|\d{1,3}(?:\.\d{1,3}){3}`
const SUBJECT = String.raw`(?:(?:this|that|it|the|these|those)(?:\s+${NOUN})?|(?:case\s+)?(?:${NAMED}))`
const IS = String.raw`(?:['’]s|\s+is|\s+was|\s+were|\s+are)`
const VERDICT = String.raw`(?:\s+(?:a|an|just|clearly|definitely|actually|only))*\s+(?:false[ -](?:positive|alarm)s?|legitimate|legit)`
const ACTIVITY = String.raw`(?:\s+(?:backup|admin|administrator|maintenance|scheduled|scan|test|session|activity|traffic|login|alert|job))*`

const EXACT = new RegExp(
  `${LEAD_IN}(?:`
  + String.raw`${SUBJECT}${IS}${VERDICT}${ACTIVITY}[\s.!]*`
  + String.raw`|${POLITE}(?:mark|close|dismiss|resolve|classify|treat|flag)(?:\s+${SUBJECT})?(?:\s+as)?${VERDICT}${ACTIVITY}[\s.!?]*`
  + String.raw`|(?:a\s+)?false[ -](?:positive|alarm)[\s.!]*`
  + ')$', 'i')
const CLAIM = new RegExp(
  String.raw`\bfalse[ -](?:positive|alarm)\b(?!\s+(?:rate|ratio))`
  + String.raw`|(?:\b(?:is|was|looks?|seems?)|['’]s)\s+(?:\w+\s+)?legit(?:imate)?\b`, 'i')
const NOT_A_CLAIM = new RegExp(
  String.raw`\?\s*$|\b(?:not|isn['’]?t|wasn['’]?t|never|don['’]?t|doubt)\b`
  + String.raw`|${LEAD_IN}(?:is|was|are|were|do|does|did|what|how|why|when|which|who|where|if|whether|should|could|would|can`
  + String.raw`|explain|show|list|define|describe|tell|give|count|check)\b`, 'i')

/** "close" for an exact verdict on the open case, "ask" for an unclear one, null for neither. */
export function classifyVerdict(text: string, caseId = '', source = ''): 'close' | 'ask' | null {
  if (EXACT.test(text)) {
    const named = text.match(new RegExp(NAMED, 'i'))?.[0].toUpperCase()
    return !named || named === caseId.toUpperCase() || named === source ? 'close' : 'ask'
  }
  return CLAIM.test(text) && !NOT_A_CLAIM.test(text) ? 'ask' : null
}
