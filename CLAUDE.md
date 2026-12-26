# Q-Guardian OS

FastAPI backend (`backend/`), React and Zustand frontend (`frontend/`), Java telemetry ingester (`telemetry-ingestion/`). Merging to `main` deploys both the Render backend and the Pages site.

## Commands
- Backend: `cd backend && pip install -r requirements-dev.txt`, then `pytest -q` (no keys or network needed) and `mypy`
- Frontend: `cd frontend && npm ci && npm run build` (type-checks too), `npm test` (verdict phrases, sandbox walkthrough)
- Planner eval: `cd backend && python eval/run_eval.py --delay 10` (uses the real LLM when a key is set)

## Use these instead of writing your own
- Limits and timings: `backend/settings.py`. Don't put new constants in modules.
- Visitor state: `session.current_session()`. Never keep per-visitor state in module globals.
- Rate limits: `session.allow_chat`, `session.allow_action`, `session.allow_message` (all messages). Connection limits: `ConnectionManager.reserve`.
- "Saved" messages: add `workspace.temporary_storage_note()`, which warns while Qdrant Cloud is unreachable.
- When a containment rule ends: `workspace.end_containment()`, so the case stops showing its source as contained.
- Memory: `workspace.remember` for writes, `qdrant_memory.run_async` to read. All stay off the event loop.
- Sending: `ConnectionManager`. Use `send_error` for a request that did nothing, and pass its `requestId`.
- Typed shapes (events, widgets, messages) and IP parsing: `backend/models.py`.
- Planner: `llm_orchestrator.py` (providers), `planner_tools.py` (prompt, tool schema, live data), `scripted_planner.py` (keyword answers), `llm_budget.py` (rate limits).
- Planner calls: record them with `llm_trace.record_call`, without visitor text.

## Rules
- Finish every case change before the first `await` (see `workspace.py`). Otherwise another task can overwrite it.
- Wait for `finish_pending_saves()` before reading the latest case or deleting memory.
- Say something was saved, blocked or deleted only after checking that it was.
- Chat commands that change a case match the whole request, not a keyword. Unclear false-positive wording gets a button. The rules exist twice, in `backend/verdicts.py` and `frontend/src/store/verdict.ts`; add phrases to `backend/tests/verdict_phrases.json`, which tests both.
- `case_status == "active"` is the only record that a case is open. Don't add another flag.
- Never put a key in a URL or print an exception that may contain one. Log `log_privacy.error_name(e)`. The same goes for rejected model output, which can repeat what a visitor typed.
- Text typed by visitors, including saved memories, never goes into the system prompt.
- A model never writes data for a panel. It picks a `view`, and `planner_tools.DATA_VIEWS` builds it from the session. Add a view there for a new kind of panel.
- Model-written widget props go through `widget_props.clean_props`.
