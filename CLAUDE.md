# Q-Guardian OS

FastAPI backend (`backend/`), React and Zustand frontend (`frontend/`), Java telemetry ingester (`telemetry-ingestion/`). Merging to `main` deploys both the Render backend and the Pages site.

## Commands
- Backend tests: `cd backend && pytest -q` (no keys or network needed)
- Frontend: `cd frontend && npm ci && npm run build` (type-checks too)
- Planner eval: `cd backend && python eval/run_eval.py --delay 10` (uses the real LLM when a key is set)

## Use these instead of writing your own
- Limits and timings: `backend/settings.py`. Don't put new constants in modules.
- Visitor state: `session.S()`. Never keep per-visitor state in module globals.
- Rate limits: `session.allow_chat`, `session.allow_action`.
- Memory: `workspace.remember` to write, `qdrant_memory.run_async` to read. Both stay off the event loop.
- Sending: `ConnectionManager`. Use `send_error` for a request that did nothing, and pass its `requestId`.
- Typed shapes and IP parsing: `backend/models.py`.
- Planner calls: record them with `llm_trace.record_call`, without visitor text.

## Rules
- Finish every case change before the first `await` (see `workspace.py`). Otherwise another task can overwrite it.
- Wait for `finish_pending_saves()` before reading the latest case or deleting memory.
- Say something was saved, blocked or deleted only after checking that it was.
- Chat commands that change a case match the whole request, not a keyword. The verdict patterns exist twice, in `backend/commands.py` and `frontend/src/store/sandbox.ts`; change both.
- Text typed by visitors, including saved memories, never goes into the system prompt.
- Model-written widget props go through `widget_props.clean_props`.
