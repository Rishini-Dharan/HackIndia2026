# Q-Guardian OS

**An AI security operations console that rebuilds its own interface around the threat in front of it.**

[![CI](https://github.com/Rishini-Dharan/HackIndia2026/actions/workflows/ci.yml/badge.svg)](https://github.com/Rishini-Dharan/HackIndia2026/actions/workflows/ci.yml)
· [Live demo](https://rishini-dharan.github.io/HackIndia2026/) · Built for HackIndia Spark-9 2026, Track 04 (stateful AI agents with dynamic UI)

![Live demo: replayed UNSW-NB15 traffic, a two-widget answer from gpt-oss-120b, a port scan detected and tagged T1046, then blocked](docs/images/demo.gif)

*Recorded on the live site (GitHub Pages → Render backend), not the browser sandbox. Traffic is replayed from UNSW-NB15's held-out test set. The agent builds two widgets from one request, and the map shows no attackers while traffic is normal. Simulate Attack replays one attack family: the gradient-boosted detector opens a PortScan case tagged MITRE T1046, and blocking the source neutralizes it.*

A Java service parses packet telemetry and streams it to a FastAPI hub. A detector trained on NSL-KDD scores each event. When something critical shows up, the backend opens an investigation workspace, and an LLM planner decides which widgets the analyst needs next: traffic, blast-radius graph, triage board, containment controls, or a generated report. The planner emits JSON that is validated and coerced to each widget's exact shape (`backend/widget_props.py`), and a fixed component registry renders it, so the model never writes UI code.

## What's real and what's simulated

| Part | Status |
|---|---|
| Java ingestion | Real. It parses `ts\|src\|dst\|proto\|port\|bytes\|flags` with a single `charAt` pass and POSTs batches to `/ingest`. The traffic it sends is generated; there is no packet capture. |
| Detector | Two real models. **Replayed flows** (the live demo): gradient-boosted trees trained on UNSW-NB15 and evaluated in NumPy, AUC 0.94 on the held-out test set; a second small model names the likely attack family (67% accurate, so it's shown as *likely*). **Java-ingested events**, which carry no flow features: logistic regression on sliding-window features trained on NSL-KDD, plus **signature rules** for what NSL-KDD barely covers: SMB bulk transfer from an external address, and SSH brute force (10 connections from one source to one host within 60 seconds). A case opens only after 3 detections from the same source within 60 seconds, so one false positive never pages anyone. If a second source attacks while a case is open, the agent says so at once and opens its case when the first one closes. Detections are tagged with their closest MITRE ATT&CK technique where one fits (a port scan maps to T1046, an exploit to T1190). |
| Planner | Real LLM (Groq `openai/gpt-oss-120b` or OpenAI) when a key is set. Without one, a scripted keyword planner answers. The sidebar always shows which one answered, and a failed LLM call never falls back silently. |
| Memory | Qdrant Cloud on the live demo, so saved cases survive deploys and restarts (checked: a case saved before a full redeploy was restored after it). Locally, an on-disk store (`backend/.qdrant`) is used when `QDRANT_URL` isn't set; `/health` reports which (`memory_store`). Every opened and contained case is saved as a full workspace snapshot; asking the agent to *continue* or *resume* reopens the latest one. Embeddings come from Gemini, or from a deterministic hash when no key is set (the live demo uses the hash). |
| Hosted demo | **Real backend.** The Pages site connects to the FastAPI backend on Render, and the agent answers with `openai/gpt-oss-120b` on Groq. Telemetry is **real UNSW-NB15 traffic**: 5,000 flows sampled from the dataset's held-out testing set (3,000 normal, 2,000 across five attack families), replayed with their sensor-computed features. Only the IP addresses are assigned at replay time, since the public CSV omits them. *Simulate Attack* replays the attack flows from one source. If the backend is unreachable, the page falls back to a browser sandbox and the sidebar says so. The free Render instance sleeps when idle, so the first load can take up to a minute. |
| Visitors | Each browser gets a private session (client id in localStorage): its own simulated attack, workspace, blocklist, detector window and saved cases. One visitor's actions, including *clear memory*, never reach another. Chat is rate-limited per visitor (10 messages a minute), per network address when the host reports it (40 a minute), and across visitors by Groq's own token budget: the backend reads the remaining-tokens header on every response counts the calls still running, and stops calling the LLM when the next one is unlikely to fit. The scripted planner then answers, and the sidebar says so. It does the same if Groq returns a 429 anyway. Real telemetry from the Java ingester feeds every session. |

## Numbers

All numbers are reproducible from this repo.

**Detector** (`backend/ml/metrics.json`, trained on 125,973 rows, tested on 22,544 held-out rows that include attack types absent from training):

| | Precision | Recall | F1 |
|---|---|---|---|
| Attack vs normal (argmax) | 0.857 | 0.901 | **0.878** |
| Live alert threshold, P(attack) ≥ 0.95 | **0.967** | 0.622 | |

The model only uses features the runtime can compute from a sliding window (bytes, connection count, service mix, protocol), so a random forest on the same features gets just 0.81 multiclass accuracy against 0.71 for the linear model. The detector stays linear so it runs on NumPy alone. R2L and U2R attacks are mostly missed; they need payload features this pipeline does not see. At the 0.95 threshold, the detector flagged 0 of 2,000 simulated benign events.

**Live detector on modern traffic** (`backend/ml/unsw_live_metrics.json`, UNSW-NB15, 82,332 held-out flows the model never trained on)

| | Value |
|---|---|
| ROC AUC (attack vs normal) | **0.94** |
| Precision / recall at the 0.95 alert threshold | **0.98** / 0.72 |
| Normal flows flagged at that threshold | 1.6% (1.4% on the replay sample) |
| Attack-family model, accuracy on attacks | 0.67 (macro-F1 0.41) |

Those isolated false positives are why a case needs 3 detections from one source within a minute. A test replays 600 normal flows and checks that no case opens.

**Why not keep NSL-KDD?** (`backend/ml/cross_dataset.json`) The original NSL-KDD model doesn't transfer: on UNSW-NB15 it scores AUC 0.30, worse than chance. Gradient boosting on the same 11 features reaches 0.94. It couldn't go live until the demo replayed real flows, because on the old synthetic simulator it flagged 43% of benign events. NSL-KDD still covers Java-ingested events, which have no flow features.

Data: UNSW-NB15 (N. Moustafa and J. Slay, *UNSW-NB15: a comprehensive data set for network intrusion detection systems*, MilCIS 2015), research use. `backend/ml/unsw_replay.csv.gz` holds six feature columns for the 5,000 sampled flows. Rebuild everything with `python ml/train_unsw_live.py --train UNSW_NB15_training-set.csv --test UNSW_NB15_testing-set.csv`.

**Ingestion**: about **4.0M records/s** parse and serialize on one core (Java 21, laptop CPU, `java TelemetryIngestion --bench 2000000`, 3 runs: 3.9M to 4.1M).

**Planner eval** (`backend/eval`, pass means the exact set of widgets mounted). `cases.json` (20 requests) was used while writing the prompt; `holdout.json` (12 requests, 3 needing two or three widgets) was written afterwards and never tuned on.

| Planner | Main set (20) | Held-out (12) |
|---|---|---|
| Scripted keyword planner | 16/20 | 6/12 |
| `openai/gpt-oss-120b`, original prompt | **20/20** (two runs) | **12/12** |
| `openai/gpt-oss-120b`, current planner (live), 2026-12-26 | **20/20** | 11/12 + 1 malformed tool call |
| `openai/gpt-oss-120b`, shorter prompt, before the changes below | 19/20 + 1 malformed tool call | **12/12** |
| `openai/gpt-oss-20b`, shorter prompt (live fallback), before the changes below | **20/20** | 11/12 + 1 malformed tool call |

Two planner changes came after the older scores: saved notes moved out of the system prompt, and answers are capped at `LLM_MAX_OUTPUT_TOKENS`. Only 120b has been re-measured since, in one run.

A *malformed tool call* means the model wrote invalid JSON (a `//` comment inside the arguments) and Groq rejected it. That happens about once per run on either model and either prompt. Live, the planner tries 120b, then 20b, then the scripted planner, so one model's bad call rarely reaches a visitor.

**Capacity.** Groq's free tier meters each model separately at 8,000 tokens a minute. The shorter system prompt cut a call's fixed cost from 1,160 to 831 tokens. The backend calls a model only when at least `MIN_TOKENS_FOR_CALL` tokens are left for each running call and the new one (by default the answer cap plus 1,000 tokens for the prompt). In the 2026-12-26 eval, Groq counted 841 to 1,619 prompt tokens per call, and the largest call used 2,541 in total, which is under the 3,048 default. The longest prompt with a maximum-length answer would need 3,667, so that case can still run over. Memory context is now capped at three short snippets, and raw chat history is left out. Falling back to `gpt-oss-20b` adds a second budget, so the demo gives roughly twice as many LLM answers per minute before the scripted planner takes over.

The jump from 16 to 20 came from changing the tool, not the prompt: the planner now returns every widget in one `render_security_widgets` call. With one widget per call, the model made one call and dropped the second view of a two-part request. Free Groq tiers cap tokens per minute, so run the eval with `--delay 10`; a run is marked invalid if any case fell back to the scripted planner.

## Architecture

```mermaid
graph LR
  J["Java ingester<br/>charAt parser"] -->|POST /ingest batches| H["FastAPI hub"]
  S["Built-in simulator<br/>(when no ingester)"] --> H
  H --> D["Detector<br/>NSL-KDD LR + SMB rule"]
  D -->|critical| W["Workspace mount"]
  H <-->|WebSocket| UI["React canvas<br/>Zustand store"]
  UI -->|chat| P["LLM planner<br/>tool call → Pydantic check"]
  P <--> Q[("Qdrant memory")]
  P -->|widget JSON| UI
  UI --> R["Component registry<br/>Traffic · Topology · Triage · Mitigation · Dashboard"]
```

- `telemetry-ingestion/`: Java 17 ingester with stdin, `--simulate`, `--bench` and `--emit URL [--attack]` modes.
- `backend/main.py`: WebSocket `/ws/chat`, `POST /ingest`, `/health` (reports planner mode and telemetry source).
- `backend/ml_detector.py`, `backend/ml/train.py`: detector and training script.
- `backend/llm_orchestrator.py`: calls the model and falls back visibly. `planner_tools.py` has the prompt, tool schema and `WidgetCall` validation, `scripted_planner.py` the keyword planner, and `llm_budget.py` the shared rate limits.
- `backend/ws_handler.py`: routes messages to chat commands (`commands.py`), containment (`containment.py`) or the planner.
- `backend/workspace.py`: the open case, and saving it to and restoring it from Qdrant.
- `backend/settings.py`: every limit and timing, with its default.
- `frontend/src/store/useWebSocketStore.ts`: socket state. `sandbox.ts` next to it is the browser sandbox used when no backend answers.

## Run it

```bash
# full stack: ingester -> backend -> UI on http://localhost:3000
GROQ_API_KEY=gsk_... docker compose up --build

# or piece by piece
cd backend && pip install -r requirements.txt && uvicorn main:app --reload
cd frontend && npm ci && npm run dev
cd telemetry-ingestion && javac TelemetryIngestion.java && java TelemetryIngestion --emit http://localhost:8000/ingest --attack
```

`--attack` adds an SMB bulk-transfer source. The detector flags it, and the workspace opens with evidence taken from that event.

Optional `.env` in the repo root: `GROQ_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `QDRANT_URL`, `QDRANT_API_KEY`, `LLM_PROVIDER` (`groq`/`openai`/`ollama`/`mock`).

Limits have working defaults in `backend/settings.py`; override one with `QG_<NAME>`, for example `QG_CHATS_PER_MINUTE=20`. `LLM_MAX_OUTPUT_TOKENS` (default 2048) caps each planner answer. Every planner call logs its model, latency and token counts; set `LANGFUSE_PUBLIC_KEY` and `LANGFUSE_SECRET_KEY` (and `LANGFUSE_HOST` outside the EU region) to send the same numbers to Langfuse. Prompts and answers are never sent there.

## Tests and reproducing the numbers

```bash
cd backend && pip install -r requirements-dev.txt && pytest -q && mypy  # detector, planner validation and fallback, /ingest → WebSocket
python ml/train.py --train KDDTrain+.txt --test KDDTest+.txt   # NSL-KDD: https://www.unb.ca/cic/datasets/nsl.html
python eval/run_eval.py                               # planner eval
cd telemetry-ingestion && java TelemetryIngestion --bench 2000000
```

CI runs the backend tests and type checks, compiles and smoke-tests the Java parser, checks the sandbox's false-positive rules against the backend's, and builds the frontend on every push.

## Deploying the backend

Set `QG_INGEST_TOKEN` on any public deployment (`render.yaml` generates one) and give the same value to the ingester, which sends it as `X-Ingest-Token`. The server accepts 150 connections, at most 30 from one address (`QG_MAX_CONNECTIONS`, `QG_MAX_CONNECTIONS_PER_IP`); raise the second if many people share one network. Docker Compose publishes the backend on `127.0.0.1` only, because its default token is public. `/ingest` checks each event on its own: a bad one is counted in `rejected` and the rest of the batch still goes through. Batches over 1 MB are refused (`QG_MAX_INGEST_BYTES`). `QG_WS_TOKEN` (frontend: `VITE_WS_TOKEN`) locks the WebSocket for private deployments. Don't set it for the public demo: a token in a static bundle is visible to anyone.


`render.yaml` deploys the backend as a Render web service. After it is up, set the repository variable `VITE_WS_URL=wss://<service>.onrender.com/ws/chat` and re-run the Pages workflow, and the live demo will use the real backend instead of the sandbox.

## Hackathon material

The original submission README, jury walkthrough and pitch script are in [`docs/hackathon/`](docs/hackathon/).

![Investigation workspace (browser sandbox)](docs/images/attack-workspace.png)
