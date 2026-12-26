"""
Q-Guardian OS — Stateful Vector Memory (Qdrant Client & Gemini Embeddings)

Saves and retrieves security context, historical operator actions,
system loads, and conversational messages to and from Qdrant.
Falls back to a local in-memory Qdrant database if connection to the cloud instance fails.
Uses Gemini's text-embedding-004 API for ultra-fast high-quality vector embeddings,
or falls back to deterministic local hashing vectors.
"""

import asyncio
import contextvars
import os
import hashlib
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import nullcontext
from typing import Any, Callable, TypeVar
import numpy as np
import httpx
from qdrant_client import QdrantClient
from qdrant_client.models import Condition, Distance, FieldCondition, Filter, MatchValue, PointStruct, VectorParams

from settings import settings

T = TypeVar("T")

# Qdrant Config
QDRANT_URL = os.getenv("QDRANT_URL", "")
QDRANT_API_KEY = os.getenv("QDRANT_API_KEY", "")

# Gemini API Config (for high-quality embeddings)
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")

# OpenAI Config (optional fallback)
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")

# Determine embedding dimensions
if GEMINI_API_KEY:
    print(f"[QDRANT] Gemini API Key detected. Using Gemini {settings.gemini_embedding_model} (3072 dimensions).")
    EMBEDDING_DIM = 3072
elif OPENAI_API_KEY:
    print(f"[QDRANT] OpenAI API Key detected. Using OpenAI {settings.openai_embedding_model} (1536 dimensions).")
    EMBEDDING_DIM = 1536
else:
    print("[QDRANT] No embedding key found. Using deterministic local hashing (384 dimensions).")
    EMBEDDING_DIM = 384

# The vector size is part of the name, so switching embedding providers (384-d
# hashing vs 3072-d Gemini) never collides with an existing collection.
COLLECTION_NAME = f"qguardian_memory_{EMBEDDING_DIM}"

# Setup Qdrant Client with fallback
_remote_client: QdrantClient | None = None
STORE = "in-memory"  # reported by /health: qdrant-cloud, local-disk or in-memory
if QDRANT_URL and QDRANT_API_KEY:
    try:
        print(f"[QDRANT] Attempting connection to remote instance: {QDRANT_URL}")
        client_candidate = QdrantClient(url=QDRANT_URL, api_key=QDRANT_API_KEY, timeout=settings.qdrant_timeout_seconds)
        # Ping the collections to test connection
        client_candidate.get_collections()
        _remote_client = client_candidate
        STORE = "qdrant-cloud"
        print("[QDRANT] Connected to Qdrant Cloud cluster successfully.")
    except Exception as e:
        print(f"[QDRANT] Remote connection failed: {type(e).__name__}. Falling back to a local store.")

if _remote_client is not None:
    qdrant_client = _remote_client
else:
    # On-disk local store so saved investigations survive a backend restart.
    # QDRANT_PATH=":memory:" keeps everything in RAM (used by the tests).
    local_path = os.getenv("QDRANT_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), ".qdrant"))
    print(f"[QDRANT] Using local Qdrant store at {local_path}")
    qdrant_client = QdrantClient(":memory:") if local_path == ":memory:" else QdrantClient(
        path=local_path, force_disable_check_same_thread=True)  # used from worker threads, guarded by _LOCK
    STORE = "in-memory" if local_path == ":memory:" else "local-disk"

import atexit

# Close explicitly; the client's __del__ runs too late at interpreter shutdown and errors.
atexit.register(qdrant_client.close)

# Initialize collection if not exists
try:
    collections = qdrant_client.get_collections().collections
    collection_names = [c.name for c in collections]
    if COLLECTION_NAME not in collection_names:
        qdrant_client.create_collection(
            collection_name=COLLECTION_NAME,
            vectors_config=VectorParams(size=EMBEDDING_DIM, distance=Distance.COSINE),
        )
        print(f"[QDRANT] Collection '{COLLECTION_NAME}' created with size {EMBEDDING_DIM}")
    else:
        print(f"[QDRANT] Collection '{COLLECTION_NAME}' already exists.")
    # Filtered queries (per-visitor memory, investigations) need payload indexes
    # on Qdrant Cloud clusters running in strict mode. Creating one twice is a no-op.
    from qdrant_client.models import PayloadSchemaType
    for field_name in ("client_id", "category"):
        qdrant_client.create_payload_index(COLLECTION_NAME, field_name=field_name,
                                           field_schema=PayloadSchemaType.KEYWORD)
    qdrant_client.create_payload_index(COLLECTION_NAME, field_name="timestamp",  # newest case first
                                       field_schema=PayloadSchemaType.DATETIME)
except Exception as e:
    print(f"[QDRANT] Warning initializing collection: {e}")


# Calls run in worker threads. The local store is not thread-safe, so it needs a lock; the
# cloud client is plain HTTP, and locking it would make visitors wait for each other.
_LOCK = nullcontext() if STORE == "qdrant-cloud" else threading.RLock()
_WORKERS = ThreadPoolExecutor(max_workers=settings.memory_workers, thread_name_prefix="qg-memory")


def submit(fn: Callable[..., T], *args: Any, **kwargs: Any) -> Future[T]:
    """Start a memory call in a worker thread. Embedding and Qdrant calls are blocking HTTP
    and would freeze telemetry for every visitor on the event loop. The active session is a
    context variable, so the context is copied into the worker."""
    context = contextvars.copy_context()
    return _WORKERS.submit(context.run, lambda: fn(*args, **kwargs))


# Chat history and traces have their own small pool and a bounded queue: when the store is
# slow they are dropped instead of holding up saves and reads for every visitor.
_LOW_PRIORITY_WORKERS = ThreadPoolExecutor(max_workers=settings.history_workers, thread_name_prefix="qg-history")
_low_priority_slots = threading.BoundedSemaphore(settings.max_queued_history)


def submit_low_priority(fn: Callable[..., T], *args: Any, **kwargs: Any) -> Future[T] | None:
    """Like submit(), but returns None and does nothing when the queue is full."""
    if not _low_priority_slots.acquire(blocking=False):
        print("[QDRANT] History queue is full; dropped a write.")
        return None
    context = contextvars.copy_context()
    future = _LOW_PRIORITY_WORKERS.submit(context.run, lambda: fn(*args, **kwargs))
    future.add_done_callback(lambda _: _low_priority_slots.release())
    return future


async def run_async(fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    return await asyncio.wrap_future(submit(fn, *args, **kwargs))


def _get_hashing_embedding(text: str, dimensions: int = 384) -> list[float]:
    """
    Deterministic Feature Hashing Vectorizer.
    Generates a dense normalized float vector representing the text.
    Zero-dependencies, zero-download, fast, and works offline.
    """
    vec = np.zeros(dimensions, dtype=np.float32)
    words = text.lower().split()
    if not words:
        return vec.tolist()
    for word in words:
        for i in range(3):
            h = hashlib.sha256(f"{word}_{i}".encode('utf-8')).hexdigest()
            val = int(h, 16)
            idx = val % dimensions
            sign = -1 if (val // dimensions) % 2 == 0 else 1
            vec[idx] += sign
    norm = np.linalg.norm(vec)
    if norm > 0:
        vec /= norm
    return vec.tolist()


def get_gemini_embedding(text: str, api_key: str) -> list[float]:
    """Generates embedding using Google Generative Language API."""
    model = f"models/{settings.gemini_embedding_model}"
    url = f"{settings.gemini_api_url.rstrip('/')}/{model}:embedContent"
    payload = {
        "model": model,
        "content": {
            "parts": [{"text": text}]
        }
    }
    # The key goes in a header: a URL ends up in error messages and logs.
    resp = httpx.post(url, json=payload, headers={"x-goog-api-key": api_key}, timeout=settings.embedding_timeout_seconds)
    resp.raise_for_status()
    # Path: embedding.values
    return resp.json()["embedding"]["values"]


def get_embedding(text: str) -> list[float]:
    """Generates embedding vector based on configured APIs."""
    if GEMINI_API_KEY:
        try:
            return get_gemini_embedding(text, GEMINI_API_KEY)
        except Exception as e:
            print(f"[QDRANT] Gemini embedding failed: {type(e).__name__}. Falling back...")
            
    if OPENAI_API_KEY:
        try:
            headers = {
                "Authorization": f"Bearer {OPENAI_API_KEY}",
                "Content-Type": "application/json",
            }
            payload = {
                "input": text,
                "model": settings.openai_embedding_model
            }
            resp = httpx.post(f"{settings.openai_api_url.rstrip('/')}/embeddings", headers=headers, json=payload,
                              timeout=settings.embedding_timeout_seconds)
            if resp.status_code == 200:
                return resp.json()["data"][0]["embedding"]
        except Exception as e:
            print(f"[QDRANT] OpenAI embedding failed: {type(e).__name__}. Falling back...")
            
    # Hashing fallback. Adjust dimension based on current collection expectation if running locally
    return _get_hashing_embedding(text, dimensions=EMBEDDING_DIM)


def _client_id() -> str:
    """Memories belong to the visitor session that created them."""
    from session import current_client_id
    return current_client_id()


def _scope(category: str | None = None) -> Filter:
    must: list[Condition] = [FieldCondition(key="client_id", match=MatchValue(value=_client_id()))]
    if category:
        must.append(FieldCondition(key="category", match=MatchValue(value=category)))
    return Filter(must=must)


def add_memory(text: str, category: str, metadata: dict | None = None) -> bool:
    """Adds a new event or operator action to vector memory."""
    try:
        vector = get_embedding(text)
        payload = {
            "text": text,
            "category": category,
            **(metadata or {}),
            "client_id": _client_id(),
        }
        
        import uuid
        point_id = str(uuid.uuid4())  # random ints collided and silently overwrote memories
        
        with _LOCK:
            qdrant_client.upsert(
                collection_name=COLLECTION_NAME,
                points=[PointStruct(id=point_id, vector=vector, payload=payload)],
            )
        return True
    except Exception as e:
        print(f"[QDRANT] Error adding memory: {e}")
        return False


def search_memory(query: str, limit: int = 5, category: str | None = None) -> list[dict]:
    """Searches vector database for relevant state facts/events."""
    try:
        vector = get_embedding(query)
        
        query_filter = _scope(category)

        with _LOCK:
            results = qdrant_client.query_points(
                collection_name=COLLECTION_NAME,
                query=vector,
                limit=limit,
                query_filter=query_filter,
            )
        
        return [hit.payload for hit in results.points if hit.payload]
    except Exception as e:
        print(f"[QDRANT] Error searching memory: {e}")
        return []


def clear_memories() -> bool:
    """Deletes the active visitor's memories only. False when the store refused."""
    from qdrant_client.models import FilterSelector
    try:
        with _LOCK:
            qdrant_client.delete(collection_name=COLLECTION_NAME, points_selector=FilterSelector(filter=_scope()))
        print("[QDRANT] Cleared memories for this session.")
        return True
    except Exception as e:
        print(f"[QDRANT] Error clearing memories: {e}")
        return False


def add_investigation(
    case_id: str,
    status: str,
    evidence: list[str],
    hypothesis: str,
    strategy: str,
    notes: str,
    widgets_open: list[str] | None = None,
    actions_taken: list[str] | None = None,
    threat_confidence: float = 98.0,
    next_suggested_action: str = "",
    resolved: bool = False,
    workspace: dict | None = None,
    timestamp: str | None = None,
) -> bool:
    """Helper to store a structured investigation profile in vector memory.
    `workspace` is a full snapshot so the case can be reopened exactly as it was."""
    from datetime import datetime, timezone
    fact_text = (
        f"Investigation {case_id} [Resolved: {resolved}]. status '{status}'. Hypothesis: {hypothesis}. "
        f"Evidence: {', '.join(evidence)}. Chosen Strategy: {strategy}. Operator Notes: {notes}. "
        f"Widgets Active: {', '.join(widgets_open or [])}. Actions Taken: {', '.join(actions_taken or [])}. "
        f"Confidence: {threat_confidence}%. Next step: {next_suggested_action}."
    )
    metadata = {
        "case_id": case_id,
        "status": status,
        "evidence": evidence,
        "hypothesis": hypothesis,
        "strategy": strategy,
        "notes": notes,
        "widgets_open": widgets_open or [],
        "actions_taken": actions_taken or [],
        "threat_confidence": threat_confidence,
        "next_suggested_action": next_suggested_action,
        "resolved": resolved,
        "workspace": workspace,
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
    }
    return add_memory(fact_text, category="investigations", metadata=metadata)


def get_active_investigations() -> list[dict]:
    """Retrieves list of active/saved investigations from Qdrant memory."""
    return search_memory("active cases", limit=10, category="investigations")


def get_latest_investigation() -> dict | None:
    """Most recently saved investigation, by timestamp (not by vector similarity)."""
    from qdrant_client.models import Direction, OrderBy
    try:
        with _LOCK:
            newest, _ = qdrant_client.scroll(
                collection_name=COLLECTION_NAME,
                scroll_filter=_scope("investigations"),
                order_by=OrderBy(key="timestamp", direction=Direction.DESC),
                limit=1,
                with_payload=True,
                with_vectors=False,
            )
    except Exception as e:
        print(f"[QDRANT] Error reading the latest investigation: {e}")
        return None
    return newest[0].payload if newest else None
