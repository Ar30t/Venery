"""Bridge Tracer web callbacks to asyncio queues for WebSocket subscribers."""

from __future__ import annotations

import asyncio
import logging
import threading
from collections import defaultdict
from typing import Any


logger = logging.getLogger(__name__)


class ScanEventBus:
    """Fan scan events out from worker threads to per-WebSocket asyncio queues.

    Events are produced synchronously on a scan's worker thread (via the Tracer
    callback) but consumed on the FastAPI serving loop. ``asyncio.Queue`` is not
    thread-safe and ``put_nowait`` resolves loop-bound futures, so enqueuing from
    the wrong thread silently fails to wake the serving loop's selector and the
    live stream stalls. Every enqueue is therefore marshalled onto the serving
    loop with ``call_soon_threadsafe``. The subscriber registry is guarded by a
    ``threading.Lock`` because both the loop thread (subscribe/unsubscribe) and
    worker threads (publish) touch it.
    """

    def __init__(self) -> None:
        self._queues: dict[str, list[asyncio.Queue[dict[str, Any]]]] = defaultdict(list)
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Record the FastAPI serving loop that owns the subscriber queues."""
        self._loop = loop

    async def subscribe(self, scan_id: str) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=512)
        with self._lock:
            self._queues[scan_id].append(queue)
        return queue

    async def unsubscribe(self, scan_id: str, queue: asyncio.Queue[dict[str, Any]]) -> None:
        with self._lock:
            subs = self._queues.get(scan_id, [])
            if queue in subs:
                subs.remove(queue)
            if not subs:
                self._queues.pop(scan_id, None)

    def publish(self, scan_id: str, event: dict[str, Any]) -> None:
        with self._lock:
            queues = list(self._queues.get(scan_id, []))
        if not queues:
            return

        loop = self._loop
        if loop is not None and not loop.is_closed():
            for queue in queues:
                try:
                    loop.call_soon_threadsafe(self._enqueue, queue, event)
                except RuntimeError:
                    # Loop is shutting down — drop rather than crash the worker.
                    logger.debug("Event bus loop unavailable; dropping event", exc_info=True)
        else:
            # No serving loop bound (pre-startup or tests). Best-effort direct
            # enqueue; there is no cross-loop hazard without a bound loop.
            for queue in queues:
                self._enqueue(queue, event)

    @staticmethod
    def _enqueue(queue: asyncio.Queue[dict[str, Any]], event: dict[str, Any]) -> None:
        """Drop-oldest enqueue, run on the loop thread that owns the queue."""
        try:
            queue.put_nowait(event)
        except asyncio.QueueFull:
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass


event_bus = ScanEventBus()
