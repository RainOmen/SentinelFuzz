"""Real-time event streaming bus for SentinelFuzz Web UI."""

import asyncio
import threading
import time
from typing import Any, Dict, List, Optional, Set


class EventBus:
    """Thread-safe event publishing and subscription broker.

    Campaign worker threads publish events; WebSocket handlers on the asyncio loop
    consume them. Subscriber sets are guarded by a lock because publish() iterates
    them from worker threads while subscribe()/unsubscribe() mutate them on the loop.
    """

    QUEUE_MAXSIZE = 256

    def __init__(self) -> None:
        self._subscribers: Set[asyncio.Queue] = set()
        self._campaign_subscribers: Dict[str, Set[asyncio.Queue]] = {}
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._lock = threading.Lock()

    def set_loop(self, loop: Optional[asyncio.AbstractEventLoop]) -> None:
        """Register (or clear, on shutdown) the primary asyncio event loop."""
        self._loop = loop

    def subscribe(self, campaign_id: Optional[str] = None) -> asyncio.Queue:
        """Create an asyncio queue for a WebSocket subscriber."""
        queue: asyncio.Queue = asyncio.Queue(maxsize=self.QUEUE_MAXSIZE)
        with self._lock:
            if campaign_id:
                self._campaign_subscribers.setdefault(campaign_id, set()).add(queue)
            else:
                self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue, campaign_id: Optional[str] = None) -> None:
        """Remove a subscriber queue when client disconnects."""
        with self._lock:
            if campaign_id and campaign_id in self._campaign_subscribers:
                self._campaign_subscribers[campaign_id].discard(queue)
                if not self._campaign_subscribers[campaign_id]:
                    del self._campaign_subscribers[campaign_id]
            self._subscribers.discard(queue)

    def subscriber_count(self, campaign_id: Optional[str] = None) -> int:
        """Number of live subscribers (global plus campaign-scoped)."""
        with self._lock:
            n = len(self._subscribers)
            if campaign_id:
                n += len(self._campaign_subscribers.get(campaign_id, ()))
            return n

    @staticmethod
    def make_event(event_type: str, data: Dict[str, Any], campaign_id: Optional[str] = None) -> Dict[str, Any]:
        return {
            "type": event_type,
            "campaign_id": campaign_id,
            "timestamp": time.time(),
            "data": data,
        }

    @staticmethod
    def _enqueue(q: asyncio.Queue, msg: Dict[str, Any]) -> None:
        """Put without blocking; under backpressure drop the oldest event.

        Lifecycle events (status/finding) are far rarer than EXEC_TICK, so dropping
        the oldest entry almost always discards a superseded tick.
        """
        try:
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            q.put_nowait(msg)
        except Exception:
            pass

    def publish(self, event_type: str, data: Dict[str, Any], campaign_id: Optional[str] = None) -> None:
        """Publish an event to all interested subscribers safely from any thread."""
        event = self.make_event(event_type, data, campaign_id)

        with self._lock:
            target_queues: List[asyncio.Queue] = list(self._subscribers)
            if campaign_id and campaign_id in self._campaign_subscribers:
                target_queues.extend(self._campaign_subscribers[campaign_id])

        if not target_queues:
            return

        loop = self._loop
        if loop is not None and loop.is_running():
            try:
                running = asyncio.get_running_loop()
            except RuntimeError:
                running = None
            if running is loop:
                for q in target_queues:
                    self._enqueue(q, event)
                return
            for q in target_queues:
                try:
                    loop.call_soon_threadsafe(self._enqueue, q, event)
                except RuntimeError:
                    # Loop closed between the is_running() check and scheduling.
                    return
        else:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                return
            for q in target_queues:
                self._enqueue(q, event)


# Global singleton event bus
event_bus = EventBus()
