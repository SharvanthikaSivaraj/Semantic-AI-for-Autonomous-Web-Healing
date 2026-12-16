from abc import ABC, abstractmethod
import os
from pathlib import Path
import queue
import threading
from typing import Optional, Union

from agent.schema import AppEvent


class Exporter(ABC):
    """Abstract base class for exporting captured AppEvent records."""

    @abstractmethod
    def export(self, event: AppEvent) -> None:
        """Queue or emit a single captured event without blocking the caller."""

    @abstractmethod
    def close(self) -> None:
        """Flush pending events and release underlying resources."""


class JsonlExporter(Exporter):
    """Non-blocking JSONL file exporter backed by a bounded queue and daemon thread."""

    def __init__(
        self,
        file_path: Optional[Union[str, Path]] = None,
        max_queue_size: int = 1000,
    ) -> None:
        resolved = file_path or os.getenv("LOG_FILE_PATH") or "events.jsonl"
        self.file_path = Path(resolved)
        self._queue: queue.Queue[Optional[AppEvent]] = queue.Queue(maxsize=max_queue_size)
        self._closed = False
        self._close_lock = threading.Lock()
        self._worker = threading.Thread(
            target=self._worker_loop,
            name="jsonl-exporter",
            daemon=True,
        )
        self._worker.start()

    def export(self, event: AppEvent) -> None:
        if self._closed:
            return
        try:
            self._queue.put_nowait(event)
        except Exception:
            # Drop silently when queue is full or exporter is in an invalid state.
            pass

    def _worker_loop(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is None:
                    return
                if self.file_path.parent:
                    self.file_path.parent.mkdir(parents=True, exist_ok=True)
                with self.file_path.open("a", encoding="utf-8") as f:
                    f.write(item.model_dump_json() + "\n")
            except Exception:
                # Never let disk or serialization errors crash the background thread.
                pass
            finally:
                self._queue.task_done()

    def close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        try:
            # Drain all queued events before sending the shutdown sentinel.
            self._queue.join()
            self._queue.put_nowait(None)
            self._worker.join(timeout=2.0)
        except Exception:
            pass
