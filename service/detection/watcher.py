import argparse
from pathlib import Path
import time
from typing import Callable, List, Optional

from pydantic import ValidationError

from agent.schema import AppEvent
from service.detection.baseline import BaselineStore, DetectionConfig, parse_event_time
from service.detection.incident import AnomalyType, Incident
from service.detection.rules import IncidentDeduper, evaluate
from service.detection.static_scan import scan_source


def default_on_incident(
    incident: Incident,
    output_path: Path = Path("incidents.jsonl"),
) -> None:
    """Print a one-line summary and append the incident JSON to incidents.jsonl."""
    print(
        f"[{incident.severity.value}] {incident.anomaly_type.value} "
        f"route={incident.route} category={incident.bug_category.value} "
        f"sig={incident.signature}"
    )
    with output_path.open("a", encoding="utf-8") as f:
        f.write(incident.model_dump_json() + "\n")


class EventWatcher:
    """Robustly tails a JSONL event log and runs detection + deduplication."""

    def __init__(
        self,
        log_path: Path | str,
        on_incident: Optional[Callable[[Incident], None]] = None,
        config: Optional[DetectionConfig] = None,
        from_start: bool = False,
        poll_interval: float = 0.5,
        on_event: Optional[Callable[[AppEvent], None]] = None,
        saved_position: Optional[tuple[int, int]] = None,
        on_position: Optional[Callable[[int, int], None]] = None,
    ) -> None:
        """`saved_position` is (inode, byte offset) from a previous run; `on_position(inode, offset)`
        is called whenever the tail position advances so the caller can persist it."""
        self.log_path = Path(log_path)
        self.on_incident = on_incident or default_on_incident
        self.on_event = on_event
        self.config = config or DetectionConfig()
        self.from_start = from_start
        self.poll_interval = poll_interval

        self.store = BaselineStore(config=self.config)
        self.deduper = IncidentDeduper(cooldown_seconds=self.config.cooldown_seconds)
        self.malformed_count = 0

        self._inode: Optional[int] = None
        self._offset: int = 0
        self._initialized = False
        self._saved_position = saved_position
        self.on_position = on_position
        self._saw_missing = False
        self._seek_end = False

    def _report_position(self) -> None:
        if self.on_position is not None and self._inode is not None:
            try:
                self.on_position(self._inode, self._offset)
            except Exception:
                pass

    def _init_position(self) -> None:
        if not self.log_path.exists():
            return
        st = self.log_path.stat()
        self._inode = st.st_ino
        saved = self._saved_position
        if self.from_start:
            self._offset = 0  # explicit opt-in: replay everything
        elif saved is not None:
            saved_inode, saved_offset = saved
            # Same file and not truncated -> resume where we left off (nothing written while down is lost).
            # Rotated/truncated while down -> the whole current file is new.
            self._offset = saved_offset if (saved_inode == st.st_ino and saved_offset <= st.st_size) else 0
        elif self._saw_missing:
            self._offset = 0  # file appeared after we started: all of it is new
        else:
            self._offset = st.st_size  # first ever run: default to the END of the file
            self._seek_end = True
        self._initialized = True
        self._report_position()

    def poll_once(self) -> List[Incident]:
        """Read any newly completed lines from log_path and return emitted incidents."""
        if not self.log_path.exists():
            if not self._initialized:
                self._saw_missing = True
            return []

        st = self.log_path.stat()
        if not self._initialized:
            self._init_position()
            if self._seek_end:
                return []
        elif st.st_ino != self._inode or st.st_size < self._offset:
            # Handle file rotation or truncation.
            self._inode = st.st_ino
            self._offset = 0

        emitted: List[Incident] = []
        with self.log_path.open("rb") as f:
            f.seek(self._offset)
            data = f.read()

        if not data:
            return emitted

        # Only consume complete newline-terminated lines; leave partial trailing bytes for next poll.
        last_nl = data.rfind(b"\n")
        if last_nl == -1:
            return emitted

        complete_chunk = data[: last_nl + 1]
        # The saved position advances only AFTER every incident in this chunk has been handed to
        # on_incident (which persists it). A crash mid-chunk re-reads the chunk on restart; the
        # caller's replay guard and signature dedupe make that idempotent.
        new_offset = self._offset + len(complete_chunk)

        for raw_line in complete_chunk.splitlines():
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                event = AppEvent.model_validate_json(line)
            except (ValidationError, ValueError):
                self.malformed_count += 1
                continue

            if self.on_event is not None:
                try:
                    self.on_event(event)
                except Exception:
                    pass

            incidents = evaluate(event, self.store, self.config)
            event_time = parse_event_time(event.timestamp)
            has_spike = any(inc.anomaly_type == AnomalyType.LATENCY_SPIKE for inc in incidents)

            for inc in incidents:
                if self.deduper.check(inc, event_time=event_time):
                    self.on_incident(inc)
                    emitted.append(inc)

            self.store.update(event, exclude_latency=has_spike)

        self._offset = new_offset
        self._report_position()
        return emitted

    def watch(self) -> None:
        """Continuously poll the log file until interrupted."""
        while True:
            self.poll_once()
            time.sleep(self.poll_interval)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Watch events.jsonl and detect anomalies.")
    parser.add_argument("--log", default="events.jsonl", help="Path to events JSONL file.")
    parser.add_argument(
        "--from-start",
        action="store_true",
        help="Read existing events from the beginning of the file.",
    )
    parser.add_argument(
        "--scan",
        nargs="*",
        default=[],
        help="Optional source paths to run AST static scan on at startup.",
    )
    args = parser.parse_args(argv)

    watcher = EventWatcher(log_path=args.log, from_start=args.from_start)

    if args.scan:
        scan_paths = [Path(p) for p in args.scan]
        for inc in scan_source(scan_paths):
            if watcher.deduper.check(inc):
                watcher.on_incident(inc)

    try:
        watcher.watch()
    except KeyboardInterrupt:
        print("\nWatcher stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
