"""RiskEngine for streams that hold thousands of events, with the same results.

For a new event, RiskEngine needs the retained events with the same event ID, session or account, and those
of the same source from the last two minutes. It goes through all retained events to find them.
IndexedRiskEngine finds them in an index and gives RiskEngine only these. The rules stay in
src/runtime/risk.py, which the tuning protocol pins.
"""
from __future__ import annotations

from bisect import bisect_right
from contextlib import contextmanager

from src.runtime import risk

KEYS = ('event_id', 'session_token', 'account_token', 'source_token')


class IndexedRiskEngine(risk.RiskEngine):
    """The time an event takes depends on the events it is compared with, not on all retained events."""

    def reset(self):
        super().reset()
        # For every key and token, the numbers of the records that hold it, oldest first.
        self._index = {key: {} for key in KEYS}
        self._first = 0  # The number of self._records[0]. The records after it have the next numbers.

    def expire(self):
        """Drop the events that are five minutes old, with their labels. Return how many are left."""
        horizon = self.now()-risk.RETENTION_SECONDS
        expired = 0
        for record in self._records:  # Oldest first, because RiskEngine refuses late events.
            event = record['event']
            if event['_ts'] > horizon:
                break
            for key, tokens in self._index.items():
                numbers = tokens[event[key]]
                del numbers[0]
                if not numbers:
                    del tokens[event[key]]
            expired += 1
        del self._records[:expired]
        self._first += expired
        return len(self._records)

    def ingest(self, event):
        # RiskEngine counts its records to refuse an event when the store is full, so it then gets all of them.
        full = len(self._records) >= risk.MAX_EVENTS
        with self._reading(self._records if full else self._related(event)):
            result = super().ingest(event)
            record = self._records[-1]
        for key, tokens in self._index.items():
            tokens.setdefault(record['event'][key], []).append(self._first+len(self._records))
        self._records.append(record)
        return result

    def feedback(self, event_id, label):
        with self._reading(self._records):
            return super().feedback(event_id, label)

    def snapshot(self):
        with self._reading(self._records):
            return super().snapshot()

    @contextmanager
    def _reading(self, records):
        """Let RiskEngine work on these records, then put the complete list back.

        A call that succeeds drops expired events, and a refused one leaves everything as it was.
        """
        complete, self._records = self._records, records
        try:
            yield
        finally:
            self._records = complete
        self.expire()

    def _related(self, event):
        """The records that RiskEngine can use for this event, oldest first. The event is not checked yet."""
        related = set()
        for key, tokens in self._index.items():
            token = event.get(key) if isinstance(event, dict) else None
            # Tokens are stored in lower case. RiskEngine also accepts UUIDs in upper case.
            numbers = tokens.get(token.lower(), []) if isinstance(token, str) else []
            if numbers and key == 'source_token':
                # Of the events that share only the source, RiskEngine uses those of the two minutes before
                # the new event. A new event cannot be older than the last one.
                start = self._last_event_ts-risk.WINDOW_SECONDS
                numbers = numbers[bisect_right(numbers, start, key=lambda number: self._record(number)['event']['_ts']):]
            related.update(numbers)
        return [self._record(number) for number in sorted(related)]

    def _record(self, number):
        return self._records[number-self._first]
