"""Send sign-in events to the live shadow stream as they happen, in the order of their times.

The live stream refuses an event that is earlier than the last one it took, takes ten events a second after a
burst, and is away while its server restarts. EventStream holds every event for a few seconds, so that a late one
can still take its place, and waits when the server cannot take one. It keeps events in memory only.
"""
from __future__ import annotations

import codecs
from collections import deque
import heapq
from itertools import chain
import math
import queue
import threading
import time
from typing import NamedTuple

from src.runtime.replay import Refusals, read_event, without_ending
from src.runtime.replay_report import plural, refusal_text
from src.runtime.risk import RETENTION_SECONDS, WINDOW_SECONDS
from src.runtime.service import MAX_BODY

HOLD_SECONDS = 5
MAX_HOLD_SECONDS = 120
# The server compares an event with those of the two minutes before it, and forgets each one after five minutes. Once
# an event is three minutes old, the server may have forgotten some that it has to be compared with.
COMPLETE_SECONDS = RETENTION_SECONDS-WINDOW_SECONDS
SETTLE_SECONDS = 0.5  # Time for the rest of a batch to arrive when its first event is already late.
MAX_HELD_EVENTS = 4000
FIRST_PAUSE = 0.1  # The server takes ten events a second.
LONGEST_PAUSE = 5
LONGEST_WAIT = 0.5  # On Windows, Ctrl+C does not end a wait early.

# Refusals of the risk engine
LATE = 'Late events are rejected; ingestion timestamps must be nondecreasing.'
FUTURE = 'Future events are rejected; retry when the server clock reaches event_ts_utc.'
DUPLICATE = 'Duplicate event_id within the retained replay window.'
# Refusals of the stream itself
TOO_OLD = 'Event is outside the five-minute retention horizon.'
AHEAD = 'The event is more than five minutes ahead of the clock.'
EXPIRED = 'The server did not take the event within five minutes.'
STOPPED = 'The stream was stopped before the server took the event.'
UNANSWERED = 'The server gave no answer, so it may have taken the event.'


class StreamError(Exception):
    """The stream cannot go on. The message is for the user and repeats no submitted data."""


class NotSent(Exception):
    """The event did not reach the server."""


class NoAnswer(Exception):
    """The event was sent, but no answer came back, so the server may have taken it."""


def chunks(stream):
    """The content of a binary stream, as it arrives."""
    # A thread that waits for a buffered stream holds its lock, and Python aborts when it exits meanwhile.
    stream = getattr(stream, 'raw', stream)
    while (chunk := stream.read(65536)) != b'':
        if chunk is None:  # Nothing has arrived, and another user of the pipe made it return at once.
            time.sleep(0.05)
        else:
            yield chunk


def split_lines(chunks):
    """Yield the number and content of every line that is not blank, as numbered_lines() of the replay does.

    The content is None when a line is longer than a live request can be. Such a line is not held in memory.
    """
    number, rest = 0, b''
    for chunk in chain(chunks, [b'\n']):  # The last line may have no ending. A blank one more is skipped.
        *lines, rest = (rest+chunk).split(b'\n')
        for content in lines:
            number += 1
            if number == 1:
                if content.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
                    raise StreamError('The input is UTF-16, which Windows PowerShell 5 writes with ">". '
                                      'Save it as UTF-8.')
                content = content.removeprefix(codecs.BOM_UTF8)
            content = without_ending(content)
            if len(content) > MAX_BODY:
                yield number, None
            elif content.strip():
                yield number, content
        rest = rest[:MAX_BODY+5]  # still too long without a byte order mark and a \r


class Lines:
    """The lines of a binary stream. A thread reads them, so that waiting for the next one can have a time limit."""

    def __init__(self, stream, now=time.time):
        self._lines, self._now, self._closed = queue.Queue(1000), now, False
        threading.Thread(target=self._read, args=(stream,), daemon=True).start()

    def _read(self, stream):
        end = None
        try:
            for number, content in split_lines(chunks(stream)):
                if self._closed:
                    return
                self._lines.put((number, content, self._now()))
        except Exception as error:
            end = error
        self._lines.put(end)

    def get(self, timeout):
        """The number, content and arrival time of the next line. At the end None, or the exception that ended the
        input. Raises queue.Empty when no line arrives in timeout seconds."""
        return self._lines.get(timeout=timeout)

    def close(self):
        """Read no more lines."""
        self._closed = True


class Held(NamedTuple):
    """An event that waits for its turn. Events of the same time keep the order of their lines."""
    happened: float
    line: int
    arrived: float
    event_id: str
    body: bytes


class EventStream:
    """Sends the events of lines to the server, and writes a result or a refusal for every line.

    send(body) returns the status, the JSON object and the Retry-After seconds of the answer. It raises NotSent or
    NoAnswer, or StreamError when another attempt is no use. write(line) gets the dict of an output line, and can raise
    StreamError too. tell(text) gets messages for the person who runs the stream.
    """

    def __init__(self, lines, send, write, tell, *, hold=HOLD_SECONDS,
                 now=time.time, timer=time.monotonic, sleep=time.sleep):
        self.lines, self.send, self.write, self.tell = lines, send, write, tell
        self.hold, self.now, self.timer, self.sleep = hold, now, timer, sleep
        self.open, self.stopping, self.error = True, False, None
        self.held = []  # a heap, so the earliest event is the first
        self.unanswered = set()  # the lines of the held events that the server may have taken
        self.taken, self.taken_ids = deque(), set()  # times and IDs of the last five minutes
        self.latest = -math.inf  # the time of the latest event that the server has got from this stream
        self.pause, self.retry_at, self.unauthorized, self.behind = FIRST_PAUSE, -math.inf, False, False
        self.events = self.incomplete = self.lost_results = self.overtaken = 0
        self.refusals, self.longest_delay = Refusals(), 0.0

    def stop(self):
        """End the input, and send the held events for as long as the server takes them. For signal handlers."""
        self.stopping = True

    def run(self):
        """Send the events until the input has ended and none is held."""
        try:
            while True:
                self._take_lines()
                if not self.open and not self.held:
                    break
                self._forget_expired()
                wait = self._wait_time()
                if wait <= 0:
                    self._send_first()
                elif self.stopping and not self.open:
                    self._refuse_held()
                else:
                    self._wait(min(wait, LONGEST_WAIT))
        except StreamError:
            self._refuse_held()
            raise
        if self.error:
            raise self.error

    # The input

    def _take_lines(self):
        """Take the lines that have arrived, while there is room for their events."""
        if self.stopping:
            self.lines.close()
            while self.open:
                self.open = self._take_line(0)
        for _ in range(1000):  # Then it is the turn of the held events again.
            if not self.open or len(self.held) >= MAX_HELD_EVENTS or not self._take_line(0):
                break

    def _take_line(self, timeout):
        """Take the next line, or wait for it until the time is over. Return whether there was one."""
        try:
            line = self.lines.get(timeout)
        except queue.Empty:
            return False
        if line is None or isinstance(line, Exception):
            self.open = False
            if line:
                self.error = line if isinstance(line, StreamError) else StreamError(f'Cannot read the events: {line}')
            return False
        number, content, arrived = line
        try:
            event, happened = read_event(content)
        except ValueError as error:
            self._refuse(number, str(error))
            return True
        event_id = event['event_id'].lower()
        if happened <= self.now()-RETENTION_SECONDS:
            self._refuse(number, TOO_OLD, event_id)
        elif happened > self.now()+RETENTION_SECONDS:
            self._refuse(number, AHEAD, event_id)
        else:
            heapq.heappush(self.held, Held(happened, number, arrived, event_id, content))
        return True

    def _wait(self, seconds):
        if self.open and len(self.held) < MAX_HELD_EVENTS:
            self._take_line(seconds)
        else:
            self.sleep(seconds)

    # The turn of an event

    def _due(self, event):
        """The time to send an event. An earlier one can still arrive before it."""
        if not self.open:
            return event.happened
        return max(event.happened+self.hold, event.arrived+min(self.hold, SETTLE_SECONDS))

    def _wait_time(self):
        """The seconds until the first event can be sent."""
        if not self.held:
            return math.inf
        return max(self._due(self.held[0])-self.now(), self.retry_at-self.timer())

    def _send_first(self):
        event = self.held[0]
        if event.happened <= self.now()-RETENTION_SECONDS:
            return self._refuse_first(EXPIRED)
        if event.event_id in self.taken_ids:
            return self._refuse_first(DUPLICATE)
        try:
            status, answer, seconds = self.send(event.body)
        except NotSent as error:
            return self._try_again(str(error))
        except NoAnswer as error:
            self.unanswered.add(event.line)
            self.latest = max(self.latest, event.happened)
            return self._try_again(str(error))
        if status == 401:
            if self.unauthorized:
                raise StreamError('The server refuses the signature. SENTINEL_INGEST_SECRET has to be the same for '
                                  'the server and the adapter.')
            self.unauthorized = True  # A computer that was asleep may have sent a signature that was too old.
            return self._try_again('The server refuses the signature.')
        self.unauthorized = False
        reason = server_text(answer, 'reason') or server_text(answer, 'error')
        if status in (409, 429, 503) or reason == FUTURE:  # The clock can go back a little when it is set.
            return self._try_again(reason or 'The server is busy.', seconds, patience=30 if status == 429 else 2)
        self.pause = FIRST_PAUSE
        result = answer.get('result')
        if status == 200 and isinstance(result, dict) and result.get('event_id') == event.event_id:
            return self._take_first(result)
        if status != 400 or not reason:
            raise StreamError(f'An answer with status {status} does not come from Kör. Check --port.')
        if reason == DUPLICATE and event.line in self.unanswered:
            self.lost_results += 1
            return self._take_first(None)
        self._refuse_first(EXPIRED if reason == TOO_OLD else reason)

    def _try_again(self, reason, seconds=0, patience=2):
        """Wait before the next attempt, longer each time. Say so when the first event is patience seconds late."""
        if not self.behind and self.now()-self._due(self.held[0]) > patience:
            self.behind = True
            self.tell(f'Waiting for the server with {plural(len(self.held), "event")}. {reason}')
        self.retry_at = self.timer()+min(max(self.pause, seconds), LONGEST_PAUSE)
        self.pause = min(2*self.pause, LONGEST_PAUSE)

    def _take_first(self, result):
        event = heapq.heappop(self.held)
        self.events += 1
        self.latest = max(self.latest, event.happened)
        self.unanswered.discard(event.line)
        self.taken.append((event.happened, event.event_id))
        self.taken_ids.add(event.event_id)
        if self.behind and self._wait_time() > 0:
            self.behind = False
            self.tell('The server takes the events in time again.')
        incomplete = self.now()-event.happened > COMPLETE_SECONDS
        self.incomplete += incomplete
        self._write({'line': event.line, 'event_id': event.event_id,
                     **({'taken_late': True} if incomplete else {}), 'result': result})

    def _refuse_first(self, reason):
        event = heapq.heappop(self.held)
        if event.line in self.unanswered and reason in (LATE, EXPIRED, STOPPED):
            reason = UNANSWERED
        elif reason == LATE and event.happened < self.latest:
            self.longest_delay = max(self.longest_delay, event.arrived-event.happened)
        elif reason == LATE:
            self.overtaken += 1
        self.unanswered.discard(event.line)
        self._refuse(event.line, reason, event.event_id)

    def _refuse_held(self):
        while self.held:
            self._refuse_first(STOPPED)

    def _refuse(self, line, reason, event_id=None):
        self.refusals.add(line, reason)
        self._write({'line': line, **({'event_id': event_id} if event_id else {}), 'refused': reason})

    def _write(self, line):
        """Write an output line. When that fails, the stream ends as after stop()."""
        try:
            self.write(line)
        except StreamError as error:
            self.error = self.error or error
            self.stop()

    def _forget_expired(self):
        while self.taken and self.taken[0][0] <= self.now()-RETENTION_SECONDS:
            self.taken_ids.discard(self.taken.popleft()[1])

    def summary(self):
        counts = self.refusals.report()
        lines = [f'Kör took {plural(self.events, "event")} and refused {plural(counts["refused"], "line")}.',
                 *refusal_text('Refused lines', counts)]
        if self.incomplete or self.lost_results or self.longest_delay or self.overtaken or self.held:
            lines.append('')
        if self.incomplete:
            lines.append(f'The server took {plural(self.incomplete, "event")} more than three minutes late, so the counts '
                         'of the two minutes before may be too low.')
        if self.lost_results:
            lines.append(f'The answer to {plural(self.lost_results, "event")} was lost, so the result is null.')
        if self.longest_delay:
            hold = math.floor(self.longest_delay)+1
            lines.append(f'Late events came up to {self.longest_delay:.1f} seconds after they happened.'
                         + ('' if hold <= self.hold else f' --hold {hold} waits for them.' if hold <= MAX_HOLD_SECONDS else
                            ' The live stream cannot wait so long, but the replay can sort them.'))
        if self.overtaken:
            lines.append(f'{plural(self.overtaken, "event")} came after a later one that an earlier run or another program '
                         'had sent.')
        if self.held:  # A second Ctrl+C stopped the stream at once.
            lines.append(f'No output line says what became of {plural(len(self.held), "held event")}.')
        return '\n'.join(lines)


def server_text(answer, name):
    """A text of the server, or None if it is missing or not safe to show."""
    text = answer.get(name)
    return text if isinstance(text, str) and 0 < len(text) <= 200 and text.isascii() and text.isprintable() else None
