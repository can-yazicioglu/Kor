"""Replay recorded sign-in events through the live shadow engine, offline.

Runs a JSON Lines file of trusted events through the engine of the live stream, with the time of
each event as the server clock. Reports what Kör would have recommended and, with review labels,
the attacks it missed and its false alarms. Opens no connection and enforces nothing.
"""
from __future__ import annotations

import argparse
from array import array
import codecs
from contextlib import contextmanager, nullcontext
from datetime import datetime
import io
import json
import math
import os
import re
import stat
import sys
import time
import uuid

from src.runtime.replay_report import LABELS, Tally, text_report
from src.runtime.risk import RUNTIME_POLICY_VERSION, EventValidationError, validate_event
from src.runtime.service import (APIError, MAX_BODY, MAX_TRUSTED_EVENTS, TRUSTED_BURST, TRUSTED_RATE, RateLimiter,
                                 RuntimeService, pad_event_time, strict_json)

REPORT_VERSION = 'els-replay-report-v1'
SCENARIO = re.compile(r'[a-z0-9_-]{1,40}')
MAX_SCENARIOS = 50


class ReplayError(ValueError):
    """The replay cannot run. The message is for the user and repeats no submitted data."""


def without_ending(line):
    return line.removesuffix(b'\n').removesuffix(b'\r')


def numbered_lines(stream):
    """Yield the number, start and content of every line that is not blank.

    The content is None when a line is longer than a live request can be. The rest of such a line
    is skipped without holding it in memory.
    """
    position, head = stream.tell(), stream.read(3)
    if head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        raise ReplayError('The input is UTF-16, which Windows PowerShell 5 writes with ">". Save it as UTF-8.')
    if head == codecs.BOM_UTF8:
        position += len(head)
    stream.seek(position)
    number = 0
    while line := stream.readline(MAX_BODY+2):  # the limit and \r\n
        number += 1
        start, position = position, position+len(line)
        content = without_ending(line)
        if len(content) > MAX_BODY:
            content = None
            while line and not line.endswith(b'\n'):
                line = stream.readline(MAX_BODY)
                position += len(line)
        elif not content.strip():
            continue
        yield number, start, content


def read_object(content):
    if content is None:
        raise ValueError(f'The line is longer than {MAX_BODY:,} bytes, the limit of a live request.')
    try:
        return strict_json(content)
    except APIError:
        raise ValueError('The line is not a JSON object, repeats a name, nests more than 32 levels or holds a '
                         'number that is not finite.') from None


def read_event(content):
    """The event of a line as the live stream takes it, and its time."""
    event = pad_event_time(read_object(content))
    try:
        validate_event(event)
    except OverflowError:
        raise ValueError('A feature holds a number that is too large.') from None
    return event, datetime.fromisoformat(event['event_ts_utc'][:-1]+'+00:00').timestamp()


def read_label(content):
    """The event ID of a review record, with its label and scenario.

    The live review route takes an event ID and a label. A scenario also names the kind of attack
    or of normal behavior, so that a kind that is always missed stays visible beside the totals.
    """
    record = read_object(content)
    if not {'event_id', 'label'} <= set(record) <= {'event_id', 'label', 'scenario'}:
        raise ValueError('A label needs an event_id and a label, and it can have a scenario.')
    try:
        event_id = uuid.UUID(record['event_id'])
        if not event_id.int or str(event_id) != record['event_id'].lower():
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise ValueError('event_id must be a canonical, nonzero UUID.') from None
    label, scenario = record['label'], record.get('scenario')
    if label not in LABELS:
        raise ValueError('label must be normal or suspicious.')
    if scenario is not None and (not isinstance(scenario, str) or not SCENARIO.fullmatch(scenario)):
        raise ValueError('scenario must be 1 to 40 lowercase letters, digits, hyphens or underscores.')
    return str(event_id), (label, scenario)


class Refusals:
    """Refused lines, counted by reason. A reason never repeats a submitted value."""
    def __init__(self):
        self.reasons = {}

    def add(self, number, reason):
        entry = self.reasons.setdefault(reason, {'reason': reason, 'lines': 0, 'first_line': number})
        entry['lines'] += 1
        entry['first_line'] = min(entry['first_line'], number)

    def report(self):
        entries = sorted(self.reasons.values(), key=lambda entry: (-entry['lines'], entry['first_line']))
        return {'refused': sum(entry['lines'] for entry in entries), 'refusals': entries}


class Labels:
    """The review labels by event ID. As in the live route, a later label replaces an earlier one."""
    def __init__(self, stream):
        self.kinds, self.used, self.refusals, self.lines = {}, set(), Refusals(), 0
        known = {}
        for number, _, content in numbered_lines(stream):
            self.lines += 1
            try:
                event_id, kind = read_label(content)
            except ValueError as error:
                self.refusals.add(number, str(error))
                continue
            if kind not in known:
                known[kind] = kind
                if len({scenario for _, scenario in known}-{None}) > MAX_SCENARIOS:
                    raise ReplayError(f'The labels name more than {MAX_SCENARIOS} scenarios. A scenario is a kind of '
                                      'attack or of normal behavior, not a name for one event.')
            self.kinds[event_id] = known[kind]

    def take(self, event_id):
        kind = self.kinds.get(event_id)
        if kind is not None:
            self.used.add(event_id)
        return kind

    def report(self):
        return {'lines': self.lines, **self.refusals.report(), 'without_event': len(self.kinds)-len(self.used)}


class Recording:
    """The valid events of a seekable binary stream, in the order of their times.

    Checks every line, and keeps only where the valid ones start and when their events happened,
    so that a long recording does not have to fit in memory. Reads each event again in its turn.
    """
    def __init__(self, stream, refuse, progress):
        self.stream = stream
        self.numbers, self.starts, self.times = array('q'), array('q'), array('d')
        self.lines = self.late_events = 0
        self.largest_delay = 0.0
        latest = -math.inf
        for number, start, content in numbered_lines(stream):
            self.lines += 1
            progress(f'Checked {self.lines:,} lines')
            try:
                _, happened = read_event(content)
            except ValueError as error:
                refuse(number, str(error))
                continue
            self.numbers.append(number)
            self.starts.append(start)
            self.times.append(happened)
            latest = max(latest, happened)
            self.late_events += happened < latest
            self.largest_delay = max(self.largest_delay, latest-happened)

    def __len__(self):
        return len(self.times)

    def __iter__(self):
        """Yield the line number, event and time of each event. Equal times keep the order of the lines."""
        order = range(len(self))
        if self.late_events:
            order = sorted(order, key=self.times.__getitem__)
        for index in order:
            self.stream.seek(self.starts[index])
            try:
                event, happened = read_event(without_ending(self.stream.readline(MAX_BODY+2)))
            except ValueError:
                happened = None
            if happened != self.times[index]:
                raise ReplayError('The input changed while it was read.')
            yield self.numbers[index], event, happened


def replay(events, labels=None, decisions=None, progress=lambda text: None, **artifacts):
    """Replay recorded events and return the report.

    events and labels are seekable binary streams of JSON lines. decisions is a text stream that
    gets a JSON line for every event line. progress is called with a short text for every line.
    artifacts are the artifact paths of RuntimeService.
    """
    clock = 0.0
    service = RuntimeService(now=lambda: clock, demo_enabled=False, **artifacts)
    if not service.readiness()['policy_ready']:
        raise ReplayError('The model or the reliability policy is missing or corrupted. '
                          'Check the files with python3 scripts/preflight.py.')
    engine, limiter = service.trusted, RateLimiter(now=lambda: clock)
    known_labels = Labels(labels) if labels is not None else None
    tally, refusals = Tally(), Refusals()

    def write(line):
        if decisions is not None:
            decisions.write(json.dumps(line, allow_nan=False, separators=(',', ':'))+'\n')

    def refuse(number, reason):
        refusals.add(number, reason)
        write({'line': number, 'refused': reason})

    recording = Recording(events, refuse, progress)
    if not recording.lines:
        raise ReplayError('The input holds no events.')
    most_retained = over_request_limit = 0
    for done, (number, event, happened) in enumerate(recording):
        progress(f'Replayed {done:,} of {len(recording):,} events')
        clock = happened
        if not done:
            engine.reset()  # The two-minute startup window starts with the first event.
        try:
            limiter.take('trusted_events', TRUSTED_BURST, TRUSTED_RATE)
        except APIError:
            over_request_limit += 1
        if engine.expire() >= MAX_TRUSTED_EVENTS:
            refuse(number, f'The live stream holds at most {MAX_TRUSTED_EVENTS:,} events of the last five minutes.')
            continue
        try:
            result = engine.ingest(event)
        except EventValidationError as error:
            refuse(number, str(error))
            continue
        most_retained = max(most_retained, len(engine._records))
        record = engine._records[-1]  # also holds the context groups of the event
        kind = known_labels.take(record['event']['event_id']) if known_labels else None
        tally.add(record, kind)
        write({'line': number, **({'label': kind[0]} if kind else {}),
               **({'scenario': kind[1]} if kind and kind[1] else {}), 'result': result})

    return {'schema_version': REPORT_VERSION, 'mode': 'offline_shadow_replay', 'enforcement': 'none',
            'model_version': service.model['model_version'], 'policy_version': service.policy['policy_version'],
            'sequence_policy_version': RUNTIME_POLICY_VERSION,
            'input': {'lines': recording.lines, **refusals.report(), 'late_events': recording.late_events,
                      'largest_delay_seconds': round(recording.largest_delay, 6)},
            'live_limits': {'most_retained_events': most_retained, 'capacity_events': MAX_TRUSTED_EVENTS,
                            'events_over_request_limit': over_request_limit, 'request_burst': TRUSTED_BURST,
                            'requests_per_second': TRUSTED_RATE},
            **tally.report(),
            'labels': {**known_labels.report(), **tally.label_report()} if known_labels else None}


# The command line

def open_input(path):
    """A seekable binary stream of a file, or of standard input for -. Reads a pipe into memory."""
    if path == '-' and sys.stdin is None:
        raise ReplayError('Standard input is closed.')
    stream = sys.stdin.buffer if path == '-' else open(path, 'rb')
    # On Windows, Python calls a pipe seekable, but seeking in one has no effect.
    if stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        return stream
    with stream:
        return io.BytesIO(stream.read())


@contextmanager
def new_file(path):
    """A new text file that only its owner can read. An error removes it again."""
    stream = open(path, 'x', encoding='utf-8', newline='\n',
                  opener=lambda name, flags: os.open(name, flags, 0o600))
    try:
        with stream:
            yield stream
    except BaseException:
        os.unlink(path)
        raise


@contextmanager
def progress_line():
    """A function that shows a text on the terminal, once a second. The line is cleared at the end."""
    shown, width = time.monotonic(), 0

    def show(text):
        nonlocal shown, width
        if time.monotonic()-shown >= 1:
            shown, width = time.monotonic(), max(width, len(text))
            print(f'\r{text:<{width}}', end='', file=sys.stderr, flush=True)

    try:
        yield show if sys.stderr and sys.stderr.isatty() else lambda text: None
    finally:
        if width:
            print(f'\r{" "*width}\r', end='', file=sys.stderr, flush=True)


def print_now(text, file=None):
    """Print to standard output, or to another standard stream, and do not keep the text when that fails."""
    file = file or sys.stdout
    try:
        print(text, file=file, flush=True)
    except BaseException:
        # At exit, Python writes the rest of the text again, which would fail or wait again.
        os.dup2(os.open(os.devnull, os.O_WRONLY), file.fileno())
        raise


def main():
    parser = argparse.ArgumentParser(
        prog='python3 -m src.runtime.replay',
        description='Replay recorded sign-in events through the live shadow engine, offline, and report what it '
                    'would have recommended. With review labels, also what it missed and its false alarms.',
        epilog='Exit codes: 0 when every line was accepted, 1 when the replay failed, 2 for a usage error, 3 when '
               'the replay refused some lines and 130 after Ctrl+C.')
    parser.add_argument('events', metavar='EVENTS',
                        help='JSON Lines file with a trusted event on every line, - for standard input')
    parser.add_argument('--labels', metavar='FILE',
                        help='JSON Lines file with a review on every line: event_id, label (normal or suspicious) '
                             'and an optional scenario')
    parser.add_argument('--decisions', metavar='FILE',
                        help='write the result of every event to this new file, as JSON Lines')
    parser.add_argument('--json', action='store_true', help='print the report as JSON')
    args = parser.parse_args()
    if args.events == args.labels == '-':
        parser.error('EVENTS and --labels cannot both be standard input.')
    if args.decisions == '-':
        parser.error('--decisions needs the name of a new file.')
    if sys.stdout:
        # Code pages such as cp1251 have no "ö". Write such a character as an escape instead of failing.
        sys.stdout.reconfigure(errors='backslashreplace')
    try:
        with (open_input(args.events) as events,
              open_input(args.labels) if args.labels is not None else nullcontext() as labels,
              new_file(args.decisions) if args.decisions is not None else nullcontext() as decisions):
            with progress_line() as progress:
                report = replay(events, labels, decisions, progress)
            if decisions:
                decisions.flush()  # so that a full disk is an error before the report is printed
            try:
                print_now(json.dumps(report, indent=2, allow_nan=False) if args.json else text_report(report))
            except OSError as error:
                raise ReplayError(f'Cannot write the report: {error}') from None
    except ReplayError as error:
        parser.exit(1, f'{error}\n')
    except OSError as error:
        parser.exit(1, f'Cannot read or write: {error}\n')
    except KeyboardInterrupt:
        parser.exit(130, 'The replay was stopped.\n')
    refused = report['input']['refused']+(report['labels']['refused'] if report['labels'] else 0)
    return 3 if refused else 0


if __name__ == '__main__':
    raise SystemExit(main())
