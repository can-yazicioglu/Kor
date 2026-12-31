"""The stream mode of the adapter: the order of the events, waiting for the server, and the command line."""
from collections import Counter, deque
import codecs
from contextlib import contextmanager
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import queue
import random
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import tracemalloc
import unittest
from unittest.mock import Mock, patch
import uuid

from src.runtime import adapter, event_stream
from src.runtime.event_stream import (AHEAD, DUPLICATE, EXPIRED, LATE, STOPPED, TOO_OLD, UNANSWERED, EventStream,
                                      Lines, NoAnswer, NotSent, StreamError, split_lines)
from src.runtime.replay import numbered_lines, replay
from src.runtime.service import APIError, MAX_BODY, RuntimeService, sign_payload
from test_replay import EVENTS, START, event, lines, random_recording
from test_runtime_hardening import local_server

ROOT = Path(__file__).resolve().parents[1]
KEY = 'a'*64
with patch.object(sys, 'path', [str(ROOT/'scripts'), *sys.path]):
    import live_example


def happened(record):
    """The time of an event in seconds after START."""
    return datetime.fromisoformat(record['event_ts_utc'][:-1]+'+00:00').timestamp()-START.timestamp()


class Live:
    """A stream, its input and the live service, in a time that passes only while one of them waits.

    deliveries holds the arrival and the record or content of every line. All times are seconds after START.
    """

    def __init__(self, deliveries, *, end=0, **options):
        self.time, self.number = 0.0, 0
        self.deliveries = deque(sorted(deliveries, key=lambda delivery: delivery[0]))
        self.end = max([end, *(arrival for arrival, _ in self.deliveries)])
        self.records = [record for _, record in self.deliveries]
        self.away, self.lost_requests, self.lost_answers, self.answers = [], set(), set(), {}
        self.server_clock, self.closed = self.now, False
        self.attempts, self.sent, self.output, self.messages, self.most_held = 0, {}, {}, [], 0
        self.restart()
        self.stream = EventStream(self, self.send, self.write, self.tell, now=self.now, timer=lambda: self.time,
                                  sleep=self.sleep, **options)

    def restart(self):
        self.service = RuntimeService(now=lambda: self.server_clock(), rate_now=lambda: self.time, secret=KEY, demo_enabled=False)

    def now(self):
        return START.timestamp()+self.time

    def sleep(self, seconds):
        assert 0 < seconds <= .5
        self.time += seconds

    def get(self, timeout):
        """The next line of the input, as Lines.get() gives it."""
        self.most_held = max(self.most_held, len(self.stream.held))
        arrival = self.deliveries[0][0] if self.deliveries else self.end
        if arrival > self.time+timeout:
            self.time += timeout
            raise queue.Empty
        self.time = max(self.time, arrival)
        if not self.deliveries:
            return None
        self.number += 1
        record = self.deliveries.popleft()[1]
        (_, content), = split_lines([record if isinstance(record, bytes) else json.dumps(record).encode()])
        return self.number, content, START.timestamp()+arrival

    def close(self):
        self.end, self.closed = self.time, True

    def send(self, body):
        """Send an event to the service, unless the server is away or the request or its answer gets lost."""
        self.attempts += 1
        self.time += .002
        if any(start <= self.time < end for start, end in self.away):
            raise NotSent('No connection.')
        if self.attempts in self.answers:
            return self.answers[self.attempts]
        if self.attempts in self.lost_requests:
            raise NoAnswer('No answer.')
        timestamp, nonce = str(int(self.now())), secrets.token_hex(16)
        headers = {'X-Sentinel-Timestamp': timestamp, 'X-Sentinel-Nonce': nonce,
                   'X-Sentinel-Signature': sign_payload(KEY, timestamp, nonce, body)}
        try:
            answer = self.service.trusted_request('events', body, headers)
        except APIError as error:
            return error.status, {'error': str(error), **({'reason': error.reason} if error.reason else {})}, 0
        self.sent[answer['result']['event_id']] = round(self.time, 3)
        if self.attempts in self.lost_answers:
            raise NoAnswer('No answer.')
        return 200, answer, 0

    def write(self, line):
        number = line.pop('line')
        assert number not in self.output, 'two output lines for one line'
        record = self.records[number-1]
        if isinstance(record, dict):
            assert line.pop('event_id') == record['event_id'].lower()
        assert 'event_id' not in line
        self.output[number] = line

    def tell(self, text):
        self.messages.append((round(self.time, 3), text))

    def run(self):
        """Run the stream to its end, and return the number of results and of each reason of a refusal."""
        self.stream.run()
        assert sorted(self.output) == list(range(1, len(self.records)+1))
        return Counter(line.get('refused', 'taken') for line in self.output.values())

    def by_event(self):
        """The output by event ID."""
        return {record['event_id']: self.output[number] for number, record in enumerate(self.records, 1)}


def decisions(records):
    """The output of a replay by event ID."""
    written = io.StringIO()
    replay(lines(records), decisions=written)
    output = {}
    for line in map(json.loads, written.getvalue().splitlines()):
        output[records[line.pop('line')-1]['event_id']] = line
    return output


def differences(expected, actual, path=''):
    """The names of the values that differ between two JSON objects."""
    if isinstance(expected, dict) and isinstance(actual, dict):
        return {name for key in expected.keys() | actual.keys()
                for name in differences(expected.get(key), actual.get(key), f'{path}.{key}'.lstrip('.'))}
    return set() if expected == actual else {path}


class LineTests(unittest.TestCase):
    def test_the_lines_are_those_of_the_replay(self):
        rng = random.Random(1)
        for _ in range(300):
            parts = [rng.choice((b'{}', b' ', b'', b'\r', b'x\r', b'{"a": "\xc3\xb6"}', b'x'*(MAX_BODY+rng.randrange(-4, 5)),
                                 b'x'*rng.randrange(3*MAX_BODY)))+rng.choice((b'\n', b'\r\n', b'\r\r\n')) for _ in range(rng.randrange(6))]
            body = rng.choice((b'', codecs.BOM_UTF8))+b''.join(parts)
            body = body[:len(body)-rng.randrange(3)]
            cuts = sorted(rng.randrange(len(body)+1) for _ in range(rng.choice((0, 1, 5, 60))))
            chunks = [body[start:end] for start, end in zip([0, *cuts], [*cuts, len(body)])]
            self.assertEqual(list(split_lines(chunks)),
                             [(number, content) for number, _, content in numbered_lines(io.BytesIO(body))])

    def test_a_line_is_read_as_soon_as_it_ends(self):
        def chunks():
            yield b'one\ntw'
            read.append('one')
            yield b'o\nthree'
            read.append('two')
        read, seen = [], []
        for number, content in split_lines(chunks()):
            seen.append((number, content, list(read)))
        self.assertEqual(seen, [(1, b'one', []), (2, b'two', ['one']), (3, b'three', ['one', 'two'])])

    def test_a_long_line_is_not_held_in_memory(self):
        tracemalloc.start()
        try:
            found = list(split_lines(b'x'*65536 for _ in range(500)))
            most = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(found, [(1, None)])
        self.assertLess(most, 1024*1024)

    def test_utf_16_is_an_error(self):
        for encoding in ('utf-16-le', 'utf-16-be'):
            with self.subTest(encoding=encoding), self.assertRaisesRegex(StreamError, 'UTF-16'):
                list(split_lines(['\ufeff{}\n'.encode(encoding)]))


class Pipe:
    """A raw stream that gives these results one after the other, and then the last one for ever."""

    def __init__(self, *results):
        self.results, self.reads = list(results), 0

    def read(self, size):
        self.reads += 1
        result = self.results.pop(0) if len(self.results) > 1 else self.results[0]
        if isinstance(result, Exception):
            raise result
        return result


class ReaderTests(unittest.TestCase):
    def test_a_pipe_that_has_nothing_yet(self):
        pipe = Pipe(b'on', None, None, b'e\ntwo', None, b'\nthree', b'')
        with patch.object(event_stream.time, 'sleep') as sleep:
            self.assertEqual(list(split_lines(event_stream.chunks(pipe))), [(1, b'one'), (2, b'two'), (3, b'three')])
        self.assertEqual(sleep.call_count, 3)

    def test_the_end_or_the_error_comes_after_the_lines(self):
        error = OSError(5, 'Input/output error')
        for last, expected in ((b'', None), (error, error)):
            reader = Lines(Pipe(b'one\ntwo\n', last), now=lambda: 7)
            self.assertEqual([reader.get(5) for _ in range(3)], [(1, b'one', 7), (2, b'two', 7), expected])

    def test_lines_are_read_ahead_only_so_far(self):
        pipe = Pipe(b'x\n')
        reader = Lines(pipe)
        for _ in range(500):
            if pipe.reads > 1000:
                break
            time.sleep(.01)
        time.sleep(.1)
        self.assertEqual(pipe.reads, 1001)  # A thousand lines, and one that waits for its place.
        reader.close()
        self.assertEqual([reader.get(5)[0] for _ in range(1001)], list(range(1, 1002)))
        with self.assertRaises(queue.Empty):
            reader.get(.2)


class EventStreamTests(unittest.TestCase):
    def assert_same_results(self, expected, actual, except_for=frozenset()):
        self.assertEqual(expected.keys(), actual.keys())
        found = {name for event_id in expected for name in differences(expected[event_id], actual[event_id])}
        self.assertLessEqual(found, set(except_for))

    def test_late_lines_take_their_place(self):
        records = [json.loads(line) for line in EVENTS.read_bytes().splitlines()]
        expected, rng = decisions(records), random.Random(2)
        for hold in (5, 30, 60):
            live = Live([(happened(record)+rng.random()*hold, record) for record in records], hold=hold)
            live.time = happened(records[0])
            live.restart()  # The startup window of a replay starts with its first event.
            with self.subTest(hold=hold):
                self.assertFalse(live.records == records)
                self.assertEqual(live.run(), {'taken': len(records)})
                self.assert_same_results(expected, live.by_event())
                self.assertEqual((live.attempts, live.messages), (len(records), []))
                self.assertLess(max(live.sent[record['event_id']]-happened(record) for record in records), hold+1)

    def test_outages_of_up_to_three_minutes_change_no_result(self):
        for seed in range(4):
            rng = random.Random(seed)
            records, _ = random_recording(seed)
            for record in records:  # The server forgets a login after five minutes, so the sessions are short.
                session = int(record['account_token'][5:], 16)*1000+int(happened(record)//90)+1
                record['session_token'] = str(uuid.UUID(int=session))
            hold = rng.choice((0, 5))
            live = Live([(happened(record)+rng.random()*hold, record) for record in records], hold=hold)
            live.time = happened(records[0])
            live.restart()
            live.away = [(begin, begin+rng.choice((4, 60, 165))) for begin in range(100, 1100, 300)]
            live.lost_requests = set(rng.sample(range(1, 400), 20))
            with self.subTest(seed=seed):
                live.run()
                self.assertGreater(live.attempts, len(records)+30)
                self.assertGreater(max(live.sent[event_id]-happened(record) for record in records
                                       if (event_id := record['event_id']) in live.sent), 50)
                # An event that is sent late can have less than five minutes of attempts before it.
                self.assert_same_results(decisions(records), live.by_event(),
                                         {'result.signals.known_attempts_1h_lower_bound'})

    def test_counts_can_be_too_low_for_an_event_that_is_three_minutes_late(self):
        records = [event(0, event_type='login_failure'), event(100, event_type='login_failure')]
        # The second is sent half a second after it arrives. The server forgets the first after 300 seconds.
        for arrival, failures, marked in ((279, 2, None), (280, 2, True), (299, 2, True), (300, 1, True)):
            live = Live([(0, records[0]), (arrival, records[1])], end=1000)
            with self.subTest(arrival=arrival):
                self.assertEqual(live.run(), {'taken': 2})
                output = live.output[2]
                self.assertEqual(output['result']['signals']['account_failures_2m'], failures)
                self.assertEqual(output.get('taken_late'), marked)
                self.assertEqual('1 event more than three minutes late' in live.stream.summary(), marked is True)

    def test_lines_that_come_later_than_hold(self):
        records = [event(second) for second in range(0, 60, 2)]
        delays = [{3: 7.5, 13: 8.5, 23: 7.2}.get(index, 1) for index in range(len(records))]
        deliveries = [(happened(record)+delay, record) for record, delay in zip(records, delays)]
        live = Live(deliveries, end=100)
        self.assertEqual(live.run(), {'taken': 27, LATE: 3})
        self.assertIn('\nLate events came up to 8.5 seconds after they happened. --hold 9 waits for them.', live.stream.summary())
        self.assertEqual(Live(deliveries, hold=9).run(), {'taken': 30})

        records = [event(0), event(150)]
        live = Live([(150, records[1]), (200, records[0])], end=300)
        self.assertEqual(live.run(), {'taken': 1, LATE: 1})
        self.assertIn('after they happened. The live stream cannot wait so long, but the replay can sort them.', live.stream.summary())

        # The later event of this stream was sent, but its answer was lost.
        live = Live([(10, event(10)), (10.08, event(5))], hold=0)
        live.lost_answers = {1}
        self.assertEqual(live.run(), {'taken': 1, LATE: 1})
        self.assertIn('up to 5.1 seconds after they happened. --hold 6 waits for them.', live.stream.summary())

        # The event came in time, but there was no room for it.
        with patch.object(event_stream, 'MAX_HELD_EVENTS', 2):
            live = Live([(4, event(3)), (4, event(4)), (4, event(1))], end=60)
            self.assertEqual(live.run(), {'taken': 2, LATE: 1})
        self.assertTrue(live.stream.summary().endswith('\nLate events came up to 3.0 seconds after they happened.'))

        # The server has a later event from someone else, so a longer hold does not help.
        live = Live([(8, event(0)), (8, event(.5))], end=10)
        live.time = 2
        live.send(json.dumps(event(1)).encode())
        self.assertEqual(live.run(), {LATE: 2})
        self.assertRegex(live.stream.summary(), r'[12]\n\n2 events came after a later one that an earlier run or another program had sent\.\Z')

    def test_a_batch_is_sorted_even_when_all_of_it_is_late(self):
        records = [event(second) for second in range(60)]
        rng = random.Random(3)
        rng.shuffle(records)
        live = Live([(100+index*.005, record) for index, record in enumerate(records)], end=1000)
        self.assertEqual(live.run(), {'taken': 60})
        self.assertLess(max(live.sent.values()), 101.2)

    def test_when_an_event_is_sent(self):
        def sent(arrival, **options):
            live = Live([(arrival, event(10))], **options)
            live.run()
            return live.sent[live.records[0]['event_id']]

        self.assertAlmostEqual(sent(11, end=60), 15, delta=.01)  # five seconds after it happened
        self.assertAlmostEqual(sent(11, end=60, hold=30), 40, delta=.01)
        self.assertAlmostEqual(sent(14.8, end=60), 15.3, delta=.01)  # half a second for others of its batch
        self.assertAlmostEqual(sent(100, end=160), 100.5, delta=.01)
        self.assertAlmostEqual(sent(11, end=60, hold=0), 11, delta=.01)
        self.assertAlmostEqual(sent(11, end=60, hold=.2), 11.2, delta=.01)
        self.assertAlmostEqual(sent(11), 11, delta=.01)  # The input has ended.
        self.assertAlmostEqual(sent(11, end=12), 12, delta=.01)
        for end in (0, 200):  # The clock of the provider can be ahead.
            self.assertAlmostEqual(sent(1, end=end, hold=0), 10, delta=.01)
        self.assertAlmostEqual(sent(1, end=200), 15, delta=.01)

    def test_refused_lines(self):
        broken = [b'nonsense', json.dumps(event(700)).encode()+b' '*MAX_BODY, b'{"event_id": 1, "event_id": 2}',
                  json.dumps(event(700, password='secret')).encode(), json.dumps(event(700, geo_velocity_kmh=10**400)).encode()]
        live = Live([(700, record) for record in [*broken, event(400), event(1001.1), event(401), event(1000), event(700)]],
                    end=1400)
        live.run()
        written = io.StringIO()
        replay(io.BytesIO(b'\n'.join(broken)), decisions=written)
        self.assertEqual([{'line': number, **live.output[number]} for number in range(1, 6)],
                         [json.loads(line) for line in written.getvalue().splitlines()])
        self.assertEqual([live.output[number].get('refused') for number in range(6, 11)], [TOO_OLD, AHEAD, None, None, None])
        self.assertEqual(live.attempts, 3)
        self.assertNotIn('secret', repr(live.output)+live.stream.summary())
        self.assertIn('Kör took 3 events and refused 7 lines.\n', live.stream.summary())

    def test_an_event_that_the_engine_refuses(self):
        first = event(0)
        live = Live([(0, first), (1, event(1, account=2)), (2, event(2, session=5, event_type='mfa_success', auth_method='totp'))])
        self.assertEqual(live.run(), {
            'taken': 1, 'session_token is already bound to another account within retention.': 1,
            'MFA evidence requires a prior successful login in the same account and session.': 1})

    def test_repeated_events(self):
        again, other = event(0), event(20, account=2, session=2)
        first = {**again, 'event_id': again['event_id'].upper()}
        earlier = {**other, 'event_ts_utc': event(19)['event_ts_utc'], 'event_type': 'login_failure'}
        # While the first one is held, after it was sent, and after the server has forgotten it.
        live = Live([(0, first), (1, again), (30, first), (31, other), (32, earlier), (299, again), (301, first)], hold=20)
        self.assertEqual(live.run(), {'taken': 2, DUPLICATE: 4, TOO_OLD: 1})
        # As in the replay, the one with the earlier time comes first.
        self.assertEqual({number for number, line in live.output.items() if 'result' in line}, {1, 5})
        self.assertEqual(live.attempts, 2)
        self.assertEqual(live.stream.taken_ids, {other['event_id']})

    def test_an_event_whose_answer_is_lost_is_not_sent_as_a_new_one(self):
        records = [event(0), event(1), event(2)]
        live = Live([(0, record) for record in records])
        live.lost_requests, live.lost_answers = {1}, {3}
        self.assertEqual(live.run(), {'taken': 3})
        self.assertEqual([line['result'] and line['result']['event_id'] for _, line in sorted(live.output.items())],
                         [records[0]['event_id'], None, records[2]['event_id']])
        self.assertEqual(live.service.trusted.snapshot()['retained_events'], 3)
        self.assertIn('\nThe answer to 1 event was lost, so the result is null.', live.stream.summary())
        self.assertEqual(live.stream.unanswered, set())
        # The server says that an event is a duplicate, but it has it from someone else.
        live = Live([(0, records[0])])
        live.send(json.dumps(records[0]).encode())
        self.assertEqual(live.run(), {DUPLICATE: 1})
        # The server takes the event, and then a later one from someone else before the next attempt.
        live = Live([(0, records[0])])
        live.lost_answers, send = {1}, live.send

        def followed(body):
            try:
                return send(body)
            finally:
                send(json.dumps(event(live.time)).encode())
        live.stream.send = followed
        self.assertEqual(live.run(), {UNANSWERED: 1})

    def test_the_server_is_away(self):
        records = [event(second) for second in range(0, 900, 10)]
        live = Live([(happened(record), record) for record in records], end=1000)
        live.away = [(103, 203), (402, 802)]
        counts = live.run()
        self.assertEqual(counts.keys(), {'taken', EXPIRED})
        self.assertEqual({happened(record) for record in records if record['event_id'] not in live.sent},
                         set(range(400, 510, 10)))
        self.assertEqual([record['event_id'] for record in records if record['event_id'] in live.sent], list(live.sent))
        times, texts = zip(*live.messages)
        self.assertEqual(texts, ('Waiting for the server with 1 event. No connection.', 'The server takes the events in time again.')*2)
        for seconds, expected in zip(times, (108, 205, 408, 805)):
            self.assertAlmostEqual(seconds, expected, delta=3)
        self.assertLess(live.attempts, 90+2*100)

    def test_a_server_that_never_answers(self):
        live = Live([(0, event(0)), (0, event(1))], end=1000)
        live.lost_requests = set(range(1000))
        # It was not the turn of the second event before both were five minutes old.
        self.assertEqual(live.run(), {UNANSWERED: 1, EXPIRED: 1})
        self.assertEqual(live.output[1], {'refused': UNANSWERED})

    def test_a_restarted_server(self):
        records = [event(second, event_type='login_failure') for second in range(0, 400, 10)]
        login = event(195, account=2, session=2)
        check = event(230, account=2, session=2, event_type='mfa_success', auth_method='totp')
        deliveries = [(happened(record), record) for record in [*records, login, check]]
        self.assertEqual(Live(deliveries).run(), {'taken': 42})
        live = Live(deliveries)
        send = live.send

        def restarting(body):
            if json.loads(body)['event_id'] == records[20]['event_id']:
                live.restart()
            return send(body)
        live.stream.send = restarting
        reason = 'MFA evidence requires a prior successful login in the same account and session.'
        self.assertEqual(live.run(), {'taken': 41, reason: 1})
        output = live.by_event()
        self.assertEqual(output[check['event_id']], {'refused': reason})
        complete = [output[record['event_id']]['result']['data_quality']['window_complete'] for record in records]
        # The server started again at 205 seconds, when it was the turn of the event of second 200.
        self.assertEqual(complete, [False]*12+[True]*8+[False]*13+[True]*7)

    def test_a_clock_that_is_set_back(self):
        # The stream has seen that the time of an event has come, and the server looks at the clock after that.
        live = Live([(second, event(second)) for second in range(10)], end=60, hold=0)
        live.server_clock = lambda: live.now()-(1.5 if 3 <= live.time < 8 else 0)
        self.assertEqual(live.run(), {'taken': 10})
        self.assertEqual(live.messages, [])
        delays = [round(live.sent[record['event_id']]-happened(record), 1) for record in live.records]
        self.assertEqual(delays[:3]+delays[9:], [0]*4)
        for delay in delays[3:7]:
            self.assertTrue(1.5 <= delay < 3, delays)

    def test_more_events_than_the_server_takes(self):
        def busy(seconds, count):
            """Events of different people that all happen in the first seconds."""
            return [(second, event(second, account=index, session=index+1, source=index))
                    for index, second in enumerate(seconds*index/count for index in range(count))]

        with patch.object(event_stream, 'MAX_HELD_EVENTS', 200):
            live = Live(busy(1, 350), end=60)
            self.assertEqual(live.run(), {'taken': 350})
            self.assertEqual(live.most_held, 199)
        # 100 at once and then ten a second
        self.assertAlmostEqual(max(live.sent.values()), 5+25, delta=2)
        self.assertEqual(live.messages, [])
        self.assertLess(live.attempts, 650)

        live = Live([*busy(60, 4500), (500, event(500))], end=1000)
        counts = live.run()
        self.assertEqual(counts.keys(), {'taken', EXPIRED})
        self.assertAlmostEqual(counts['taken'], 100+10*(360-5), delta=100)
        self.assertGreater(live.most_held, 3500)
        (first, waiting), (last, in_time) = live.messages
        self.assertAlmostEqual(first, 5+30, delta=10)
        self.assertRegex(waiting, r'\AWaiting for the server with 2,\d{3} events\. Request rate limit reached\. Try again later\.\Z')
        self.assertEqual((in_time, last), ('The server takes the events in time again.', max(live.sent.values())))

    def test_an_event_does_not_wait_for_the_end_of_many_lines(self):
        live = Live([(0, event(0)), *[(0, b'no event')]*5000], hold=0)
        send = live.send
        live.stream.send = lambda body: self.assertLess(live.number, 1001+1) or send(body)
        self.assertEqual(live.run()['taken'], 1)

    def test_stop_sends_what_is_held(self):
        def stopped(seconds, deliveries, away=(), lost_answers=(), **options):
            """The numbers of results and refusals of a stream that is stopped, and the time at its end."""
            live = Live(deliveries, end=1000, **options)
            live.away, live.lost_answers, get = away, lost_answers, live.get

            def interrupted(timeout):
                if live.time >= seconds:
                    live.stream.stop()
                return get(timeout)
            live.get = interrupted
            live.stream.run()
            self.assertTrue(live.closed)
            return Counter(line.get('refused', 'taken') for line in live.output.values()), live.time

        deliveries = [(0, event(0)), (3, event(3)), (4, event(200)), (50, event(50))]
        counts, seconds = stopped(4, deliveries)
        self.assertEqual(counts, {'taken': 2, STOPPED: 1})
        self.assertLess(seconds, 5)
        counts, seconds = stopped(4, deliveries, [(0, 100)])
        self.assertEqual(counts, {STOPPED: 3})
        self.assertLess(seconds, 5)
        counts, seconds = stopped(4, [(3.9, event(3)), (3.9, event(3.5))], [(3.95, 100)], lost_answers={1}, hold=0)
        self.assertEqual(counts, {UNANSWERED: 1, STOPPED: 1})
        # Lines that have arrived are part of the input.
        live = Live([(0, event(0)), (.001, event(.001)), (.001, b'no event'), (1, event(1))], end=1000, hold=0)
        send = live.send
        live.stream.send = lambda body: live.stream.stop() or send(body)
        live.stream.run()
        self.assertEqual([line.get('refused', 'taken')[:11] for _, line in sorted(live.output.items())], ['taken', 'taken', 'The line is'])
        # A server that is busy after its first hundred events gets no more time either.
        counts, seconds = stopped(4, [(0, event(index/1000)) for index in range(300)])
        self.assertEqual(counts, {'taken': 102, STOPPED: 198})
        self.assertLess(seconds, 5)

    def test_stop_at_any_moment(self):
        # A signal can come between any two steps of the stream. The last event is two seconds ahead of the clock.
        moment, stopped, last = 0, True, set()
        while stopped:
            live = Live([(0, event(0)), (3, event(3)), (4, event(6))], end=5)
            steps, now, stopped, moment = iter(range(moment)), live.now, False, moment+1

            def interrupted():
                nonlocal stopped
                if next(steps, None) is None and not stopped:
                    stopped = True
                    live.stream.stop()
                return now()
            live.stream.now = interrupted
            live.stream.run()
            refused = [line.get('refused') for _, line in sorted(live.output.items())]
            self.assertEqual(refused[:2], [None]*len(refused[:2]))
            last.update(refused[2:])
        self.assertEqual(last, {None, STOPPED})
        self.assertGreater(moment, 30)

    def test_errors_that_do_not_pass(self):
        deliveries = [(0, event(0)), (0, event(1)), (100, event(100))]
        for answer, message in (((200, {}, 0), 'An answer with status 200 does not come from Kör. Check --port.'),
                                ((200, {'result': {'event_id': str(uuid.uuid4())}}, 0), 'status 200 does not'),
                                ((200, {'result': [1]}, 0), 'status 200 does not'), ((400, {}, 0), 'status 400 does not'),
                                ((500, {'result': {'event_id': deliveries[0][1]['event_id']}}, 0), 'status 500 does not'),
                                ((400, {'error': '\x1b[31m'}, 0), 'status 400 does not'),
                                ((400, {'error': 'x'*201}, 0), 'status 400 does not'),
                                ((404, {'error': 'Not found.'}, 0), 'status 404 does not'),
                                ((501, {'error': 'Request not supported.'}, 0), 'status 501 does not')):
            live = Live(deliveries)
            live.answers = {1: answer}
            with self.subTest(answer=answer), self.assertRaisesRegex(StreamError, message):
                live.run()
            self.assertEqual(live.output, {1: {'refused': STOPPED}, 2: {'refused': STOPPED}})
            self.assertEqual(live.attempts, 1)

    def test_a_refused_signature(self):
        deliveries = [(0, event(0)), (0, event(1)), (100, event(100)), (200, event(200))]
        refused = 401, {'error': 'Event authentication failed.'}, 0
        live = Live(deliveries)
        live.answers = {1: refused, 4: refused}  # A signature that was too old, twice
        self.assertEqual(live.run(), {'taken': 4})
        live = Live(deliveries)
        live.answers = {2: refused, 3: refused}
        with self.assertRaisesRegex(StreamError, 'The server refuses the signature. SENTINEL_INGEST_SECRET has to be the same'):
            live.run()
        self.assertEqual([line.get('refused') for line in live.output.values()], [None, STOPPED])

    def test_an_input_that_fails(self):
        for error, message in ((OSError(5, 'Input/output error'), r'\ACannot read the events: \[Errno 5\] Input/output error\Z'),
                               (StreamError('The input is UTF-16.'), r'\AThe input is UTF-16\.\Z')):
            live = Live([(0, event(0)), (1, event(1))])
            get = live.get
            live.stream.lines.get = lambda timeout: get(timeout) or error
            with self.assertRaisesRegex(StreamError, message):
                live.run()
            self.assertEqual(Counter('result' in line for line in live.output.values()), {True: 2})

    def test_output_that_fails(self):
        # What is held is still sent, as after a signal.
        live = Live([(0, event(0)), (0, event(1)), (0, event(50)), (100, event(100))], end=1000)
        live.stream.write = Mock(side_effect=StreamError('Cannot write the results.'))
        with self.assertRaisesRegex(StreamError, r'\ACannot write the results\.\Z'):
            live.stream.run()
        self.assertEqual((list(live.sent), live.stream.write.call_count), ([record['event_id'] for record in live.records[:2]], 3))
        self.assertTrue(live.stream.summary().startswith('Kör took 2 events and refused 1 line.\n'))
        self.assertTrue(live.closed)

    def test_waiting_longer_each_time(self):
        live = Live([(0, event(0))])
        times = []
        for number, answer in enumerate([(503, {}, 1), (429, {}, 0), (409, {}, 0), (503, {}, 0), (503, {}, 3000)]+[(503, {}, 0)]*4, 1):
            live.answers[number] = answer
        send = live.send
        live.stream.send = lambda body: times.append(live.time) or send(body)
        self.assertEqual(live.run(), {'taken': 1})
        pauses = [round(end-start, 1) for start, end in zip(times, times[1:])]
        self.assertEqual(pauses, [1, .2, .4, .8, 5, 3.2, 5, 5, 5])
        self.assertEqual(live.messages[0][1], 'Waiting for the server with 1 event. The server is busy.')


@contextmanager
def answering(*answers):
    """The port of a server that reads one request from each connection and sends the next of these answers."""
    def serve():
        for answer in answers:
            connection, _ = server.accept()
            with connection, connection.makefile('rb') as request:
                length = 0
                while (line := request.readline()).strip():
                    if line.lower().startswith(b'content-length:'):
                        length = int(line.partition(b':')[2])
                request.read(length)
                if answer:
                    connection.sendall(answer)
                if answer is None or len(answer) > adapter.MAX_ANSWER:
                    release.wait(5)
    release = threading.Event()
    with socket.create_server(('127.0.0.1', 0)) as server:
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            yield server.getsockname()[1]
        finally:
            release.set()
            thread.join(5)


def live_event(seconds=0, **changes):
    """A valid event some seconds from now."""
    stamp = datetime.fromtimestamp(time.time()+seconds, timezone.utc).isoformat(timespec='microseconds')
    return {**event(**changes), 'event_ts_utc': stamp.replace('+00:00', 'Z')}


class RequestTests(unittest.TestCase):
    def send(self, port, record, key=KEY):
        return adapter.send_event(port, None, key, json.dumps(record).encode())

    def test_answers_of_the_server(self):
        with local_server(RuntimeService(secret=KEY)) as server:
            first = live_event()
            status, answer, seconds = self.send(server.server_port, first)
            self.assertEqual((status, answer['result']['event_id'], seconds), (200, first['event_id'], 0))
            error = 'Event or review violates the trusted contract.'
            self.assertEqual(self.send(server.server_port, first), (400, {'error': error, 'reason': DUPLICATE}, 0))
            self.assertEqual(self.send(server.server_port, live_event(-9)), (400, {'error': error, 'reason': LATE}, 0))
            self.assertEqual(self.send(server.server_port, live_event(), 'b'*64),
                             (401, {'error': 'Event authentication failed.'}, 0))
        with self.assertRaisesRegex(NotSent, fr'\ANo connection to port {server.server_port}: .+\.\Z'):
            self.send(server.server_port, live_event())
        with answering(b'HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\nRetry-After: 1\r\n\r\n',
                       b'HTTP/1.0 429 Too Many Requests\r\nRetry-After: soon\r\n\r\n{"error": "Busy."}') as port:
            self.assertEqual(self.send(port, live_event()), (503, {}, 1))
            self.assertEqual(self.send(port, live_event()), (429, {'error': 'Busy.'}, 0))

    def test_a_server_whose_workers_are_all_busy(self):
        # It answers and closes the connection before it reads the request, so sending the request can fail.
        answers = []
        with local_server(RuntimeService(secret=KEY), max_workers=1) as server, \
             socket.create_connection(('127.0.0.1', server.server_port)) as only_worker:
            only_worker.sendall(b'POST')
            time.sleep(.1)
            for _ in range(50):
                try:
                    answers.append(self.send(server.server_port, live_event()))
                except NoAnswer:
                    answers.append(None)
        busy = (503, {}, 1)
        self.assertTrue(all(answer in (busy, None) for answer in answers), answers)
        if sys.platform == 'linux':  # Other systems can drop the answer of a connection that was reset.
            self.assertEqual(answers, [busy]*50)

    def test_connections_without_a_complete_answer(self):
        with patch.object(adapter, 'TIMEOUT', .3), \
             answering(b'', b'HTTP/1.0 200 OK\r\nContent-Length: 99\r\n\r\n{}', None) as port:
            for message in ('Remote end closed connection without response. If the server uses TLS, add --tls-ca.',
                            'IncompleteRead(2 bytes read, 97 more expected).', 'timed out.'):
                with self.assertRaises(NoAnswer) as caught:
                    self.send(port, live_event())
                self.assertEqual(str(caught.exception), f'No answer from port {port}: {message}')

    def test_a_server_that_stops_during_the_tls_handshake(self):
        def serve():
            connection, _ = server.accept()
            with connection:
                connection.recv(65536)
        with socket.create_server(('127.0.0.1', 0)) as server:
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            with self.assertRaises(NotSent):
                adapter.send_event(server.getsockname()[1], ssl.create_default_context(), KEY, b'{}')
            thread.join(5)

    def test_answers_of_another_program(self):
        foreign = [b'SSH-2.0-OpenSSH_9.6\r\n', b'HTTP/1.0 200 OK\r\n\r\n<html>', b'HTTP/1.0 200 OK\r\n\r\n[]',
                   b'HTTP/1.0 200 OK\r\nContent-Length: 999999999\r\n\r\n{"a": "'+b'x'*adapter.MAX_ANSWER]
        with answering(*foreign) as port:
            for answer in foreign:
                with self.subTest(answer=answer[:30]), self.assertRaisesRegex(StreamError, f'The program on port {port} is not Kör.'):
                    self.send(port, live_event())


def take_ctrl_c():
    """A shell without job control starts commands with SIGINT ignored, and the tests may run in one."""
    signal.signal(signal.SIGINT, signal.default_int_handler)


class CommandLineTests(unittest.TestCase):
    def start(self, port, *arguments, **options):
        """The stream mode in its own process."""
        environment = {**os.environ, 'PYTHONIOENCODING': 'utf-8', 'SENTINEL_INGEST_SECRET': KEY}
        environment.pop('PYTHONUNBUFFERED', None)  # The adapter itself has to write each line at once.
        streams = dict.fromkeys(('stdin', 'stdout', 'stderr'), subprocess.PIPE)
        process = subprocess.Popen([sys.executable, '-m', 'src.runtime.adapter', '--stream', '--port', str(port), *arguments],
                                   cwd=ROOT, env=environment, **{**streams, **options})
        watchdog = threading.Timer(30, process.kill)
        watchdog.start()
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream:
                self.addCleanup(stream.close)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        self.addCleanup(watchdog.cancel)
        return process

    def write(self, process, *records):
        process.stdin.write(lines(records).getvalue())
        process.stdin.flush()

    def write_and_wait(self, process, *records):
        """Write lines, and wait until the stream has read them."""
        self.write(process, *records, 'no event')
        self.assertIn(b'"refused":"The line is not a JSON object', process.stdout.readline())

    def result(self, process, input=None):
        """The exit code, output lines and messages of a stream when its input ends."""
        output, messages = process.communicate(input)
        return process.returncode, [json.loads(line) for line in output.splitlines()], messages.decode().replace(os.linesep, '\n')

    def call(self, *arguments, **streams):
        """The exit code, output and messages of main() in this process, with other standard streams."""
        output, messages = io.TextIOWrapper(io.BytesIO(), encoding='utf-8', newline='\n'), io.StringIO()
        with patch.multiple(sys, argv=['adapter', *map(str, arguments)], **{'stdout': output, 'stderr': messages, **streams}), \
             patch.dict(os.environ, {'SENTINEL_INGEST_SECRET': KEY}):
            try:
                code = adapter.main()
            except SystemExit as end:
                code = end.code
        output.flush()
        return code, output.buffer.getvalue().decode(), messages.getvalue()

    def test_events_are_sent_while_the_input_is_open(self):
        with local_server(RuntimeService(secret=KEY)) as server:
            process = self.start(server.server_port, '--hold', '.5')
            records = [live_event(), live_event(-.2), live_event()]
            self.write(process, *records[:2])
            received = [json.loads(process.stdout.readline()) for _ in range(2)]
            self.assertEqual([(line['line'], line['result']['event_id']) for line in received],
                             [(2, records[1]['event_id']), (1, records[0]['event_id'])])
            code, output, messages = self.result(process, lines(records[2:]).getvalue())
            self.assertEqual((code, messages), (0, 'Kör took 3 events and refused 0 lines.\n'))
            self.assertEqual([(line['line'], line['result']['event_id']) for line in output], [(3, records[2]['event_id'])])

            again, late = records[2], live_event(-60)
            code, output, messages = self.result(self.start(server.server_port), lines([again, late]).getvalue())
            self.assertEqual((code, output), (3, [{'line': 2, 'event_id': late['event_id'], 'refused': LATE},
                                                  {'line': 1, 'event_id': again['event_id'], 'refused': DUPLICATE}]))
            self.assertRegex(messages, r'\AKör took 0 events and refused 2 lines\.\n\nRefused lines +lines  first line\n'
                                       r'(  .+ 1 +[12]\n){2}\n1 event came after a later one that an earlier run or another '
                                       r'program had sent\.\n\Z')

    def test_a_server_that_starts_later(self):
        with local_server(RuntimeService(secret=KEY)) as server:
            port = server.server_port
        process = self.start(port)
        record = live_event(-10)
        process.stdin.write(json.dumps(record).encode())  # A last line without an ending is a line too.
        process.stdin.close()
        self.assertRegex(process.stderr.readline().decode(),
                         fr'\AWaiting for the server with 1 event\. No connection to port {port}: .+\.\r?\n\Z')
        with local_server(RuntimeService(secret=KEY), port=port):
            line = json.loads(process.stdout.readline())
            self.assertEqual((line['line'], line['result']['event_id']), (1, record['event_id']))
            self.assertEqual(process.wait(), 0)
        self.assertEqual(process.stderr.read().decode().splitlines(),
                         ['The server takes the events in time again.', 'Kör took 1 event and refused 0 lines.'])

    def test_an_event_is_held_when_no_option_says_so(self):
        with local_server(RuntimeService(secret=KEY)) as server:
            process = self.start(server.server_port)
            self.write_and_wait(process)  # The start of the process can take some seconds.
            self.write_and_wait(process, live_event())
            time.sleep(.3)
            _, output, _ = self.result(process, lines([live_event(-2)]).getvalue())
            self.assertEqual([(line['line'], 'result' in line) for line in output], [(4, True), (2, True)])

    def test_only_a_second_ctrl_c_stops_the_stream_at_once(self):
        stream, handler = Mock(), signal.signal(signal.SIGINT, signal.default_int_handler)
        try:
            with adapter.stop_signals(stream) as received:
                for number in (signal.SIGTERM, signal.SIGTERM, signal.SIGINT):
                    signal.raise_signal(number)
                self.assertEqual((len(received), stream.stop.call_count), (3, 3))
                with self.assertRaises(KeyboardInterrupt):
                    signal.raise_signal(signal.SIGINT)
        finally:
            signal.signal(signal.SIGINT, handler)

    @unittest.skipUnless(os.name == 'posix', 'Windows cannot send these signals to one process.')
    def test_signals_end_the_input_and_send_what_is_held(self):
        service = RuntimeService(secret=KEY)
        with local_server(service) as server:
            for number, expected in ((signal.SIGINT, 130), (signal.SIGTERM, 3)):
                process = self.start(server.server_port, '--hold', '60', preexec_fn=take_ctrl_c)
                records = [live_event(), live_event()]
                self.write_and_wait(process, *records)
                process.send_signal(number)
                self.assertEqual([json.loads(process.stdout.readline())['result']['event_id'] for _ in records],
                                 [record['event_id'] for record in records])
                # The input is still open.
                self.assertEqual(process.wait(), expected)
                self.assertRegex(process.stderr.read().decode(), r'\AKör took 2 events and refused 1 line\.\n')
            # In a terminal, Ctrl+C also ends the program that reads the results.
            process = self.start(server.server_port, '--hold', '60', preexec_fn=take_ctrl_c)
            self.write_and_wait(process, live_event(), live_event())
            process.stdout.close()
            process.send_signal(signal.SIGINT)
            self.assertEqual(process.wait(), 1)
            self.assertRegex(process.stderr.read().decode(), r'\AKör took 2 events (.|\n)+\nCannot write the results: .+\n\Z')
            self.assertEqual(service.trusted.snapshot()['retained_events'], 6)

    @unittest.skipUnless(os.name == 'posix', 'Windows cannot send these signals to one process.')
    def test_a_second_ctrl_c_does_not_wait_for_the_server(self):
        with answering(None) as port:
            process = self.start(port, '--hold', '0', preexec_fn=take_ctrl_c)
            self.write_and_wait(process, live_event())
            started = time.monotonic()
            for _ in range(2):
                time.sleep(.3)
                process.send_signal(signal.SIGINT)
            self.assertEqual(process.wait(), 130)
            self.assertLess(time.monotonic()-started, 3)
            messages = process.stderr.read().decode()
            self.assertNotIn('Traceback', messages)
            self.assertTrue(messages.endswith('\n\nNo output line says what became of 1 held event.\nThe stream was stopped at '
                                              'once.\n'), messages)

    @unittest.skipUnless(os.name == 'posix', 'Windows cannot send these signals to one process.')
    def test_an_ignored_ctrl_c_stays_ignored(self):
        with local_server(RuntimeService(secret=KEY)) as server:
            process = self.start(server.server_port, '--hold', '0',
                                 preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_IGN))
            self.write_and_wait(process)
            process.send_signal(signal.SIGINT)
            time.sleep(.2)
            self.write(process, live_event())
            self.assertIn(b'"result"', process.stdout.readline())
            self.assertEqual(self.result(process)[0], 3)

    def test_errors_end_the_stream_before_its_input_ends(self):
        with local_server(RuntimeService(secret='b'*64)) as server:
            process, record = self.start(server.server_port, '--hold', '0'), live_event()
            self.write(process, record)
            self.assertEqual(json.loads(process.stdout.readline()), {'line': 1, 'event_id': record['event_id'], 'refused': STOPPED})
            self.assertEqual(process.wait(), 1)
            messages = process.stderr.read().decode()
        self.assertTrue(messages.startswith('Kör took 0 events and refused 1 line.'), messages)
        self.assertIn('The server refuses the signature.', messages.splitlines()[-1])
        self.assertNotIn(KEY, messages)

    def test_output_that_cannot_be_written(self):
        reader, output = os.pipe()
        os.close(reader)
        service = RuntimeService(secret=KEY)
        with local_server(service) as server:
            process = self.start(server.server_port, '--hold', '0', stdout=output)
            os.close(output)
            self.write(process, live_event(), live_event())
            self.assertEqual(process.wait(), 1)
            self.assertRegex(process.stderr.read().decode().splitlines()[-1], r'\ACannot write the results: .+\Z')
            self.assertEqual(service.trusted.snapshot()['retained_events'], 2)

    def test_messages_that_cannot_be_written(self):
        with local_server(RuntimeService(secret=KEY)) as server:
            for arguments, code, results in (((), 0, 1), (('--tls-ca', 'missing.pem'), 1, 0), (('--port', '0'), 1, 0)):
                reader, messages = os.pipe()
                os.close(reader)
                process = self.start(server.server_port, *arguments, stderr=messages)
                os.close(messages)
                output, _ = process.communicate(lines([live_event()]).getvalue())
                with self.subTest(arguments=arguments):
                    self.assertEqual((process.returncode, output.count(b'"result"')), (code, results))

    def test_usage_errors(self):
        for arguments, message in (
                (['--hold', '3'], '--hold needs --stream.'), (['--hold', '0', '--review'], '--hold needs --stream.'),
                (['--stream', '--hold', '120.5'], 'argument --hold: must be from 0 to 120.'),
                (['--stream', '--hold', '-1'], 'argument --hold: must be from 0 to 120.'),
                (['--stream', '--hold', 'nan'], 'argument --hold: must be from 0 to 120.'),
                (['--stream', '--hold', 'x'], 'argument --hold: invalid'), (['--stream', '--metrics'], 'not allowed with argument')):
            with self.subTest(arguments=arguments):
                code, output, messages = self.call(*arguments)
                self.assertEqual((code, output), (2, ''))
                self.assertIn(message, messages)

    def test_failures_before_the_first_line(self):
        self.assertEqual(self.call('--stream', '--port', 0),
                         (1, '', 'A valid port and SENTINEL_INGEST_SECRET (64–128 hex characters) are required.\n'))
        self.assertEqual(self.call('--stream', stdin=None), (1, '', 'Standard input is closed.\n'))
        for name in ('missing.pem', 'README.md'):
            code, output, messages = self.call('--stream', '--tls-ca', ROOT/name, stdin=io.TextIOWrapper(io.BytesIO(b'{}')))
            self.assertEqual((code, output), (1, ''))
            self.assertRegex(messages, r'\ACannot read the certificate of --tls-ca: .+\n\Z')

    def test_other_standard_streams(self):
        with local_server(RuntimeService(secret=KEY)) as server:
            handlers = [signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)]
            stdin = io.TextIOWrapper(io.BytesIO(lines([live_event()]).getvalue()))
            code, output, messages = self.call('--stream', '--port', server.server_port, stdin=stdin, stderr=None)
            self.assertEqual((code, messages), (0, ''))
            self.assertEqual(json.loads(output)['line'], 1)
            stdin = io.TextIOWrapper(io.BytesIO(lines([live_event()]).getvalue()))
            self.assertEqual(self.call('--stream', '--port', server.server_port, stdin=stdin, stdout=None),
                             (0, '', 'Kör took 1 event and refused 0 lines.\n'))
            self.assertEqual([signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)], handlers)


class ExampleTests(unittest.TestCase):
    def example(self, seed):
        example = live_example.Minute()
        example.random = random.Random(seed)
        example.play()
        return [(due-START.timestamp(), json.loads(line)) for due, line in example.deliveries(START.timestamp())]

    def test_the_example_needs_the_order_that_the_stream_restores(self):
        for seed in range(20):
            deliveries = self.example(seed)
            live = Live(deliveries)
            with self.subTest(seed=seed):
                self.assertEqual(live.run(), {'taken': len(deliveries)})
                # The guessed account is flagged from the eighth failure on.
                self.assertEqual(Counter(line['result']['signals']['sequence_action_floor'] for line in live.output.values()),
                                 {'monitor': len(deliveries)-3, 'review': 3})
                self.assertGreater(Live(deliveries, hold=0).run()[LATE], 0)
                self.assertLess(live.time, 60)

    def test_the_example_prints_a_line_when_it_is_due(self):
        clock, printed = [START.timestamp()], []

        class Output(io.StringIO):
            def write(self, text):
                printed.extend((clock[0]-START.timestamp(), json.loads(line)) for line in text.splitlines() if line)

        def sleep(seconds):
            clock[0] += seconds
        with patch.multiple(live_example.time, time=lambda: clock[0], sleep=sleep), patch.object(sys, 'stdout', Output()):
            for _ in range(2):
                self.assertEqual(live_example.main(), 0)
        self.assertEqual(len(printed), 2*len(self.example(0)))
        for seconds, record in printed:
            self.assertTrue(-.001 <= seconds-happened(record) <= live_example.LATEST)
        # The server refuses an event that it already has, so a second run needs new ones.
        self.assertEqual(len({record['event_id'] for _, record in printed}), len(printed))

    def test_the_example_ends_quietly_with_the_adapter(self):
        reader, output = os.pipe()
        os.close(reader)
        code = 'import live_example, time; time.sleep = lambda _: None; raise SystemExit(live_example.main())'
        environment = {name: value for name, value in os.environ.items() if name != 'PYTHONUNBUFFERED'}
        try:
            result = subprocess.run([sys.executable, '-c', code], cwd=ROOT/'scripts', env=environment, stdout=output,
                                    stderr=subprocess.PIPE, timeout=30)
        finally:
            os.close(output)
        self.assertEqual((result.returncode, result.stderr), (1, b''))
