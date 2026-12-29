"""IndexedRiskEngine: the same results as RiskEngine, from a few related events."""
from collections import Counter
from datetime import datetime, timezone
import json
import math
import random
import unittest
from unittest.mock import patch
import uuid

import test_runtime_risk as fixtures
from src.runtime.indexed_risk import KEYS, IndexedRiskEngine
from src.runtime.risk import RiskEngine


class IndexedRuntimeRiskTests(fixtures.RuntimeRiskTests):
    """The tests of test_runtime_risk.py again, with IndexedRiskEngine in place of RiskEngine."""

    def setUp(self):
        replaced = patch.object(fixtures, 'RiskEngine', IndexedRiskEngine)
        replaced.start()
        self.addCleanup(replaced.stop)
        super().setUp()
        self.assertIsInstance(self.engine, IndexedRiskEngine)


def outcome(call, *arguments):
    """The result of a call, or its error, as text that also tells 1, 1.0 and True apart."""
    try:
        return json.dumps(call(*arguments))
    except ValueError as error:
        return f'{type(error).__name__}: {error}'


class RandomStream:
    """Events of a few accounts, sessions and sources. Some of them have to be refused."""

    def __init__(self, seed, clock, clock_goes_back=False):
        self.rng, self.clock, self.clock_goes_back = random.Random(seed), clock, clock_goes_back
        self.accounts, self.sources = [[prefix+self.token() for _ in range(self.rng.choice((1, 3, 8)))]
                                       for prefix in ('acct_', 'source_')]
        self.sessions = [(self.uuid(), self.rng.choice(self.accounts)) for _ in range(self.rng.choice((2, 6, 20)))]
        self.sent = []

    def token(self):
        return f'{self.rng.getrandbits(128):032x}'

    def uuid(self):
        return str(uuid.UUID(self.token()))

    def event(self):
        rng = self.rng
        self.clock.advance(rng.choice((0, 0, .001, 1, 1, 5, 20, 60, 119.999, 120, 299.999, 300)[:rng.choice((7, 7, 7, 12))]))
        if self.clock_goes_back and rng.random() < .05:
            self.clock.advance(-rng.choice((.5, 20, 150, 400)))
        self.clock.value = round(self.clock.value, 3)  # Else rounding makes many events later than the clock.
        session, account = rng.choice(self.sessions)
        kind = rng.choice(('login_failure', 'login_failure', 'login_success', 'login_success', 'mfa_failure', 'mfa_success'))
        value = fixtures.event(self.clock, session, account_token=account, source_token=rng.choice(self.sources),
                               event_id=self.uuid(), event_type=kind,
                               features=fixtures.features(device_new=rng.randrange(2), hour_deviation=rng.choice((0, 6)),
                                                          network_familiarity=rng.choice(('familiar', 'unfamiliar')),
                                                          attempts_1h=rng.choice((1000, 1000, 1000, 1000, None, 2))))
        if kind.startswith('mfa'):
            value.update(auth_method='totp', password_in_blocklist=None, password_near_blocklist=None)
        flaw = rng.random()
        if flaw < .1:
            seconds = self.clock()-rng.choice((-1, .5, 2, 120, 300))
            value['event_ts_utc'] = datetime.fromtimestamp(seconds, timezone.utc).isoformat().replace('+00:00', 'Z')
        elif flaw < .15 and self.sent:
            value['event_id'] = rng.choice(self.sent)
        elif flaw < .2:
            value['account_token'] = rng.choice(self.accounts)
        elif flaw < .25:
            value[rng.choice(list(value))] = rng.choice((None, 7, [], {}, 'token', self.token()))
        elif flaw < .26:
            value = rng.choice((None, 7, 'event', [value], {'event_id': value['event_id']}))
        elif flaw < .35:
            value.update(event_id=value['event_id'].upper(), session_token=session.upper())
        return value


class ComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.RuntimeRiskTests.setUpClass()

    def engines(self, clock, mode='trusted_idp'):
        return [engine(fixtures.RuntimeRiskTests.model, fixtures.RuntimeRiskTests.test_policy, now=clock, event_mode=mode)
                for engine in (RiskEngine, IndexedRiskEngine)]

    def assert_index_matches(self, engine):
        expected = {key: {} for key in KEYS}
        for number, record in enumerate(engine._records, engine._first):
            for key in KEYS:
                expected[key].setdefault(record['event'][key], []).append(number)
        self.assertEqual(engine._index, expected)

    def test_random_streams_have_the_results_of_risk_engine(self):
        outcomes = Counter()
        for seed in range(60):
            clock = fixtures.Clock()
            reference, engine = self.engines(clock, 'trusted_idp' if seed % 3 else 'synthetic_demo')
            stream = RandomStream(seed, clock, clock_goes_back=seed % 4 == 0)
            rng = stream.rng
            with self.subTest(seed=seed), patch('src.runtime.risk.MAX_EVENTS', rng.choice((8, 25, 5000))):
                for _ in range(120):
                    event, moment = stream.event(), clock()
                    if rng.random() < .01:
                        clock.value = rng.choice((math.nan, math.inf))
                    expected = outcome(reference.ingest, event)
                    self.assertEqual(outcome(engine.ingest, event), expected)
                    clock.value = moment
                    if expected.startswith('{'):
                        stream.sent.append(event['event_id'])
                        outcomes['accepted'] += 1
                    else:
                        outcomes[expected] += 1
                    if rng.random() < .1 and stream.sent:
                        review = rng.choice(stream.sent), rng.choice(('normal', 'suspicious', 'unsure'))
                        self.assertEqual(outcome(engine.feedback, *review), outcome(reference.feedback, *review))
                    if rng.random() < .05:
                        self.assertEqual(outcome(engine.snapshot), outcome(reference.snapshot))
                        self.assertEqual(outcome(engine.inspect_latest), outcome(reference.inspect_latest))
                    if rng.random() < .05:
                        clock.advance(rng.choice((.001, 100, 180, 300)))
                        self.assertEqual(engine.expire(), reference.snapshot()['retained_events'])
                    if rng.random() < .005:
                        reference.reset()
                        engine.reset()
                    # A refused event leaves the engines as they were, also with events that have expired since.
                    self.assertEqual(engine._records, reference._records)
                    self.assert_index_matches(engine)
        # Every reason to refuse an event came up, so the comparison covers them all.
        for reason in ('five-minute retention horizon', 'Future events', 'Late events', 'Duplicate event_id',
                       'CapacityError', 'bound to another account', 'prior successful login', 'attempts_1h is smaller',
                       'clock is unavailable', 'fields do not match', 'canonical, nonzero UUID', 'opaque token'):
            self.assertTrue(any(reason in text for text in outcomes), reason)
        self.assertGreater(outcomes['accepted'], 3000)

    def test_risk_engine_gets_only_related_events(self):
        clock = fixtures.Clock()
        engine = self.engines(clock)[1]
        names, given = {}, []
        retained = RiskEngine._retained

        def spy(engine, now):
            given.append(''.join(names[record['event']['event_id']] for record in engine._records))
            return retained(engine, now)

        began = clock()
        with patch.object(RiskEngine, '_retained', spy):
            for name, seconds, account, source, expected in (
                    ('x', 100, 8, 8, ''), ('y', 100, 9, 9, ''),
                    ('a', 200, 1, 1, ''), ('b', 210, 2, 1, 'a'), ('c', 210.000001, 3, 1, 'ab'),
                    ('d', 220, 1, 2, 'a'), ('e', 330, 4, 1, 'abc'),
                    # From here on, the last event is at least two minutes younger than a and b, so RiskEngine
                    # no longer gets them for their source. It still gets them for their accounts.
                    ('f', 330, 5, 1, 'ce'), ('g', 330, 2, 1, 'bcef'), ('h', 340, 1, 9, 'ad')):
                clock.value = began+seconds
                event = fixtures.event(clock, account_token=f'acct_{account:032x}', source_token=f'source_{source:032x}')
                names[event['event_id']] = name
                engine.ingest(event)
                self.assertEqual((name, given.pop()), (name, expected))

    def test_a_new_event_reads_a_few_records_of_a_large_store(self):
        class Counted(list):
            """Counts the records that are read from the list."""
            reads = 0

            def __iter__(self):
                for record in super().__iter__():
                    self.reads += 1
                    yield record

            def __getitem__(self, index):
                self.reads += 1
                return super().__getitem__(index)

        clock = fixtures.Clock()
        engine = self.engines(clock)[1]
        events = []
        for number in range(400):
            events.append(fixtures.event(clock, account_token=f'acct_{number:032x}', source_token=f'source_{number:032x}'))
            engine.ingest(events[-1])
            clock.advance(.5)
        engine._records = records = Counted(engine._records)
        event = fixtures.event(clock, account_token=f'acct_{7:032x}', source_token=f'source_{390:032x}')
        self.assertEqual(engine.ingest(event)['signals']['known_attempts_1h_lower_bound'], 2)
        self.assertLess(records.reads, 12)
        # A review can be for any of them, a summary counts all, and all expire.
        self.assertEqual(engine.feedback(events[0]['event_id'], 'normal')['reviewed_events'], 1)
        self.assertEqual(engine.snapshot()['retained_events'], 401)
        clock.advance(300)
        self.assertEqual(engine.expire(), 0)

    def test_expired_events_leave_nothing_behind(self):
        clock = fixtures.Clock()
        engine = self.engines(clock)[1]
        events = []
        for number in range(6):
            events.append(fixtures.event(clock, account_token=f'acct_{number % 2:032x}'))
            engine.ingest(events[-1])
            clock.advance(100)
        # The clock shows 600 seconds. Only the events of 400 and 500 seconds are younger than five minutes.
        self.assertEqual(engine.expire(), 2)
        for number, event in enumerate(events):
            for key in ('event_id', 'session_token'):
                self.assertEqual(event[key] in repr(vars(engine)), number > 3)
        clock.advance(200)
        self.assertEqual(engine.expire(), 0)
        self.assertEqual(engine._records, [])
        self.assertEqual(engine._index, {key: {} for key in KEYS})

    def test_events_expire_during_a_call(self):
        class MovingClock(fixtures.Clock):
            step = 0

            def __call__(self):
                self.value += self.step
                return self.value

        clock, events = fixtures.Clock(), []
        for _ in range(3):
            events.append(fixtures.event(clock))
            clock.advance(100)
        # RiskEngine reads the clock first, and expire() reads it after that. The first event is five minutes old
        # at both readings, or only at the second one.
        for moment in (300, 299.9985):
            for name, arguments in (('snapshot', ()), ('feedback', (events[1]['event_id'], 'normal')),
                                    ('ingest', events[2:])):
                outcomes = []
                for number in range(2):
                    clock = MovingClock()
                    engine = self.engines(clock)[number]
                    clock.advance(100)
                    for event in events[:2]:
                        engine.ingest(event)
                    clock.advance(moment-100)
                    clock.step = .001
                    outcomes.append(outcome(getattr(engine, name), *arguments))
                with self.subTest(name, moment=moment):
                    self.assertEqual(*outcomes)
                    self.assertEqual(len(engine._records), 1+(name == 'ingest'))
                    self.assert_index_matches(engine)


if __name__ == '__main__':
    unittest.main()
