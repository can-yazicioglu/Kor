"""Offline replay of recorded events: parity with the live service, the counts and the command line."""
from collections import Counter
from contextlib import nullcontext, redirect_stderr
from datetime import datetime, timedelta, timezone
import io
import json
import math
import os
from pathlib import Path
import random
from statistics import NormalDist
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid

from src.models.calibrate_reliability import seal_policy
from src.runtime import replay as replay_module
from src.runtime.replay import MAX_SCENARIOS, ReplayError, replay
from src.runtime.replay_report import RULES, compare, proportion, score_targets, text_report
from src.runtime.service import APIError, RuntimeService, sign_payload

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ROOT/'docs/examples/replay-events.jsonl'
LABELS = ROOT/'docs/examples/replay-labels.jsonl'
START = datetime(2026, 3, 2, 9, tzinfo=timezone.utc)


def token(number):
    return f'{number:032x}'


def event(seconds=0, account=1, session=1, source=1, **changes):
    """A valid event some seconds after START. Changes to a feature go into the features."""
    features = {'attempts_2m': None, 'attempts_1h': 500, 'distinct_accounts_2m': None, 'failed_ratio_24h': .1,
                'hour_deviation': .5, 'typical_weekday': 1, 'geo_velocity_kmh': 0, 'network_familiarity': 'familiar',
                'asn_category': 'business', 'device_managed': 1, 'device_new': 0}
    features.update({name: changes.pop(name) for name in list(changes) if name in features})
    value = {'event_id': str(uuid.uuid4()),
             'event_ts_utc': (START+timedelta(seconds=seconds)).isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
             'account_token': 'acct_'+token(account), 'session_token': str(uuid.UUID(int=session)),
             'source_token': 'source_'+token(source), 'event_type': 'login_success', 'auth_method': 'password',
             'features': features, 'password_in_blocklist': 0, 'password_near_blocklist': 0}
    value.update(changes)
    if value['auth_method'] != 'password':
        value.update(password_in_blocklist=None, password_near_blocklist=None)
    return value


def lines(records):
    return io.BytesIO(b''.join(json.dumps(record).encode()+b'\n' for record in records))


def run(events, labels=None, **options):
    """The report of a replay and its decision lines. events and labels are records or bytes."""
    streams = [io.BytesIO(value) if isinstance(value, bytes) else None if value is None else lines(value)
               for value in (events, labels)]
    decisions = io.StringIO()
    report = replay(*streams, decisions, **options)
    return report, [json.loads(line) for line in decisions.getvalue().splitlines()]


def random_recording(seed, count=400):
    """Events of a few accounts and sources, with bursts of failures, and labels for most of them."""
    rng = random.Random(seed)
    events, labels, seconds, burst, logins = [], [], 0, None, Counter()
    for _ in range(count):
        if rng.random() < .06:
            burst = rng.choice((None, 'account', 'source', 'sources', 'mfa'))
        seconds += rng.random()*(4 if burst else 20)
        account = 3 if burst in ('account', 'sources', 'mfa') else rng.randrange(12)
        source = 5 if burst in ('account', 'source') else rng.randrange(4)
        kind = rng.choice(('login_failure', 'login_failure', 'login_success', 'mfa_failure', 'mfa_success'))
        if burst and rng.random() < .8:
            kind = 'mfa_failure' if burst == 'mfa' else 'login_failure'
        method = 'totp' if kind.startswith('mfa') else rng.choice(('password', 'password', 'passkey'))
        logins[account] += kind.startswith('login')
        session = account*1000+int(seconds//(400 if account % 2 else 90))+1
        events.append(event(seconds, account, session, source, event_type=kind, auth_method=method,
                            password_in_blocklist=int(method == 'password' and rng.random() < .3),
                            attempts_1h=logins[account], failed_ratio_24h=rng.choice((None, 0, .2, .9)),
                            hour_deviation=rng.choice((0, 1, 5, 11)), geo_velocity_kmh=rng.choice((0, 300, 950, None)),
                            network_familiarity=rng.choice(('familiar', 'unfamiliar')),
                            asn_category=rng.choice(('business', 'cloud', 'vpn')),
                            device_new=rng.randrange(2), device_managed=rng.randrange(2)))
        if rng.random() < .8:
            labels.append({'event_id': events[-1]['event_id'], 'label': rng.choice(('normal', 'normal', 'suspicious')),
                           **({'scenario': rng.choice(('one', 'two'))} if rng.random() < .7 else {})})
    return events, labels


def recount(events, decisions, labels):
    """The numbers of a report again, counted in the plainest way from the decision lines."""
    reviewed = {record['event_id']: record for record in labels}
    rows = []
    for line in decisions:
        if 'result' in line:
            source, result = events[line['line']-1], line['result']
            features = {**source['features'], 'attempts_2m': result['signals']['attempts_2m'] or None,
                        'distinct_accounts_2m': result['signals']['distinct_accounts_2m'] or None}
            label = reviewed.get(source['event_id'], {})
            rows.append({
                'session': (source['account_token'], source['session_token']), 'type': source['event_type'],
                'time': source['event_ts_utc'],
                'label': label.get('label'), 'scenario': label.get('scenario'), 'action': result['action'],
                'score': result['score'], 'floor': result['signals']['sequence_action_floor'],
                'complete': result['signals']['derived_window_complete'],
                'threshold': result['data_quality']['action_threshold_available'],
                'rules': [name for name, reason in RULES.items() if reason in result['reasons']],
                'missing': [name for name, value in features.items() if value is None],
                'groups': [name for name, applies in {
                    'vpn': features['asn_category'] == 'vpn', 'new_device': features['device_new'] == 1,
                    'unfamiliar_network': features['network_familiarity'] == 'unfamiliar',
                    'high_velocity': (features['geo_velocity_kmh'] or 0) >= 900,
                    'unusual_hour': features['hour_deviation'] >= 4, 'missing_context': None in features.values(),
                }.items() if applies]})
    sessions = {}
    for row in rows:
        sessions.setdefault(row['session'], []).append(row)
    sessions = list(sessions.values())
    unscored = [row for row in rows if row['score'] is None]
    reviews = [row for row in rows if row['action'] == 'review' and row['floor'] != 'review']
    groups = ('vpn', 'new_device', 'unfamiliar_network', 'high_velocity', 'unusual_hour', 'missing_context')

    def strictest(session):
        actions = {row['action'] for row in session}
        return 'review' if 'review' in actions else 'mfa' if 'mfa' in actions else 'monitor'

    def kind(session):
        labelled = [(row['label'], row['scenario']) for row in session if row['label']]
        # min() gives the first of the best: a suspicious label before a normal one, then one with a scenario.
        return min(labelled, key=lambda entry: (entry[0] != 'suspicious', entry[1] is None), default=None)

    def flagged(chosen):
        return {'sessions': len(chosen), 'rule_alert': sum(any(row['rules'] for row in session) for session in chosen),
                'mfa_or_review': sum(strictest(session) != 'monitor' for session in chosen),
                'review': sum(strictest(session) == 'review' for session in chosen)}

    kinds = {kind(session) for session in sessions}-{None}
    by_label = {label: [session for session in sessions if (kind(session) or (None,))[0] == label]
                for label in ('suspicious', 'normal')}
    highest = {label: Counter(max(row['score'] for row in session) for session in chosen
                              if all(row['score'] is not None for row in session)) for label, chosen in by_label.items()}
    first, last = rows[0]['time'], rows[-1]['time']
    return {
        'replayed': {'events': len(rows), 'sessions': len(sessions), 'first_event_utc': first, 'last_event_utc': last,
                     'days': (datetime.fromisoformat(last[:-1])-datetime.fromisoformat(first[:-1])).total_seconds()/86400,
                     'outcomes': {name: sum(row['type'] == name for row in rows)
                                  for name in ('login_success', 'login_failure', 'mfa_success', 'mfa_failure')}},
        'scores': {'scored_events': len(rows)-len(unscored),
                   'unscored_events': {'startup_window': sum(not row['complete'] for row in unscored),
                                       'missing_context': sum(row['complete'] and bool(row['missing']) for row in unscored),
                                       'other': sum(row['complete'] and not row['missing'] for row in unscored)},
                   'missing_features': dict(Counter(name for row in rows for name in row['missing'])),
                   'bins': {**{name: sum(low <= (row['score'] if row['score'] is not None else -1) <= high for row in rows)
                               for name, low, high in (('0-19', 0, 19), ('20-39', 20, 39), ('40-59', 40, 59),
                                                       ('60-79', 60, 79), ('80-100', 80, 100))},
                            'unknown': len(unscored)}},
        'recommendations': {
            'events': {name: sum(row['action'] == name for row in rows) for name in ('monitor', 'mfa', 'review')},
            'sessions': {name: sum(strictest(session) == name for session in sessions) for name in ('monitor', 'mfa', 'review')},
            'review_basis': {'rule': sum(row['floor'] == 'review' for row in rows),
                             'score': sum(row['score'] is not None and row['threshold'] for row in reviews),
                             'no_action_threshold': sum(row['score'] is not None and not row['threshold'] for row in reviews),
                             'no_score': sum(row['score'] is None for row in reviews)}},
        'rule_alerts': {'events': sum(row['floor'] != 'monitor' for row in rows),
                        'sessions': sum(any(row['floor'] != 'monitor' for row in session) for session in sessions),
                        'rules': {name: {'events': sum(name in row['rules'] for row in rows),
                                         'sessions': sum(any(name in row['rules'] for row in session) for session in sessions)}
                                  for name in RULES}},
        'context_groups': {name: {'events': sum(name in row['groups'] for row in rows),
                                  'rule_alerts': sum(name in row['groups'] and row['floor'] != 'monitor' for row in rows),
                                  'unscored': sum(name in row['groups'] for row in unscored)} for name in groups},
        'labels': {'labelled_events': sum(row['label'] is not None for row in rows),
                   'sessions': {'suspicious': len(by_label['suspicious']), 'normal': len(by_label['normal']),
                                'unlabelled': sum(kind(session) is None for session in sessions)},
                   'scenarios': [{'label': label, 'scenario': scenario,
                                  **flagged([session for session in sessions if kind(session) == (label, scenario)])}
                                 for label in ('suspicious', 'normal') for scenario in (None, 'one', 'two')
                                 if (label, scenario) in kinds],
                   'context_groups': {name: {label: flagged([session for session in chosen
                                                             if any(name in row['groups'] for row in session)])
                                             for label, chosen in by_label.items()} for name in groups},
                   'highest_scores': {label: [counts[score] for score in range(101)] for label, counts in highest.items()},
                   'decisions': {name: [[len(by_label['normal'])-flagged(by_label['normal'])[name], flagged(by_label['normal'])[name]],
                                        [len(by_label['suspicious'])-flagged(by_label['suspicious'])[name],
                                         flagged(by_label['suspicious'])[name]]]
                                 for name in ('rule_alert', 'mfa_or_review', 'review')}}}


class ReplayTests(unittest.TestCase):
    maxDiff = None

    def policy_with_thresholds(self, mfa, review):
        """A policy file with invented action thresholds, which show the actions that the shipped policy never gives."""
        policy = json.loads((ROOT/'models/reliability_policy.json').read_bytes())
        policy['thresholds'] = {'mfa': mfa, 'review': review}
        for name, threshold in policy['thresholds'].items():
            policy['selection'][name].update(feasible=True, score_threshold=threshold)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name)/'policy.json'
        path.write_text(json.dumps(seal_policy(policy)))
        return path

    def test_every_result_is_that_of_the_live_service(self):
        clock, secret = [0.], '5'*64
        for events in ([json.loads(line) for line in EVENTS.read_bytes().splitlines()], random_recording(1)[0]):
            clock[0] = datetime.fromisoformat(events[0]['event_ts_utc'][:-1]+'+00:00').timestamp()
            service = RuntimeService(now=lambda: clock[0], rate_now=lambda: clock[0], secret=secret)
            report, decisions = run(events)
            self.assertEqual([line['line'] for line in decisions], list(range(1, len(events)+1)))
            refused = 0
            for number, (value, line) in enumerate(zip(events, decisions)):
                clock[0] = datetime.fromisoformat(value['event_ts_utc'][:-1]+'+00:00').timestamp()
                body, timestamp, nonce = json.dumps(value).encode(), str(int(clock[0])), f'{number:032x}'
                headers = {'X-Sentinel-Timestamp': timestamp, 'X-Sentinel-Nonce': nonce,
                           'X-Sentinel-Signature': sign_payload(secret, timestamp, nonce, body)}
                if 'refused' in line:
                    refused += 1
                    with self.assertRaises(APIError):
                        service.trusted_request('events', body, headers)
                else:
                    self.assertEqual(service.trusted_request('events', body, headers)['result'], line['result'])
            self.assertEqual(report['input']['refused'], refused)
            self.assertEqual(report['replayed']['events'], len(events)-refused)
            self.assertEqual(report['live_limits']['events_over_request_limit'], 0)

    def test_the_numbers_are_those_of_a_plain_recount(self):
        rules, actions, basis = Counter(), Counter(), Counter()
        for seed in range(6):
            events, labels = random_recording(seed)
            options = {} if seed % 2 else {'policy_path': self.policy_with_thresholds(8, 25)}
            report, decisions = run(events, labels, **options)
            expected = recount(events, decisions, labels)
            # The report writes both times with six digits and computes with times in seconds.
            for name in ('first_event_utc', 'last_event_utc'):
                expected['replayed'][name] = expected['replayed'][name].replace('Z', '000Z')
            self.assertAlmostEqual(report['replayed'].pop('days'), expected['replayed'].pop('days'), 9)
            for name in ('replayed', 'scores', 'recommendations', 'rule_alerts', 'context_groups'):
                self.assertEqual(report[name], expected[name], name)
            for name, value in expected['labels'].items():
                actual = report['labels'][name]
                if name == 'decisions':
                    actual = {key: found['confusion_matrix'] for key, found in actual.items()}
                self.assertEqual(actual, value, name)
            rules.update({name: counts['events'] for name, counts in report['rule_alerts']['rules'].items()})
            actions.update(report['recommendations']['sessions'])
            basis.update(report['recommendations']['review_basis'])
        # The recordings above reach every rule, action and reason for a review.
        self.assertEqual({name for name, count in rules.items() if count}, set(RULES))
        self.assertTrue(all(actions[name] for name in ('monitor', 'mfa', 'review')), actions)
        self.assertTrue(all(basis[name] for name in ('rule', 'score', 'no_action_threshold', 'no_score')), basis)

    def test_late_events_are_sorted(self):
        recorded = EVENTS.read_bytes().splitlines(keepends=True)
        in_order, expected = run(b''.join(recorded))
        shuffled = random.Random(3).sample(recorded, len(recorded))
        report, decisions = run(b''.join(shuffled))
        self.assertEqual([line['result'] for line in decisions], [line['result'] for line in expected])
        self.assertEqual([shuffled[line['line']-1] for line in decisions], recorded)
        times = [datetime.fromisoformat(json.loads(line)['event_ts_utc'][:-1]+'+00:00').timestamp() for line in shuffled]
        delays = [max(times[:index+1])-value for index, value in enumerate(times)]
        self.assertEqual(report['input']['late_events'], sum(delay > 0 for delay in delays))
        self.assertEqual(report['input']['largest_delay_seconds'], round(max(delays), 6))
        self.assertEqual((in_order['input']['late_events'], in_order['input']['largest_delay_seconds']), (0, 0))
        for name in ('replayed', 'live_limits', 'scores', 'recommendations', 'rule_alerts', 'context_groups'):
            self.assertEqual(report[name], in_order[name])
        self.assertIn(f'  {sum(delay > 0 for delay in delays)} events out of order, by up to {max(delays):,.3f} s. The live '
                      'stream refuses late events.\n', text_report(report))
        self.assertIn('  1 event out of order, by up to 0.04 s. ', text_report(run([event(1), event(.96)])[0]))

    def test_events_of_the_same_time_keep_the_order_of_their_lines(self):
        failures = [event(200, event_type='login_failure', hour_deviation=6) for _ in range(3)]
        report, decisions = run([event(201), *failures, event(200, hour_deviation=6), event(0)])
        self.assertEqual([line['line'] for line in decisions], [6, 2, 3, 4, 5, 1])
        self.assertEqual(report['rule_alerts']['rules']['success_after_failures'], {'events': 2, 'sessions': 1})

    def test_the_startup_window_starts_with_the_first_event(self):
        report, decisions = run([event(second) for second in (0, 60, 119.999, 120, 500)])
        self.assertEqual([line['result']['score'] is None for line in decisions], [True, True, True, False, False])
        self.assertEqual(report['scores']['unscored_events'], {'startup_window': 3, 'missing_context': 0, 'other': 0})
        self.assertIn('  3 without one in the first two minutes, the startup window.', text_report(report))

    def test_refused_lines(self):
        secret = 'private-value'
        good = event()
        features = good['features']
        cases = {
            'The line is not a JSON object, repeats a name, nests more than 32 levels or holds a number that is not finite.': [
                b'private-value', b'["private-value"]', b'{"private-value": 1, "private-value": 2}', b'{"private-value": NaN}',
                b'{"private-value": '+b'['*40+b']'*40+b'}', b'{"private-value": "\xff"}', b'{"private-value"'],
            'The line is longer than 16,384 bytes, the limit of a live request.': [b'{"private-value": "'+b'x'*16_384+b'"}'],
            'Event fields do not match the trusted event contract.': [{**good, 'password': secret}, {'event_id': secret}],
            'event_id must be a canonical, nonzero UUID.': [{**good, 'event_id': secret}, {**good, 'event_id': [secret]}],
            'account_token must be a server-generated opaque token.': [{**good, 'account_token': secret}],
            'event_ts_utc must be an ISO-8601 UTC timestamp ending in Z.': [
                {**good, 'event_ts_utc': secret}, {**good, 'event_ts_utc': '2026-03-02T09:00:00.1234567Z'}],
            'event_ts_utc must be a valid calendar time.': [{**good, 'event_ts_utc': '2026-02-30T09:00:00Z'}],
            'Unsupported event_type or auth_method.': [{**good, 'event_type': secret}],
            'features must contain exactly the 11 baseline feature names.': [{**good, 'features': {**features, secret: 1}}],
            'asn_category contains an unsupported category.': [{**good, 'features': {**features, 'asn_category': secret}}],
            'geo_velocity_kmh must be a finite, nonnegative number or null.': [
                {**good, 'features': {**features, 'geo_velocity_kmh': secret}}],
            'A feature holds a number that is too large.': [{**good, 'features': {**features, 'geo_velocity_kmh': 10**400}}],
            'MFA evidence requires a prior successful login in the same account and session.': [
                event(1, session=9, event_type='mfa_success', auth_method='totp')],
            'Duplicate event_id within the retained replay window.': [good, {**good, 'session_token': str(uuid.uuid4())}],
            'session_token is already bound to another account within retention.': [event(2, account=2)],
            'attempts_1h is smaller than the observed account attempt count.': [event(3, attempts_1h=1)]}
        body, expected, first = json.dumps(good).encode()+b'\n', {}, 2
        for reason, refused in cases.items():
            for line in refused:
                body += (line if isinstance(line, bytes) else json.dumps(line).encode())+b'\n'
            expected[reason] = {'reason': reason, 'lines': len(refused), 'first_line': first}
            first += len(refused)
        report, decisions = run(body)
        self.assertEqual(report['input']['lines'], first-1)
        self.assertEqual(report['input']['refused'], first-2)
        self.assertEqual({entry['reason']: entry for entry in report['input']['refusals']}, expected)
        self.assertEqual([entry['lines'] for entry in report['input']['refusals'][:3]], [7, 2, 2])
        self.assertEqual(report['replayed']['events'], 1)
        self.assertEqual(Counter(line['refused'] for line in decisions if 'refused' in line),
                         {reason: entry['lines'] for reason, entry in expected.items()})
        for text in (json.dumps(report), text_report(report), json.dumps(decisions)):
            self.assertNotIn(secret, text)

    def test_the_first_refused_line_is_that_of_the_input(self):
        # The third line is the earlier event, so it is refused before the second.
        orphans = [event(seconds, session=seconds, event_type='mfa_success', auth_method='totp') for seconds in (9, 5)]
        report, decisions = run([event(), *orphans])
        self.assertEqual([line['line'] for line in decisions], [1, 3, 2])
        self.assertEqual([(entry['lines'], entry['first_line']) for entry in report['input']['refusals']], [(2, 2)])

    def test_line_endings_and_long_lines(self):
        recorded = EVENTS.read_bytes()
        expected = run(recorded)
        self.assertEqual(run(recorded.replace(b'\n', b'\r\n')), expected)
        self.assertEqual(run(b'\xef\xbb\xbf'+recorded), expected)
        self.assertEqual(run(recorded.rstrip(b'\n')), expected)
        with_blank_lines, decisions = run(b'\n \t\r\n'+recorded.replace(b'\n', b'\n\n'))
        self.assertEqual(with_blank_lines, expected[0])
        self.assertEqual([line['line'] for line in decisions], [2*line['line']+1 for line in expected[1]])
        body = json.dumps(event()).encode()[:-1]
        for size, refused in ((16_384, 0), (16_385, 1), (16_386, 1), (50_000, 1)):
            for ending in (b'\n', b'\r\n', b'\r\r\n'):
                # Spaces count toward the size of a live request body, and so does a second \r.
                long_line = body+b' '*(size-len(body)-1)+b'}'+ending
                report, decisions = run(long_line+json.dumps(event(1)).encode()+b'\n{}')
                over = int(refused or ending == b'\r\r\n')
                self.assertEqual((report['input']['refused'], report['replayed']['events']), (over+1, 2-over), size)
                self.assertEqual({line['line'] for line in decisions if 'refused' in line}, {3, *[1][:over]})
        for text in ('\ufeff{}', '\ufeff'):
            for encoding in ('utf-16-le', 'utf-16-be'):
                with self.assertRaisesRegex(ReplayError, 'UTF-16'):
                    run(text.encode(encoding))
        for empty in (b'', b'\n\r\n  \n', b'\xef\xbb\xbf'):
            with self.assertRaisesRegex(ReplayError, 'no events'):
                run(empty)

    def test_labels(self):
        events = [event(index, session=index+1) for index in range(6)]
        identifiers = [value['event_id'] for value in events]
        labels = [{'event_id': identifiers[0], 'label': 'suspicious', 'scenario': 'first'},
                  {'event_id': identifiers[1].upper(), 'label': 'suspicious'},
                  {'event_id': identifiers[2], 'label': 'normal', 'scenario': None},
                  {'event_id': identifiers[0], 'label': 'normal', 'scenario': 'corrected'},  # The later label counts.
                  {'event_id': str(uuid.uuid4()), 'label': 'normal'},
                  {'event_id': identifiers[3], 'label': 'unknown'},
                  {'event_id': identifiers[3], 'label': ['normal']},
                  {'event_id': identifiers[3], 'label': 'normal', 'scenario': 'Not allowed'},
                  {'event_id': identifiers[3], 'label': 'normal', 'scenario': 'x'*41},
                  {'event_id': identifiers[3], 'label': 'normal', 'scenario': 7},
                  {'event_id': identifiers[3], 'label': 'normal', 'user': 'private-value'},
                  {'event_id': identifiers[3]}, {'event_id': 'private-value', 'label': 'normal'},
                  {'event_id': str(uuid.UUID(int=0)), 'label': 'normal'}, {'event_id': 5, 'label': 'normal'},
                  {'event_id': identifiers[3].replace('-', ''), 'label': 'normal'}, ['private-value']]
        report, decisions = run(events, labels)
        found = report['labels']
        self.assertEqual((found['lines'], found['refused'], found['without_event'], found['labelled_events']), (17, 12, 1, 3))
        self.assertEqual([(entry['reason'], entry['lines'], entry['first_line']) for entry in found['refusals']], [
            ('event_id must be a canonical, nonzero UUID.', 4, 13),
            ('scenario must be 1 to 40 lowercase letters, digits, hyphens or underscores.', 3, 8),
            ('label must be normal or suspicious.', 2, 6),
            ('A label needs an event_id and a label, and it can have a scenario.', 2, 11),
            ('The line is not a JSON object, repeats a name, nests more than 32 levels or holds a number that is not finite.',
             1, 17)])
        self.assertRegex(text_report(report), r'\nRefused label lines +lines  first line\n  event_id must be .* 4 +13\n')
        self.assertEqual(found['sessions'], {'suspicious': 1, 'normal': 2, 'unlabelled': 3})
        self.assertEqual([(entry['label'], entry['scenario'], entry['sessions']) for entry in found['scenarios']],
                         [('suspicious', None, 1), ('normal', None, 1), ('normal', 'corrected', 1)])
        self.assertEqual([(line.get('label'), line.get('scenario')) for line in decisions],
                         [('normal', 'corrected'), ('suspicious', None), ('normal', None)]+[(None, None)]*3)
        for text in (json.dumps(report), text_report(report)):
            self.assertNotIn('private-value', text)

    def test_a_scenario_is_a_kind_and_not_a_name_for_one_event(self):
        labels = [{'event_id': str(uuid.uuid4()), 'label': label, 'scenario': scenario}
                  for scenario in (None, *(f'kind-{index}' for index in range(MAX_SCENARIOS)))
                  for label in ('normal', 'suspicious')]
        self.assertEqual(run([event()], labels)[0]['labels']['without_event'], 2*MAX_SCENARIOS+2)
        with self.assertRaisesRegex(ReplayError, 'more than 50 scenarios'):
            run([event()], [*labels, {**labels[0], 'scenario': 'one-more'}])

    def test_one_suspicious_event_makes_a_session_suspicious(self):
        events = [event(index, session=1) for index in range(3)]+[event(5, account=2, session=2)]
        for label, scenario in (('suspicious', 'theft'), ('normal', 'usual')):
            labels = [{'event_id': value['event_id'], 'label': kind, 'scenario': name} for value, (kind, name) in zip(
                events, (('normal', 'usual'), (label, scenario), ('normal', 'late')))]
            self.assertEqual([(entry['label'], entry['scenario'], entry['sessions'])
                              for entry in run(events, labels)[0]['labels']['scenarios']], [(label, scenario, 1)])

    def test_the_first_scenario_of_a_session_counts(self):
        events = [event(index) for index in range(3)]
        for names, expected in (((None, 'theft', 'spraying'), 'theft'), (('theft', None, None), 'theft'), ((None,)*3, None)):
            for label in ('normal', 'suspicious'):
                labels = [{'event_id': value['event_id'], 'label': label, 'scenario': name} for value, name in zip(events, names)]
                self.assertEqual([(entry['label'], entry['scenario'], entry['sessions'])
                                  for entry in run(events, labels)[0]['labels']['scenarios']], [(label, expected, 1)])

    def test_a_session_belongs_to_one_account(self):
        # A session token that comes back after the five minutes of the live stream is another session.
        events = [event(0, account=1), event(1, account=1), event(400, account=2)]
        self.assertEqual(run(events)[0]['replayed']['sessions'], 2)

    def test_live_limits(self):
        # 100 requests at once, and 50 more five seconds later. The replay takes the others too.
        report, _ = run([event(5*(index >= 130), account=index, session=index+1) for index in range(190)])
        self.assertEqual(report['live_limits']['events_over_request_limit'], 40)
        self.assertEqual(report['replayed']['events'], 190)
        self.assertIn('  40 events over the live request limit of 100 at once and 10 a second.\n', text_report(report))
        report, _ = run([event(index/10, account=index, session=index+1) for index in range(200)])
        self.assertEqual(report['live_limits']['events_over_request_limit'], 0)
        with patch.object(replay_module, 'MAX_TRUSTED_EVENTS', 4):
            # The first two expire at 300 and 301 seconds, which makes room again.
            report, decisions = run([event(second) for second in (0, 1, 2, 3, 299, 300, 300.5, 301)])
        self.assertEqual([line['line'] for line in decisions if 'refused' in line], [5, 7])
        self.assertEqual(report['input']['refusals'], [
            {'reason': 'The live stream holds at most 4 events of the last five minutes.', 'lines': 2, 'first_line': 5}])
        self.assertEqual(report['live_limits']['most_retained_events'], 4)
        self.assertIn('  The live stream would have held at most 4 events at once. It has room for 4.\n', text_report(report))

    def test_rates_and_intervals(self):
        found = compare(3, 12, 2, 50)
        self.assertEqual(found['confusion_matrix'], [[48, 2], [9, 3]])
        self.assertEqual((found['recall'], found['false_positive_rate'], found['precision']), (3/12, 2/50, 3/5))
        self.assertEqual((compare(0, 12, 2, 50)['precision'], compare(2, 12, 2, 50)['precision']), (0, .5))
        nothing = compare(0, 0, 0, 5)
        self.assertEqual((nothing['recall'], nothing['recall_wilson95'], nothing['precision']), (None, None, None))
        z = NormalDist().inv_cdf(.975)
        for total in range(1, 60):
            for count in range(total+1):
                share, bounds = proportion(count, total)
                self.assertEqual(share, count/total)
                self.assertTrue(0 <= bounds[0] <= share <= bounds[1] <= 1)
                for bound in bounds:  # The ends of the interval solve this equation.
                    self.assertAlmostEqual((share-bound)**2, z*z*bound*(1-bound)/total, 12)

    def test_score_targets(self):
        def counts(**sessions):
            return [sessions.get(f'at_{score}', 0) for score in range(101)]

        def selected(suspicious, normal):
            return {action: target['selected'] and target['selected']['score_threshold']
                    for action, target in score_targets(suspicious, normal).items()}

        # With no session flagged by mistake, 73 normal sessions show at most 5% and 381 at most 1%.
        for normal, expected in ((72, {'mfa': None, 'review': None}), (73, {'mfa': 60, 'review': None}),
                                 (380, {'mfa': 60, 'review': None}), (381, {'mfa': 60, 'review': 60})):
            self.assertEqual(selected(counts(at_60=40), counts(at_59=normal)), expected, normal)
        # Three caught sessions of three do not show a recall of 50%, four do.
        self.assertEqual(selected(counts(at_60=3), counts(at_59=1000)), {'mfa': None, 'review': 60})
        self.assertEqual(selected(counts(at_60=4), counts(at_59=1000)), {'mfa': 60, 'review': 60})
        # The review threshold is never below the MFA threshold, and it accepts fewer false alarms.
        self.assertEqual(selected(counts(at_30=60, at_80=40), counts(at_0=960, at_30=30)), {'mfa': 30, 'review': 80})
        for suspicious, normal in ((counts(), counts(at_5=1000)), (counts(at_60=40), counts()), (counts(), counts())):
            self.assertEqual(selected(suspicious, normal), {'mfa': None, 'review': None})

    def test_text_of_small_recordings(self):
        single, other = event(), event(1, account=2, session=2)
        text = text_report(run([single])[0])
        self.assertIn('Kör replay of 1 event in 1 session. Shadow mode, nothing was enforced.\n', text)
        self.assertIn('  0 of 1 event with a score, 0.0%.\n  1 without one in the first two minutes', text)
        self.assertNotIn('Labels', text)
        self.assertNotIn('a day with a rule alert', text)
        text = text_report(run([single, other], [{'event_id': single['event_id'], 'label': 'suspicious'}])[0])
        self.assertIn('  1 event with a label, in 1 suspicious and 0 normal sessions.\n  1 session without a label.\n', text)
        self.assertRegex(text, r'\n  rule alert +0 of 1 +0\.0% +0 of 0\n')
        for part in ('Rule alerts by scenario', 'False alarms', 'Score thresholds'):
            self.assertNotIn(part, text)
        text = text_report(run([single], [{'event_id': other['event_id'], 'label': 'normal'}])[0])
        self.assertIn('  0 events with a label, in 0 suspicious and 0 normal sessions.\n  1 session without a label.\n'
                      '  1 label without a replayed event.\n\nModel ', text)
        nothing = run(b'{}\n')[0]
        self.assertEqual([nothing['replayed'][name] for name in ('events', 'first_event_utc', 'last_event_utc', 'days')],
                         [0, None, None, 0])
        text = text_report(nothing)
        self.assertRegex(text, r'^Kör replay of 0 events in 0 sessions\..*\n\nInput\n  1 line, 1 refused\.\n\n'
                               r'Refused lines +lines  first line\n  Event fields do not match .* 1 +1\n\nModel ')
        days = text_report(run([event(0), event(43_200), event(129_600, account=2, session=2)]+[
            event(129_600+index, account=3, session=3, event_type='login_failure') for index in range(8)])[0])
        self.assertIn('  0.7 sessions a day with a rule alert.', days)
        for seconds, shown in ((86_399, False), (86_400, True)):
            text = text_report(run([event(0), event(seconds)])[0])
            self.assertEqual('  0.0 sessions a day with a rule alert.' in text, shown)

    def test_text_of_score_thresholds(self):
        risky = {'hour_deviation': 12, 'geo_velocity_kmh': 2000, 'failed_ratio_24h': 1, 'network_familiarity': 'unfamiliar',
                 'asn_category': 'cloud', 'device_new': 1, 'device_managed': 0}
        events = [event()]+[event(200+index, *[index+2]*3, attempts_1h=1, **(risky if index < 10 else {})) for index in range(90)]
        labels = [{'event_id': value['event_id'], 'label': 'suspicious' if index < 10 else 'normal'}
                  for index, value in enumerate(events[1:])]
        report, decisions = run(events, labels)
        score = decisions[1]['result']['score']
        self.assertGreater(score, decisions[-1]['result']['score'])
        self.assertIn('\n\nScore thresholds\n  From 10 suspicious and 80 normal sessions with a score for every event.\n'
                      f'  MFA, to catch at least 50% and flag at most 5%: a score of {score} or more catches 100.0% and '
                      'flags 0.0%.\n'
                      '  human review, to catch at least 25% and flag at most 1%: none, or too few labels to tell.\n'
                      '  Confirm a threshold on other events before you use it.\n\nModel ', text_report(report))

    def test_text_of_a_score_that_the_model_does_not_give(self):
        report, _ = run([event()])
        report['scores']['unscored_events'].update(startup_window=0, other=1)
        self.assertIn('  1 without one because the model or its calibration gave none.\n', text_report(report))

    def test_the_report_names_nobody(self):
        events, labels = ([json.loads(line) for line in path.read_bytes().splitlines()] for path in (EVENTS, LABELS))
        report, _ = run(events, labels)
        text = json.dumps(report)+text_report(report)
        for value in events:
            for name in ('event_id', 'account_token', 'session_token', 'source_token'):
                self.assertNotIn(value[name], text)

    def test_it_opens_no_connection(self):
        with patch('socket.socket', side_effect=AssertionError('The replay opened a socket.')):
            run(EVENTS.read_bytes(), LABELS.read_bytes())

    def test_progress_of_both_passes(self):
        texts = []
        replay(lines([event(), event(1)]), progress=texts.append)
        self.assertEqual(texts, ['Checked 1 lines', 'Checked 2 lines', 'Replayed 0 of 2 events', 'Replayed 1 of 2 events'])

    def test_a_recording_that_changes_is_an_error(self):
        recorded = [json.dumps(event(second)).encode()+b'\n' for second in range(3)]
        for change in (b'x', b'{}\n', json.dumps(event(9)).encode()+b'\n'):
            stream = io.BytesIO(b''.join(recorded))

            def progress(text):
                if text.startswith('Replayed 1 '):  # The third event is read after this.
                    stream.seek(len(recorded[0]+recorded[1]))
                    stream.write(change)
            with self.assertRaisesRegex(ReplayError, 'changed while it was read'):
                replay(stream, progress=progress)

    def test_missing_artifacts_are_an_error(self):
        for name in ('model_path', 'policy_path'):
            with self.assertRaisesRegex(ReplayError, 'missing or corrupted'):
                replay(lines([event()]), **{name: ROOT/'missing.json'})


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def command(self, *arguments, **options):
        options = {'cwd': ROOT, 'capture_output': True, 'timeout': 60, **options}
        environment = {**os.environ, 'PYTHONIOENCODING': 'utf-8', **options.pop('env', {})}
        environment.pop('PYTHONUNBUFFERED', None)  # Without a buffer, no text is left to fail at exit.
        return subprocess.run([sys.executable, '-m', 'src.runtime.replay', *map(str, arguments)], env=environment, **options)

    def call(self, *arguments, **streams):
        """The exit code, output and messages of main() in this process, with other standard streams."""
        output, messages = io.TextIOWrapper(io.BytesIO(), encoding='utf-8', newline='\n'), io.StringIO()
        streams = {'stdout': output, 'stderr': messages, **streams}
        with patch.multiple(sys, argv=['replay', *map(str, arguments)], **streams):
            try:
                code = replay_module.main()
            except SystemExit as end:
                code = end.code
        output.flush()
        return code, output.buffer.getvalue().decode(), messages.getvalue()

    def write(self, name, records):
        path = self.folder/name
        path.write_bytes(lines(records).getvalue())
        return path

    def test_report_decisions_and_exit_code(self):
        expected, decisions = run(EVENTS.read_bytes(), LABELS.read_bytes())
        written = self.folder/'decisions.jsonl'
        result = self.command('--labels', LABELS, '--decisions', written, '--json', EVENTS)
        self.assertEqual((result.returncode, result.stderr), (0, b''))
        self.assertEqual(json.loads(result.stdout), expected)
        self.assertEqual([json.loads(line) for line in written.read_bytes().splitlines()], decisions)
        if os.name == 'posix':
            self.assertEqual(written.stat().st_mode & 0o777, 0o600)
        result = self.command(EVENTS)
        self.assertEqual((result.returncode, result.stderr), (0, b''))
        self.assertEqual(result.stdout.decode(), (text_report(run(EVENTS.read_bytes())[0])+'\n').replace('\n', os.linesep))

    def test_standard_input(self):
        expected = self.command(EVENTS, '--labels', LABELS)
        self.assertEqual(expected.returncode, 0)
        with EVENTS.open('rb') as stream:
            self.assertEqual(self.command('-', '--labels', LABELS, stdin=stream).stdout, expected.stdout)
        self.assertEqual(self.command('-', '--labels', LABELS, input=EVENTS.read_bytes()).stdout, expected.stdout)
        self.assertEqual(self.command(EVENTS, '--labels', '-', input=LABELS.read_bytes()).stdout, expected.stdout)
        result = self.command('-', '--labels', '-', input=b'')
        self.assertEqual((result.returncode, result.stdout), (2, b''))
        self.assertIn(b'cannot both be standard input', result.stderr)

    def test_refused_lines_exit_with_3(self):
        events = self.write('events.jsonl', [event(), {}])
        labels = self.write('labels.jsonl', [{}])
        self.assertEqual(self.command(events).returncode, 3)
        self.assertEqual(self.command(EVENTS, '--labels', labels).returncode, 3)
        self.assertEqual(self.command(events, '--labels', labels).returncode, 3)
        self.assertEqual(self.command(self.write('late.jsonl', [event(5), event()])).returncode, 0)

    def test_failures_exit_with_1_and_leave_no_decisions(self):
        decisions, missing = self.folder/'decisions.jsonl', self.folder/'missing.jsonl'
        for arguments, message in (([missing], 'missing.jsonl'), ([EVENTS, '--labels', missing], 'missing.jsonl'),
                                   ([EVENTS, '--labels', ''], 'Cannot read or write'),
                                   ([self.folder], 'Cannot read or write'), ([self.write('empty', [])], 'no events'),
                                   ([EVENTS, '--labels', self.write('kinds', [
                                       {'event_id': str(uuid.uuid4()), 'label': 'normal', 'scenario': f'kind-{index}'}
                                       for index in range(51)])], 'more than 50 scenarios')):
            result = self.command('--decisions', decisions, *arguments)
            self.assertEqual((result.returncode, result.stdout), (1, b''))
            self.assertIn(message, result.stderr.decode())
            self.assertNotIn('Traceback', result.stderr.decode())
            self.assertFalse(decisions.exists())
        decisions.write_text('kept')
        result = self.command(EVENTS, '--decisions', decisions)
        self.assertEqual((result.returncode, result.stdout), (1, b''))
        self.assertIn('decisions.jsonl', result.stderr.decode())
        self.assertEqual(decisions.read_text(), 'kept')
        for name, code in (('', 1), ('-', 2)):
            result = self.command(EVENTS, '--decisions', name)
            self.assertEqual((result.returncode, result.stdout), (code, b''))

    def test_output_that_cannot_be_written_exits_with_1(self):
        decisions, outputs = self.folder/'decisions.jsonl', [os.pipe()]
        os.close(outputs[0][0])
        if Path('/dev/full').exists():
            outputs.append((None, os.open('/dev/full', os.O_WRONLY)))
        for _, output in outputs:
            try:
                result = self.command(EVENTS, '--decisions', decisions, capture_output=False, stdout=output,
                                      stderr=subprocess.PIPE)
            finally:
                os.close(output)
            self.assertEqual(result.returncode, 1)
            self.assertRegex(result.stderr.decode(), r'\ACannot write the report: .*\n\Z')
            self.assertFalse(decisions.exists())

    def test_output_without_the_letters_of_the_name(self):
        result = self.command(EVENTS, env={'PYTHONIOENCODING': 'ascii'})
        self.assertEqual(result.returncode, 0)
        self.assertTrue(result.stdout.startswith(b'K\\xf6r replay of 158 events'))

    def test_a_full_disk_is_an_error_before_the_report(self):
        full = Mock()
        full.flush.side_effect = OSError(28, 'No space left on device')
        with patch.object(replay_module, 'new_file', lambda path: nullcontext(full)):
            code, output, messages = self.call(EVENTS, '--decisions', 'decisions.jsonl')
        self.assertEqual((code, output, messages), (1, '', 'Cannot read or write: [Errno 28] No space left on device\n'))

    def test_closed_standard_streams(self):
        expected = text_report(run(EVENTS.read_bytes())[0])+'\n'
        self.assertEqual(self.call(EVENTS, stderr=None), (0, expected, ''))
        self.assertEqual(self.call(EVENTS, stdout=None), (0, '', ''))
        self.assertEqual(self.call('-', stdin=None), (1, '', 'Standard input is closed.\n'))

    def test_interrupt_removes_the_decisions(self):
        decisions = self.folder/'decisions.jsonl'

        def interrupted(*arguments):
            if len(arguments) > 1:  # replay(), with the open file
                arguments[2].write('{}\n')
            raise KeyboardInterrupt
        for name in ('replay', 'text_report'):
            with patch.object(replay_module, name, interrupted):
                self.assertEqual(self.call(EVENTS, '--decisions', decisions), (130, '', 'The replay was stopped.\n'))
            self.assertFalse(decisions.exists())

    def test_progress_is_only_for_a_terminal(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True

        for stream, expected in ((Terminal(), '\rReplayed 2 of 9 events\rDone'+' '*18+'\r'+' '*22+'\r'), (io.StringIO(), '')):
            with patch.object(replay_module.time, 'monotonic', side_effect=[0, .5, 1.5, 1.5, 2, 3, 3]), redirect_stderr(stream):
                with replay_module.progress_line() as progress:
                    progress('Replayed 1 of 9 events')  # less than a second after the start
                    progress('Replayed 2 of 9 events')
                    progress('Replayed 3 of 9 events')
                    progress('Done')
            self.assertEqual(stream.getvalue(), expected)

    def test_the_guide_shows_the_output_of_its_example(self):
        guide = (ROOT/'docs/replay.md').read_text(encoding='utf-8')
        command, shown = guide.split('```bash\n', 1)[1].split('```\n\n```text\n', 1)
        self.assertEqual(command.split()[:3], ['python3', '-m', 'src.runtime.replay'])
        result = self.command(*command.split()[3:])
        self.assertEqual((result.returncode, result.stderr), (0, b''))
        self.assertEqual(shown.split('```\n', 1)[0], result.stdout.decode().replace(os.linesep, '\n'))

    def test_the_example_files_are_up_to_date(self):
        result = subprocess.run([sys.executable, str(ROOT/'scripts/make_replay_example.py'), '--check'], capture_output=True)
        self.assertEqual((result.returncode, result.stderr), (0, b''))


if __name__ == '__main__':
    unittest.main()
