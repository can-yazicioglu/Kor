#!/usr/bin/env python3
"""Write the example recording of docs/replay.md: a made-up morning at a made-up company.

Every account, session, source and event is invented. A fixed seed gives the same files each
time. --check compares the files in docs/examples/ with the script instead of writing them.
"""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random
import sys
import uuid

FOLDER = Path(__file__).resolve().parents[1]/'docs/examples'
START = datetime(2026, 11, 30, 8, tzinfo=timezone.utc)  # a Monday
OUTCOMES = {'s': 'login_success', 'f': 'login_failure', 'M': 'mfa_success', 'm': 'mfa_failure'}


def context(hour=0.5, speed=0, network='familiar', asn='business', managed=1, new=0, weekday=1):
    return {'hour_deviation': hour, 'typical_weekday': weekday, 'geo_velocity_kmh': speed,
            'network_familiarity': network, 'asn_category': asn, 'device_managed': managed, 'device_new': new}


OFFICE = context()
HOME = context(hour=1, asn='residential')
VPN = context(hour=1.5, asn='vpn')
TRAVEL = context(hour=2, speed=780, network='unfamiliar', asn='residential')
NEW_PHONE = context(hour=1, asn='residential', managed=0, new=1)
EARLY_START = context(hour=4.5, asn='residential')
UNKNOWN = context(hour=None, speed=None, network=None, asn='unknown', managed=None, new=None, weekday=None)
ATTACKER = context(hour=5, speed=1400, network='unfamiliar', asn='cloud', managed=0, new=1)
NEARBY_ATTACKER = context(hour=2.5, speed=60, network='unfamiliar', asn='residential', managed=0, new=1)


class Morning:
    def __init__(self):
        self.random = random.Random(2611)
        self.events = []

    # random() and getrandbits() give the same numbers for a seed in every Python version.
    def token(self):
        return f'{self.random.getrandbits(128):032x}'

    def account(self):
        return 'acct_'+self.token()

    def source(self):
        return 'source_'+self.token()

    def unique_id(self):
        return str(uuid.UUID(int=self.random.getrandbits(128), version=4))

    def session(self, minute, steps, features, scenario, account=None, source=None, gap=9, label='normal', weak=0):
        """Add the events of one session. steps holds a letter of OUTCOMES for every event.

        weak marks the password of a successful login as one from the public list of weak ones.
        """
        account, source, session = account or self.account(), source or self.source(), self.unique_id()
        for index, step in enumerate(steps):
            login = OUTCOMES[step].startswith('login')
            seconds = minute*60+gap*(index+self.random.random()/2)
            self.events.append((round(seconds, 3), {
                'event_id': self.unique_id(), 'account_token': account, 'session_token': session, 'source_token': source,
                'event_type': OUTCOMES[step], 'auth_method': 'password' if login else 'totp', 'features': features,
                'password_in_blocklist': (weak if step == 's' else 0) if login else None,
                'password_near_blocklist': 0 if login else None}, label, scenario))

    def play(self):
        office, vpn = self.source(), self.source()
        staff = [self.account() for _ in range(20)]
        for index, account in enumerate(staff):
            self.session(0.5+4.6*index, 'sM', OFFICE, 'usual', account, office)
        for index in range(8):
            self.session(6+11*index, 's', HOME, 'usual')
        for index in range(5):
            self.session(9+17*index, 'fsM' if index % 2 else 'ffs', OFFICE, 'typo', source=office)
        for index in range(6):
            self.session(12+13*index, 'sM', VPN, 'vpn', source=vpn)
        for index in range(3):
            self.session(21+26*index, 'sM', TRAVEL, 'travel')
        for index in range(4):
            self.session(17+19*index, 'sM', NEW_PHONE, 'new_device')
        for index in range(4):
            self.session(5+22*index, 's', UNKNOWN, 'new_colleague')
        self.session(33, 'fffffs', OFFICE, 'forgotten_password', staff[4], office)
        self.session(58, 'ffffsM', EARLY_START, 'forgotten_password', staff[9])
        self.session(71, 'f'*9, HOME, 'old_password_on_phone', staff[13])

        self.session(26, 'f'*14, ATTACKER, 'brute_force', staff[2], gap=6, label='suspicious')
        source = self.source()
        for index in range(12):
            self.session(44+index*0.13, 'f', ATTACKER, 'password_spraying', staff[index], source, label='suspicious')
        for index in range(4):
            self.session(63+index*0.3, 'ff', ATTACKER, 'distributed_guessing', staff[17], gap=8, label='suspicious')
        self.session(77, 'smmmm', NEARBY_ATTACKER, 'mfa_guessing', staff[6], gap=12, label='suspicious')
        self.session(84, 'ffs', NEARBY_ATTACKER, 'guessed_password', staff[11], label='suspicious', weak=1)
        self.session(52, 's', ATTACKER, 'stolen_password', staff[15], label='suspicious')
        self.session(90, 's', NEARBY_ATTACKER, 'stolen_password', staff[18], label='suspicious')

    def lines(self, start=START):
        """The events in the order of their times, with the history that a producer would know then, and the labels."""
        events, labels, logins = [], [], {}
        for seconds, event, label, scenario in sorted(self.events, key=lambda entry: entry[0]):
            history = logins.setdefault(event['account_token'], [])
            if event['event_type'].startswith('login'):
                history.append((seconds, event['event_type'] == 'login_failure'))
            known = event['features']['hour_deviation'] is not None
            failures = sum(failed for _, failed in history)
            # The engine counts attempts_2m and distinct_accounts_2m itself.
            features = {'attempts_2m': None, 'distinct_accounts_2m': None,
                        'attempts_1h': sum(seconds-then < 3600 for then, _ in history),
                        'failed_ratio_24h': round((1+failures)/(24+len(history)), 4) if known else None,
                        **event['features']}
            time = (start+timedelta(seconds=seconds)).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
            events.append({'event_id': event['event_id'], 'event_ts_utc': time, **event, 'features': features})
            labels.append({'event_id': event['event_id'], 'label': label, 'scenario': scenario})
        return events, labels


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='compare the files instead of writing them')
    args = parser.parse_args()
    morning = Morning()
    morning.play()
    current = True
    for name, records in zip(('replay-events.jsonl', 'replay-labels.jsonl'), morning.lines()):
        body = ''.join(json.dumps(record)+'\n' for record in records).encode()
        path = FOLDER/name
        if not args.check:
            FOLDER.mkdir(exist_ok=True)
            path.write_bytes(body)
        elif not path.is_file() or path.read_bytes() != body:
            print(f'docs/examples/{name} is out of date. Run python3 scripts/make_replay_example.py.', file=sys.stderr)
            current = False
    return 0 if current else 1


if __name__ == '__main__':
    raise SystemExit(main())
