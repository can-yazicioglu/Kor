#!/usr/bin/env python3
"""Print made-up sign-ins as they happen, to try the stream mode of the adapter without an identity provider.

Every account, session, source and event is invented. For almost a minute, a few people sign in while somebody
guesses the password of one of them. As in the log of a real provider, an event can come some seconds late and
after a later one.
"""
from datetime import datetime, timezone
import json
import os
import random
import sys
import time

from make_replay_example import ATTACKER, HOME, OFFICE, Morning

LATEST = 4  # seconds, less than the adapter holds an event by default


class Minute(Morning):
    def __init__(self):
        super().__init__()
        self.random = random.SystemRandom()  # The server refuses events that it already has, so each run needs new ones.

    def play(self):
        office = self.source()
        staff = [self.account() for _ in range(6)]
        for index, account in enumerate(staff):
            self.session(0.02+0.13*index, 'sM', OFFICE, 'usual', account, office, gap=5)
        self.session(0.3, 'fs', HOME, 'typo', gap=6)
        self.session(0.2, 'f'*10, ATTACKER, 'brute_force', staff[0], gap=3.5)

    def deliveries(self, start):
        """The time at which each line is printed, and the line, in this order."""
        events, _ = self.lines(datetime.fromtimestamp(start, timezone.utc))
        return sorted((datetime.fromisoformat(event['event_ts_utc'].replace('Z', '+00:00')).timestamp()
                       + self.random.random()*LATEST, json.dumps(event)) for event in events)


def main():
    minute = Minute()
    minute.play()
    try:
        for due, line in minute.deliveries(time.time()):
            time.sleep(max(0, due-time.time()))
            print(line, flush=True)
    except (OSError, KeyboardInterrupt):
        # The adapter ended first, or Ctrl+C. At exit, Python would write the rest of the line again.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
