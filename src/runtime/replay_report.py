"""What a replay counts, and its report as text for a terminal.

src/runtime/replay.py runs the replay. The report holds totals and the times of the first and last
event. It names no event, account, session or source.
"""
from __future__ import annotations

from collections import Counter
from functools import lru_cache
import math

from src.models.calibrate_reliability import CONSTRAINTS
from src.runtime.insights import VOLUME_REASONS
from src.runtime.risk import ACTION_LABELS, SUBGROUPS

ACTIONS = tuple(ACTION_LABELS)  # monitor, mfa and review, from the mildest to the strictest
OUTCOMES = ('login_success', 'login_failure', 'mfa_success', 'mfa_failure')
LABELS = ('suspicious', 'normal')
# The sequence rules, with the reason that the engine gives when one applies.
RULES = {**VOLUME_REASONS,
         'mfa_failures': 'Repeated step-up verification failures require review.',
         'success_after_failures': 'A successful login follows repeated failures and an unusual context.',
         'weak_password': 'A verified weak-reference password follows failures from a new unfamiliar context.'}
# A session is flagged when one of its events is. The recommendations include the reviews that the
# engine asks for only because no action threshold is validated or because an event has no score.
DECISIONS = {'rule_alert': lambda session: bool(session.rules),
             'mfa_or_review': lambda session: session.action != 'monitor',
             'review': lambda session: session.action == 'review'}

# Sessions share their few different sets, because a recording can hold millions of sessions.
union = lru_cache(maxsize=None)(frozenset.union)


class Session:
    """What the report needs to know of one session: a session token of one account."""
    __slots__ = ('action', 'rules', 'groups', 'scored', 'score', 'kind')

    def __init__(self):
        self.action = 'monitor'  # the strictest recommendation
        self.rules = self.groups = frozenset()  # the rules and context groups of any of its events
        self.scored = True  # whether every event has a score
        self.score = 0  # the highest score
        self.kind = None  # the label and scenario


def weight(kind):
    """A suspicious label weighs more than a normal one, and one with a scenario more than one without."""
    return kind[0] == 'suspicious', kind[1] is not None


class Tally:
    """The counts of a replay. Keeps a small record of each session, and only two of the events."""
    def __init__(self):
        self.sessions = {}
        self.events = self.alerts = self.labelled = 0
        self.first = self.last = None  # the first and last event
        self.outcomes, self.actions, self.review_basis = Counter(), Counter(), Counter()
        self.bins, self.unscored, self.missing_features = Counter(), Counter(), Counter()
        self.rules = Counter()
        self.groups = {name: Counter() for name in SUBGROUPS}

    def add(self, record, kind):
        """Count an engine record. kind is the label and scenario of the event, or None."""
        event, result, quality = record['event'], record['result'], record['result']['data_quality']
        action, score = result['action'], result['score']
        alert = result['signals']['sequence_action_floor'] != 'monitor'
        rules = frozenset(name for name, reason in RULES.items() if reason in result['reasons'])
        self.events += 1
        self.first, self.last = self.first or event, event
        self.outcomes[event['event_type']] += 1
        self.actions[action] += 1
        self.alerts += alert
        self.rules.update(rules)
        for name in record['subgroups']:
            self.groups[name].update(events=1, rule_alerts=int(alert), unscored=int(score is None))
        self.missing_features.update(quality['missing_features'])
        if score is None:
            self.bins['unknown'] += 1
            self.unscored['startup_window' if not quality['window_complete'] else
                          'missing_context' if quality['missing_features'] else 'other'] += 1
        else:
            self.bins['80-100' if score >= 80 else f'{score//20*20}-{score//20*20+19}'] += 1
        if action == 'review':
            self.review_basis['rule' if result['signals']['sequence_action_floor'] == 'review' else
                              'no_score' if score is None else
                              'score' if quality['action_threshold_available'] else 'no_action_threshold'] += 1

        session = self.sessions.setdefault((event['account_token'], event['session_token']), Session())
        session.action = max(session.action, action, key=ACTIONS.index)
        session.rules = union(session.rules, rules)
        session.groups = union(session.groups, frozenset(record['subgroups']))
        if score is None:
            session.scored = False
        else:
            session.score = max(session.score, score)
        if kind is not None:
            self.labelled += 1
            # One suspicious event makes the session suspicious. The first scenario of its label counts.
            if session.kind is None or weight(kind) > weight(session.kind):
                session.kind = kind

    def report(self):
        sessions = self.sessions.values()
        return {
            'replayed': {'events': self.events, 'sessions': len(sessions),
                         'first_event_utc': self.first and self.first['event_ts_utc'],
                         'last_event_utc': self.last and self.last['event_ts_utc'],
                         'days': (self.last['_ts']-self.first['_ts'])/86400 if self.events else 0,
                         'outcomes': {name: self.outcomes[name] for name in OUTCOMES}},
            'scores': {'scored_events': self.events-sum(self.unscored.values()),
                       'unscored_events': {name: self.unscored[name]
                                           for name in ('startup_window', 'missing_context', 'other')},
                       'missing_features': dict(self.missing_features.most_common()),
                       'bins': {name: self.bins[name]
                                for name in ('0-19', '20-39', '40-59', '60-79', '80-100', 'unknown')}},
            'recommendations': {'events': {name: self.actions[name] for name in ACTIONS},
                                'sessions': {name: sum(session.action == name for session in sessions)
                                             for name in ACTIONS},
                                'review_basis': {name: self.review_basis[name]
                                                 for name in ('rule', 'score', 'no_action_threshold', 'no_score')}},
            'rule_alerts': {'events': self.alerts, 'sessions': sum(bool(session.rules) for session in sessions),
                            'rules': {name: {'events': self.rules[name],
                                             'sessions': sum(name in session.rules for session in sessions)}
                                      for name in RULES}},
            'context_groups': {name: {key: counts[key] for key in ('events', 'rule_alerts', 'unscored')}
                               for name, counts in self.groups.items()}}

    def label_report(self):
        """How often each decision flagged the sessions with a label."""
        totals = {label: Counter() for label in LABELS}
        groups = {name: {label: Counter() for label in LABELS} for name in SUBGROUPS}
        scores = {label: [0]*101 for label in LABELS}
        scenarios, unlabelled = {}, 0
        for session in self.sessions.values():
            if session.kind is None:
                unlabelled += 1
                continue
            label = session.kind[0]
            flagged = {'sessions': 1, **{name: int(applies(session)) for name, applies in DECISIONS.items()}}
            for counts in (totals[label], scenarios.setdefault(session.kind, Counter()),
                           *(groups[name][label] for name in session.groups)):
                counts.update(flagged)
            if session.scored:
                scores[label][session.score] += 1

        def numbers(counts):
            return {name: counts[name] for name in ('sessions', *DECISIONS)}

        suspicious, normal = totals['suspicious'], totals['normal']
        # The suspicious scenarios come first, and among them the sessions without a scenario.
        order = sorted(scenarios, key=lambda kind: (LABELS.index(kind[0]), kind[1] or ''))
        return {
            'labelled_events': self.labelled,
            'sessions': {**{label: totals[label]['sessions'] for label in LABELS}, 'unlabelled': unlabelled},
            'decisions': {name: compare(suspicious[name], suspicious['sessions'], normal[name], normal['sessions'])
                          for name in DECISIONS},
            'scenarios': [{'label': kind[0], 'scenario': kind[1], **numbers(scenarios[kind])} for kind in order],
            'context_groups': {name: {label: numbers(counts[label]) for label in LABELS}
                               for name, counts in groups.items()},
            'highest_scores': scores,
            'score_targets': score_targets(scores['suspicious'], scores['normal'])}


def proportion(count, total):
    """A share of a total and its 95% Wilson score interval, both None without a total."""
    if not total:
        return None, None
    z, share = 1.959963984540054, count/total
    denominator = 1+z*z/total
    center = (share+z*z/(2*total))/denominator
    half = z*math.sqrt(share*(1-share)/total+z*z/(4*total*total))/denominator
    return share, [center-half if count else 0.0, center+half if count < total else 1.0]


def compare(caught, suspicious, flagged, normal):
    """What a decision did with labelled sessions, under the field names of the tuning reports."""
    recall, recall_interval = proportion(caught, suspicious)
    false_positive_rate, false_positive_interval = proportion(flagged, normal)
    return {'confusion_matrix': [[normal-flagged, flagged], [suspicious-caught, caught]],
            'recall': recall, 'recall_wilson95': recall_interval,
            'false_positive_rate': false_positive_rate, 'fpr_wilson95': false_positive_interval,
            'precision': caught/(caught+flagged) if caught+flagged else None}


def score_targets(suspicious, normal):
    """The score thresholds that meet the targets of the release policy on these sessions.

    suspicious and normal hold the number of sessions with each highest score, from 0 to 100. The
    rule is that of select_thresholds() in the tuning study: the whole 95% interval of the recall
    and of the false positive rate must meet the target, which a few labels never do. Of the
    thresholds that meet it, the highest recall wins, then the lowest false positive rate, then
    the higher score. The review threshold is never below the MFA threshold, because its target
    allows fewer false alarms and asks for less recall.
    """
    results = {}
    for action, target in CONSTRAINTS.items():
        found = [{'score_threshold': score, **compare(sum(suspicious[score:]), sum(suspicious),
                                                      sum(normal[score:]), sum(normal))}
                 for score in range(101)] if sum(suspicious) and sum(normal) else []
        selected = max((entry for entry in found if entry['recall_wilson95'][0] >= target['min_recall']
                        and entry['fpr_wilson95'][1] <= target['max_fpr']), default=None,
                       key=lambda entry: (entry['recall'], -entry['false_positive_rate'], entry['score_threshold']))
        results[action] = {**target, 'selected': selected}
    return results


# The text report

NAMES = {'review': 'human review', 'mfa': 'MFA', 'monitor': 'monitor',
         'account_failures': 'repeated failures on one account',
         'distributed_failures': 'failures from several sources',
         'source_spraying': 'one source against many accounts',
         'mfa_failures': 'repeated MFA failures',
         'success_after_failures': 'success after failures',
         'weak_password': 'weak password after failures',
         'vpn': 'VPN', 'new_device': 'new device', 'unfamiliar_network': 'unfamiliar network',
         'high_velocity': 'fast travel', 'unusual_hour': 'unusual hour', 'missing_context': 'missing context',
         'rule_alert': 'rule alert', 'mfa_or_review': 'MFA or human review'}


def plural(number, noun):
    return f'{number:,} {noun}' if number == 1 else f'{number:,} {noun}s'


def percent(count, total=1):
    return f'{100*count/total:.1f}%' if total else ''


def table(header, rows):
    """A blank line and aligned columns, the first to the left and the others to the right."""
    lines = [header, *([f'  {row[0]}', *(value if isinstance(value, str) else f'{value:,}' for value in row[1:])]
                       for row in rows)]
    widths = [max(map(len, column)) for column in zip(*lines)]
    return ['', *('  '.join([line[0].ljust(widths[0]), *(cell.rjust(width) for cell, width in zip(line[1:], widths[1:]))])
                  .rstrip() for line in lines)]


def refusal_text(title, counts):
    return table([title, 'lines', 'first line'], [[entry['reason'], entry['lines'], entry['first_line']]
                                                  for entry in counts['refusals']]) if counts['refusals'] else []


def input_text(source, replayed, limits):
    lines = ['', 'Input', f'  {plural(source["lines"], "line")}, {source["refused"]:,} refused.']
    if replayed['events']:
        first, last = (replayed[name][:19].replace('T', ' ') for name in ('first_event_utc', 'last_event_utc'))
        success, failure, mfa_success, mfa_failure = replayed['outcomes'].values()
        lines += [f'  From {first} to {last} UTC.',
                  f'  Logins: {success:,} successful and {failure:,} failed. MFA checks: {mfa_success:,} successful and '
                  f'{mfa_failure:,} failed.',
                  f'  The live stream would have held at most {plural(limits["most_retained_events"], "event")} at '
                  f'once. It has room for {limits["capacity_events"]:,}.']
    if source['late_events']:
        delay = f'{source["largest_delay_seconds"]:,.6f}'.rstrip('0').rstrip('.')
        lines.append(f'  {plural(source["late_events"], "event")} out of order, by up to {delay} s. The live stream '
                     'refuses late events.')
    if limits['events_over_request_limit']:
        lines.append(f'  {plural(limits["events_over_request_limit"], "event")} over the live request limit of '
                     f'{limits["request_burst"]} at once and {limits["requests_per_second"]} a second.')
    return lines+refusal_text('Refused lines', source)


def score_text(scores, events):
    unscored = scores['unscored_events']
    lines = ['', 'Scores', f'  {scores["scored_events"]:,} of {plural(events, "event")} with a score, '
             f'{percent(scores["scored_events"], events)}.']
    if unscored['startup_window']:
        lines.append(f'  {unscored["startup_window"]:,} without one in the first two minutes, the startup window.')
    if unscored['missing_context']:
        lines.append(f'  {unscored["missing_context"]:,} without one because context is missing.')
    if unscored['other']:
        lines.append(f'  {unscored["other"]:,} without one because the model or its calibration gave none.')
    if scores['missing_features']:
        most = ', '.join(f'{name} {count:,}' for name, count in list(scores['missing_features'].items())[:3])
        lines.append(f'  Missing most often: {most}.')
    return lines


def recommendation_text(recommended):
    basis = recommended['review_basis']
    lines = table(['Recommendations', 'events', 'sessions'],
                  [[NAMES[name], recommended['events'][name], recommended['sessions'][name]]
                   for name in reversed(ACTIONS)])
    if basis['no_action_threshold']:
        lines.append(f'  {basis["no_action_threshold"]:,} of the reviews only because no action threshold is validated.')
    if basis['no_score']:
        lines.append(f'  {basis["no_score"]:,} of the reviews only because the event has no score.')
    return lines


def alert_text(alerts, days):
    lines = table(['Rule alerts', 'events', 'sessions'],
                  [*([NAMES[name], counts['events'], counts['sessions']] for name, counts in alerts['rules'].items()),
                   ['any rule', alerts['events'], alerts['sessions']]])
    if days >= 1:
        lines.append(f'  {alerts["sessions"]/days:,.1f} sessions a day with a rule alert.')
    return lines


def label_text(labels):
    suspicious, normal, unlabelled = (labels['sessions'][name] for name in (*LABELS, 'unlabelled'))
    lines = ['', 'Labels', f'  {plural(labels["labelled_events"], "event")} with a label, in {suspicious:,} suspicious '
             f'and {plural(normal, "normal session")}.']
    if unlabelled:
        lines.append(f'  {plural(unlabelled, "session")} without a label.')
    if labels['without_event']:
        lines.append(f'  {plural(labels["without_event"], "label")} without a replayed event.')
    lines += refusal_text('Refused label lines', labels)
    if not labels['labelled_events']:
        return lines
    rows = []
    for name, found in labels['decisions'].items():
        (_, flagged), (_, caught) = found['confusion_matrix']
        rows.append([NAMES[name], f'{caught:,} of {suspicious:,}', percent(caught, suspicious),
                     f'{flagged:,} of {normal:,}', percent(flagged, normal)])
    lines += table(['Flagged sessions', 'suspicious', '', 'normal', ''], rows)
    for label, key in (('suspicious', 'recall_wilson95'), ('normal', 'fpr_wilson95')):
        if interval := labels['decisions']['rule_alert'][key]:
            lines.append(f'  95% interval of the rule alerts for {label} sessions: '
                         f'{percent(interval[0])} to {percent(interval[1])}.')
    if any(entry['scenario'] for entry in labels['scenarios']):
        lines += table(['Rule alerts by scenario', 'label', 'sessions', 'flagged', ''],
                       [[entry['scenario'] or 'no scenario', entry['label'], entry['sessions'], entry['rule_alert'],
                         percent(entry['rule_alert'], entry['sessions'])] for entry in labels['scenarios']])
    if normal:
        lines += table(['False alarms by context', 'normal sessions', 'flagged', ''],
                       [[NAMES[name], counts['normal']['sessions'], counts['normal']['rule_alert'],
                         percent(counts['normal']['rule_alert'], counts['normal']['sessions'])]
                        for name, counts in labels['context_groups'].items()])
    if suspicious and normal:
        lines += threshold_text(labels)
    return lines


def threshold_text(labels):
    suspicious, normal = (sum(labels['highest_scores'][label]) for label in LABELS)
    lines = ['', 'Score thresholds', f'  From {suspicious:,} suspicious and {plural(normal, "normal session")} with a '
             'score for every event.']
    for action, target in labels['score_targets'].items():
        found = target['selected']
        result = (f'a score of {found["score_threshold"]} or more catches {percent(found["recall"])} and flags '
                  f'{percent(found["false_positive_rate"])}.' if found else 'none, or too few labels to tell.')
        lines.append(f'  {NAMES[action]}, to catch at least {target["min_recall"]:.0%} and flag at most '
                     f'{target["max_fpr"]:.0%}: {result}')
    if any(target['selected'] for target in labels['score_targets'].values()):
        lines.append('  Confirm a threshold on other events before you use it.')
    return lines


def text_report(report):
    replayed = report['replayed']
    lines = [f'Kör replay of {plural(replayed["events"], "event")} in {plural(replayed["sessions"], "session")}. '
             'Shadow mode, nothing was enforced.', *input_text(report['input'], replayed, report['live_limits'])]
    if replayed['events']:
        lines += score_text(report['scores'], replayed['events'])+recommendation_text(report['recommendations'])
        lines += alert_text(report['rule_alerts'], replayed['days'])
        lines += table(['Context', 'events', 'rule alerts', 'no score'],
                       [[NAMES[name], *counts.values()] for name, counts in report['context_groups'].items()])
    if report['labels']:
        lines += label_text(report['labels'])
    lines += ['', f'Model {report["model_version"]}, policy {report["policy_version"]}, '
              f'rules {report["sequence_policy_version"]}.']
    return '\n'.join(lines)
