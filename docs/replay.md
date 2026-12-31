# Replay recorded sign-in events

`python3 -m src.runtime.replay` runs a recording of sign-in events through the engine of the live [shadow stream](runtime_integration.md), offline. It reports how many events Kör would have flagged, by which rule and in which context. With review labels it also reports the attacks that Kör missed and its false alarms.

Use it before you connect a live stream, to see how much review work Kör would cause. Use it before you rely on a decision, to check that decision on events whose outcome you know. The replay needs only Python 3.10 or later, opens no connection, enforces nothing, and changes no model, policy or threshold.

## Try the example

The example is an invented morning at an invented company, with 158 events and their labels. [`scripts/make_replay_example.py`](../scripts/make_replay_example.py) writes it. Its numbers show what a report looks like and say nothing about real sign-ins.

```bash
python3 -m src.runtime.replay docs/examples/replay-events.jsonl --labels docs/examples/replay-labels.jsonl
```

```text
Kör replay of 158 events in 74 sessions. Shadow mode, nothing was enforced.

Input
  158 lines, 0 refused.
  From 2026-11-30 08:00:33 to 2026-11-30 09:30:01 UTC.
  Logins: 56 successful and 62 failed. MFA checks: 36 successful and 4 failed.
  The live stream would have held at most 25 events at once. It has room for 4,000.

Scores
  152 of 158 events with a score, 96.2%.
  2 without one in the first two minutes, the startup window.
  4 without one because context is missing.
  Missing most often: failed_ratio_24h 4, hour_deviation 4, typical_weekday 4.

Recommendations  events  sessions
  human review      158        74
  MFA                 0         0
  monitor             0         0
  131 of the reviews only because no action threshold is validated.
  6 of the reviews only because the event has no score.

Rule alerts                         events  sessions
  repeated failures on one account      10         3
  failures from several sources          4         2
  one source against many accounts       5         5
  repeated MFA failures                  2         1
  success after failures                 2         1
  weak password after failures           1         1
  any rule                              23        12

Context               events  rule alerts  no score
  VPN                     12            0         0
  new device              52           19         0
  unfamiliar network      50           19         0
  fast travel             35           16         0
  unusual hour            41           18         0
  missing context          4            0         4

Labels
  158 events with a label, in 21 suspicious and 53 normal sessions.

Flagged sessions       suspicious            normal
  rule alert             10 of 21   47.6%   2 of 53    3.8%
  MFA or human review    21 of 21  100.0%  53 of 53  100.0%
  human review           21 of 21  100.0%  53 of 53  100.0%
  95% interval of the rule alerts for suspicious sessions: 28.3% to 67.6%.
  95% interval of the rule alerts for normal sessions: 1.0% to 12.8%.

Rule alerts by scenario       label  sessions  flagged
  brute_force            suspicious         1        1  100.0%
  distributed_guessing   suspicious         4        2   50.0%
  guessed_password       suspicious         1        1  100.0%
  mfa_guessing           suspicious         1        1  100.0%
  password_spraying      suspicious        12        5   41.7%
  stolen_password        suspicious         2        0    0.0%
  forgotten_password         normal         2        1   50.0%
  new_colleague              normal         4        0    0.0%
  new_device                 normal         4        0    0.0%
  old_password_on_phone      normal         1        1  100.0%
  travel                     normal         3        0    0.0%
  typo                       normal         5        0    0.0%
  usual                      normal        28        0    0.0%
  vpn                        normal         6        0    0.0%

False alarms by context  normal sessions  flagged
  VPN                                  6        0    0.0%
  new device                           4        0    0.0%
  unfamiliar network                   3        0    0.0%
  fast travel                          0        0
  unusual hour                         1        1  100.0%
  missing context                      4        0    0.0%

Score thresholds
  From 21 suspicious and 48 normal sessions with a score for every event.
  MFA, to catch at least 50% and flag at most 5%: none, or too few labels to tell.
  human review, to catch at least 25% and flag at most 1%: none, or too few labels to tell.

Model els-lr-41383a34524c-s42, policy els-reliability-v1-validation-only, rules els-contextual-shadow-v2.
```

The rules flagged 10 of the 21 suspicious sessions and 2 of the 53 normal ones. They missed both stolen passwords, because each was used without a failed attempt before it. Password spraying is flagged from the eighth account on, so the first seven of its sessions count as missed. The false alarms are a person who forgot a password during an early start and a phone that kept trying an old one. Every event is recommended for human review, because the shipped policy has [no validated action threshold](reliability_results.md).

## Record your events

The events file holds one event on each line, in the JSON of the [event contract](event_contract.md) that the adapter sends. Kör never writes such a recording itself, so keep a copy where your producer makes the events. If it prints them for the [stream mode](live_stream.md) of the adapter, `tee` can keep them:

```bash
your-event-producer | tee -a events.jsonl | python3 -m src.runtime.adapter --stream
```

Without a live stream, write them to the file only.

The report shows what the live stream would have done only if the recording:

- **is complete.** It holds every login and MFA event of one customer, successful ones too. The rules count failures and compare them with successes, so a missing event changes their result.
- **holds the context of that moment.** A device that is known today may have been new when the event happened. Missing history stays `null`. `attempts_2m` and `distinct_accounts_2m` can always be `null`, because the engine counts them itself.
- **has the time at which each event happened.** The replay uses this time as the clock and sorts events that are out of order. The live stream refuses late events, which is why the [stream mode](live_stream.md) of the adapter puts them in order first. The report says how many there were and how late they came.

The recording is your own file, and Kör's five-minute retention does not apply to it. Keep it in your environment, limit who can read it, and delete it when you no longer need it.

## Add review labels

The labels file holds one review on each line, the record that the live review route takes, with an optional `scenario`:

```json
{"event_id": "1898a724-9a42-49bb-9a08-00d0ffd2db05", "label": "normal", "scenario": "usual"}
```

- `label` is `normal` or `suspicious`. It has to come from an independent review, such as a closed incident. A successful login, a completed MFA check or a recommendation of Kör is not a label.
- `scenario` names the kind of attack or of normal behavior, with 1 to 40 lowercase letters, digits, hyphens or underscores and at most 50 different names. The report counts each one by itself, because a kind of attack that is always missed can hide behind a good total.
- A later label for an event replaces an earlier one.

Events without a label are replayed too, since the rules need them. The report counts labels by session, which is a session token of one account. One suspicious event makes a session suspicious, and one flagged event makes it flagged. A session counts under the first scenario of its suspicious events, or of its normal events when none is suspicious.

## Read the report

| Part | What it shows |
|---|---|
| Input | Refused lines with the reason and the first line number, events out of order, and whether the live stream could have taken the events: it holds at most 4,000 events of the last five minutes and takes 100 requests at once, then 10 a second. |
| Scores | How many events have a score, and why others have none. An MFA check has none if its account or its source had no login in the two minutes before it, because the model needs both counts. |
| Recommendations | The recommended action for each event, and the strictest one of each session. The lines below say how many reviews have no other reason than a missing threshold or a missing score. |
| Rule alerts | What the [sequence rules](event_contract.md#numeric-risk-contextual-policy-and-verification) flagged. While no action threshold is validated, every event is recommended for review, and only these alerts tell events apart. A recording of at least a day also shows the flagged sessions a day. |
| Context | Events with an unusual context. An event can be in several rows. Fast travel means at least 900 km/h, and an unusual hour is at least 4 hours from the usual ones. |
| Flagged sessions | How many suspicious and normal sessions each decision flagged. A suspicious session that is not flagged was missed, and a flagged normal session is a false alarm. |
| False alarms by context | The normal sessions in each context, and how many of them a rule flagged. |
| Score thresholds | The score that would meet the [targets of the release policy](reliability_results.md) on these sessions, for MFA and for human review. |

A threshold is shown only if the whole 95% interval of both rates meets the target, as in the [tuning studies](model_tuning.md). A few labels are never enough: even without a single false alarm it takes 73 normal sessions to show a rate of at most 5%, and 381 to show at most 1%. A threshold fits the recording it was chosen on. Confirm it on events from another period before you use it. The replay does not change Kör's policy, whose thresholds stay empty.

## Options and exit codes

| Option | Effect |
|---|---|
| `--labels FILE` | Read review labels. |
| `--decisions FILE` | Write a JSON line for every event to a new file, which on Linux and macOS only you can read. It has the line number with the label, the scenario and the `result` that the [live route](event_contract.md#result-shape) would have returned, or with the reason why the line was refused. Invalid lines come first, and the others follow in the order of their times. The file is complete when the exit code is 0 or 3. Compare two of these files to see which events an update of Kör changes. They hold event IDs, so treat them like the recording. |
| `--json` | Print the report as JSON (`els-replay-report-v1`). It also has the confusion matrices, the 95% intervals, the counts of all three decisions for each scenario and context, and the number of sessions with each highest score, so that you can try other targets. |

Use `-` instead of a file name to read standard input, for example from `gzip -dc events.jsonl.gz`. A recording that comes through a pipe is held in memory as a whole.

The report holds no event, account, session or source identifier. It does show the times of the first and last event and your scenario names.

| Exit code | Meaning |
|---|---|
| 0 | Every line was accepted. |
| 1 | The replay failed, for example because a file cannot be read or written, the input holds no events, or a model file is missing or corrupted. |
| 2 | The command line is wrong. |
| 3 | The replay finished, but refused at least one line of the events or labels. The report has the reasons. |
| 130 | Ctrl+C stopped the replay. |

## What a replay cannot show

- **Delays and refused requests.** The replay takes every event at the moment it happened. Live requests arrive a little later, and one over the request limit is refused and has to be sent again, as the [stream mode](live_stream.md) does. The report counts the events over that limit, and replays them anyway.
- **The first two minutes.** As after every live start, they have no scores and no alert for spraying.
- **Independent samples.** The 95% intervals treat every session as independent. The sessions of one attack are not, so the real uncertainty is larger.
- **Other customers and other periods.** The numbers hold for this recording, and for the model, policy and rules in the last line of the report.

The engine compares an event with the retained events of its account and session, and with those of its source from the last two minutes. A replay therefore takes longer when many events share one account or one source, such as the network of an office. In a local run on 29 December 2026 with Python 3.13 on x86-64 Linux, 100,000 events over 23 days took 34 seconds and 48 MB of memory. 8,000 events within ten minutes took 4 seconds when 30 percent of the sign-ins came from one source, and 18 seconds when all of them did.
