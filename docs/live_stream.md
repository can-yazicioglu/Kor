# Stream sign-in events as they happen

`python3 -m src.runtime.adapter --stream` sends sign-in events to the live [shadow stream](runtime_integration.md) while they happen. It reads one event from each line of its standard input and prints a result, or the reason of a refusal, for every line.

The rules of the live stream count what happened in the two minutes before an event, so the server takes events only in the order of their times. The log of an identity provider can have another order. A program that polls [Okta's System Log](https://developer.okta.com/docs/reference/system-log-query), for example, gets the events in the order in which they were stored. The adapter therefore holds every event for five seconds and then sends it in its place. When the server is busy or restarts, the adapter waits and tries again.

The adapter needs only Python 3.10 or later and connects only to the server on the same computer. It enforces nothing and writes no file.

## Try the example

```bash
export SENTINEL_INGEST_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
python3 app/serve.py --port 8001 --disable-demo &
python3 scripts/live_example.py | python3 -m src.runtime.adapter --stream
```

[`scripts/live_example.py`](../scripts/live_example.py) prints 24 invented sign-in events in less than a minute. Seven people sign in, while somebody guesses the password of one of them. Each line comes up to four seconds after its event, so some come after later ones.

The server gives no scores in its first two minutes. Run the example again after that, here with [jq](https://jqlang.org) to see only the lines that need a look:

```bash
python3 scripts/live_example.py | python3 -m src.runtime.adapter --stream |
  jq -c 'select(.result.signals.sequence_action_floor != "monitor") | [.line, .refused // .result.reasons[-1], .result.score]'
```

```text
[20,"Repeated account failures in two minutes require review.",70]
[22,"Repeated account failures in two minutes require review.",75]
[23,"Repeated account failures in two minutes require review.",79]
Kör took 24 events and refused 0 lines.
```

These are the eighth, ninth and tenth guess. With `--hold 0`, the adapter sends each event as soon as its line arrives, and the server refuses those that come after a later one:

```text
Kör took 20 events and refused 4 lines.

Refused lines                                                                      lines  first line
  Late events are rejected; ingestion timestamps must be nondecreasing.                3          10
  MFA evidence requires a prior successful login in the same account and session.      1          16

Late events came up to 4.0 seconds after they happened. --hold 4 waits for them.
```

`kill %1` stops the server.

## Connect your events

```bash
your-event-producer | tee -a events.jsonl | python3 -m src.runtime.adapter --stream >> results.jsonl
```

The producer is your own program. It gets the events from your identity provider, [validates them](runtime_integration.md#trust-boundary), replaces names and addresses by tokens and prints each event as one line of JSON, as in the [event contract](event_contract.md#exact-event-fields). `tee` keeps a recording for the [replay](replay.md). Leave it out if you do not want one. The producer has to:

- **print every line at once.** Many programs collect their output when it goes to a pipe. In Python, use `print(line, flush=True)`.
- **give the time at which the event happened**, and not the time at which the producer got it.
- **use the same `event_id` when it prints an event again**, for example a UUID made from the provider's own ID. Kör then refuses the repeated event and does not count it twice.
- **count late attempts in `attempts_1h`.** Kör refuses an event with a smaller number than the attempts that it has counted itself. This happens when a login was printed before the producer knew of an earlier one of the same account. With `null` the rules still work, but the event gets no score.

Run one stream for each server. A second one would make the events of the first one late. If your events are in several files, merge their lines first, for example with `tail -q -n 0 -F logins.jsonl mfa.jsonl`.

## Choose how long to hold

An event can arrive up to `--hold` seconds after it happened and still take its place. The default is 5. Every event is sent this late, so a longer hold also delays every result. A producer that asks its provider for new events every 30 seconds needs a `--hold` of at least 30, plus the delay of the provider. If events came too late, the summary at the end names the `--hold` that would have waited for them.

The longest hold is 120 seconds, because the server forgets every event five minutes after it happened. A new event is compared with those of the two minutes before it, and the server still has all of them only if it gets the new one within three minutes. Results of events that were more than three minutes late, for example after an outage, are marked with `taken_late`. If your provider delivers events minutes late, use the replay instead.

## Read the output

Every line of the input that is not blank gives one line of JSON, here shortened:

```json
{"line":7,"event_id":"1898a724-9a42-49bb-9a08-00d0ffd2db05","result":{"score":28,"action":"review"}}
{"line":9,"event_id":"5e2f0c1b-3c0e-4c58-9d0e-6f7a2b9d4e11","refused":"Late events are rejected; ingestion timestamps must be nondecreasing."}
```

| Field | Meaning |
|---|---|
| `line` | The number of the line in the input. It starts at 1 each time the stream is started. |
| `event_id` | The ID of the event in lower case, to find it in a recording. It is missing if the line holds no valid event. If the producer printed an event twice, two lines have its ID. One of them can have a result while the other is refused as a duplicate. |
| `result` | The [result](event_contract.md#result-shape) of the server. It is `null` if the server took the event but its answer was lost. |
| `taken_late` | `true` if the server took the event more than three minutes after it happened. The rules may then have missed something, and the result itself does not say so. |
| `refused` | Why the event was not taken, or that the server never answered and may have taken it. The reason never repeats a value of the line. |

Events come out in the order in which they were sent, so the lines are not in the order of the input. Messages for you go to standard error: one when the server is away, one when it is back, and at the end the number of events and of refused lines with their reasons.

## When the server is away

The adapter keeps the events in memory and tries again, at first after a tenth of a second and later every five seconds. Then the server gets them in their order, 100 at once and ten a second after that. If your provider has more than ten events a second for a long time, the stream falls behind until events are refused, because they are five minutes old.

- As long as the server was not restarted, an event that it gets within three minutes is still compared with all events of the two minutes before it. Only an MFA check that came more than two minutes after its login can be refused, because the server may have forgotten the login.
- A restarted server knows no earlier events. It gives no scores for two minutes, and it refuses an MFA check if the login came before the restart.
- An event that the server has not taken five minutes after it happened is refused, because the server would refuse it too.
- When an answer is lost, the adapter sends the event again. If the server already has it, the event counts as taken. If the server never answers, the event counts as refused, and the reason says that the server may have taken it.
- The adapter holds at most 4,000 events, as many as the server. Then it stops reading until there is room, and the producer has to wait.
- Held events are lost when the adapter is killed. Keep a recording if you need them.

## Stop the stream

The stream ends with its input. Ctrl+C and SIGTERM end it as well: the adapter sends the events that it holds, but no longer waits for the server, and prints the summary. After a signal or an error, lines that the adapter had not come to yet get no output line, and the server has not got their events. If the results cannot be written, the server still gets the held events, but there is no output line for them. A second Ctrl+C stops the stream at once. The summary then gives the number of events that were still held, and the server may have taken some of them.

| Option | Effect |
|---|---|
| `--hold SECONDS` | How long after it happened an event can arrive, from 0 to 120. |
| `--port PORT` | The port of the server, 8001 by default. |
| `--tls-ca FILE` | Connect with [TLS 1.3](crypto_inventory.md#local-tls-demonstration) and trust this certificate. |

| Exit code | Meaning |
|---|---|
| 0 | The server took every event. |
| 1 | The stream failed, for example because the key is missing or wrong, another program uses the port, or the output cannot be written. |
| 2 | The command line is wrong. |
| 3 | The stream ended, but at least one line was refused. |
| 130 | Ctrl+C stopped the stream. |
