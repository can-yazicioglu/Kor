"""Local adapter transport. Provider-specific verification must occur upstream.

Reads one allowlisted event or human-review record from stdin, or with --stream an
event from every line as they happen. Authenticates each request with an
environment-held secret and sends it only to loopback. Never accepts a provider
credential or raw password as an event field.
"""
import argparse
from contextlib import contextmanager
from functools import partial
import http.client
import json
import os
import re
import secrets
import signal
import ssl
import sys
import time
import uuid
from src.runtime.event_stream import (HOLD_SECONDS, MAX_HOLD_SECONDS, EventStream, Lines, NoAnswer, NotSent, StreamError,
                                      server_text)
from src.runtime.replay import print_now
from src.runtime.service import MAX_BODY, APIError, pad_event_time, sign_payload, strict_json
from src.runtime.risk import EventValidationError, validate_event

MAX_ANSWER = 256*1024
TIMEOUT = 5


class Refused(ValueError):
    """The server refused the request. The message is its reason."""


def validate_review(value):
    if set(value) != {'event_id', 'label'} or value['label'] not in ('normal', 'suspicious'):
        raise ValueError('Invalid review contract.')
    if not isinstance(value['event_id'], str) or not uuid.UUID(value['event_id']).int:
        raise ValueError('Invalid review identifier.')


def tls_context(ca):
    context = ssl.create_default_context(cafile=ca)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


def open_connection(port, tls=None):
    if tls:
        connection = http.client.HTTPSConnection('127.0.0.1', port, timeout=TIMEOUT, context=tls)
    else:
        connection = http.client.HTTPConnection('127.0.0.1', port, timeout=TIMEOUT)
    connection.connect()
    return connection


def header_number(response, name):
    value = str(response.getheader(name))
    return int(value) if re.fullmatch('[0-9]{1,9}', value) else 0


def signed_request(connection, secret, path, body):
    """Send a signed request on an open connection, and close it. Return the status and the JSON object of the answer,
    and the seconds of its Retry-After."""
    timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
    headers = {'Content-Type': 'application/json', 'X-Sentinel-Timestamp': timestamp, 'X-Sentinel-Nonce': nonce,
               'X-Sentinel-Signature': sign_payload(secret, timestamp, nonce, body, path=path)}
    try:
        try:
            connection.request('POST', path, body=body, headers=headers)
        except ConnectionError:
            pass  # A server whose workers are all busy answers and closes the connection before it reads the request.
        response = connection.getresponse()
        content = response.read(MAX_ANSWER+1)
    finally:
        connection.close()
    if len(content) > MAX_ANSWER:
        raise ValueError('The answer is too long.')
    missing = header_number(response, 'Content-Length')-len(content)
    if missing > 0:
        raise http.client.IncompleteRead(content, missing)
    if response.status == 200:
        return 200, strict_json(content), 0
    try:
        answer = strict_json(content)
    except APIError:
        answer = {}  # The answer of a server whose workers are all busy is empty.
    return response.status, answer, header_number(response, 'Retry-After')


# The stream mode

def write_line(line):
    try:
        print_now(json.dumps(line, allow_nan=False, separators=(',', ':')))
    except OSError as error:
        raise StreamError(f'Cannot write the results: {error}') from None


def tell(text):
    """Print a message for the person who runs the adapter. When that fails, the stream goes on."""
    try:
        if sys.stderr:
            print_now(text, sys.stderr)
    except OSError:
        pass


@contextmanager
def stop_signals(stream):
    """Let Ctrl+C and SIGTERM end the stream in order, and a second Ctrl+C at once. Yield the signals that came."""
    received, previous = [], {}

    def stop(number, _):
        if number == signal.SIGINT and number in received:
            raise KeyboardInterrupt
        received.append(number)
        stream.stop()

    for number in (signal.SIGINT, signal.SIGTERM):
        if signal.getsignal(number) != signal.SIG_IGN:  # as shells without job control set it for background commands
            previous[number] = signal.signal(number, stop)
    try:
        yield received
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


def cause(error):
    return getattr(error, 'strerror', None) or str(error) or type(error).__name__


def send_event(port, tls, secret, body):
    """Send an event for EventStream, which has to know if the server may have taken it."""
    try:
        connection = open_connection(port, tls)
    except OSError as error:
        if isinstance(error, ssl.SSLError) and not isinstance(error, (ssl.SSLEOFError, ssl.SSLSyscallError)):
            raise StreamError(f'No TLS connection to port {port}: {cause(error)}') from None
        raise NotSent(f'No connection to port {port}: {cause(error)}.') from None
    try:
        return signed_request(connection, secret, '/api/events', body)
    except (OSError, http.client.IncompleteRead) as error:
        # A server with TLS closes a connection without it.
        hint = ' If the server uses TLS, add --tls-ca.' if isinstance(error, http.client.RemoteDisconnected) and not tls else ''
        raise NoAnswer(f'No answer from port {port}: {cause(error)}.{hint}') from None
    except (ValueError, http.client.HTTPException):
        raise StreamError(f'The program on port {port} is not Kör. Check --port.') from None


def send_events(args, secret):
    """Send the events of standard input as they happen. Return the exit code."""
    if sys.stdin is None:
        raise StreamError('Standard input is closed.')
    try:
        tls = tls_context(args.tls_ca) if args.tls_ca else None
    except OSError as error:
        raise StreamError(f'Cannot read the certificate of --tls-ca: {cause(error)}') from None
    stream = EventStream(Lines(sys.stdin.buffer), partial(send_event, args.port, tls, secret), write_line, tell,
                         hold=args.hold)
    with stop_signals(stream) as received:
        try:
            stream.run()
        finally:
            tell(stream.summary())
    return 130 if signal.SIGINT in received else 3 if stream.refusals.reasons else 0


def hold_seconds(text):
    seconds = float(text)
    if not 0 <= seconds <= MAX_HOLD_SECONDS:
        raise argparse.ArgumentTypeError(f'must be from 0 to {MAX_HOLD_SECONDS}.')
    return seconds


def main():
    parser = argparse.ArgumentParser(
        prog='python3 -m src.runtime.adapter', description=__doc__,
        epilog='Exit codes: 0 when the server took everything, 1 when sending failed and 2 for a usage error. With '
               '--stream also 3 when some lines were refused and 130 after Ctrl+C.')
    parser.add_argument('--port', type=int, default=8001)
    parser.add_argument('--tls-ca', metavar='FILE', help='Trusted local CA/certificate file; require verified TLS 1.3, with no plaintext fallback')
    operation = parser.add_mutually_exclusive_group()
    operation.add_argument('--review', action='store_true', help='Send independently reviewed normal/suspicious label')
    operation.add_argument('--metrics', action='store_true', help='Read aggregate shadow metrics using the reviewer key')
    operation.add_argument('--stream', action='store_true',
                           help='Send an event from every line as it arrives, in the order of their times, and print a '
                                'result or the reason of a refusal for every line. Waits while the server is away')
    parser.add_argument('--hold', type=hold_seconds, metavar='SECONDS',
                        help='With --stream: how long after it happened an event can arrive and still take its place in '
                             f'the order, 0 to {MAX_HOLD_SECONDS}, {HOLD_SECONDS} by default. Every event is sent this late')
    args = parser.parse_args()
    if args.hold is None:
        args.hold = HOLD_SECONDS
    elif not args.stream:
        parser.error('--hold needs --stream.')
    key_name = 'SENTINEL_REVIEW_SECRET' if args.review or args.metrics else 'SENTINEL_INGEST_SECRET'
    secret = os.environ.get(key_name, '')
    if not 1 <= args.port <= 65535 or not re.fullmatch(r'[0-9a-fA-F]{64,128}',secret):
        tell(f'A valid port and {key_name} (64–128 hex characters) are required.')
        return 1
    if args.stream:
        try:
            return send_events(args, secret)
        except StreamError as error:
            tell(error)
            return 1
        except KeyboardInterrupt:
            tell('The stream was stopped at once.')
            return 130
    body = b'{}' if args.metrics else sys.stdin.buffer.read(MAX_BODY+1)
    if len(body)>MAX_BODY:
        parser.exit(1, 'Event exceeds the local request limit.\n')
    try:
        value = strict_json(body)
        if args.review:
            validate_review(value)
        elif not args.metrics:
            validate_event(pad_event_time(value))
        path = '/api/metrics' if args.metrics else '/api/review' if args.review else '/api/events'
        connection = open_connection(args.port, tls_context(args.tls_ca) if args.tls_ca else None)
        status, answer, _ = signed_request(connection, secret, path, body)
        if status != 200:
            raise Refused(server_text(answer, 'reason') or server_text(answer, 'error') or f'Status {status}.')
        # Local caller receives derived result only. No request or secret is echoed.
        print(json.dumps(answer,allow_nan=False))
    # validate_event() raises OverflowError for an integer too large for a float.
    except (ValueError, TypeError, KeyError, OverflowError, OSError, http.client.HTTPException) as error:
        message = 'Local shadow ingestion failed. Check readiness and the event contract.\n'
        if isinstance(error, (EventValidationError, Refused)):  # Fixed texts, which repeat no submitted data
            message += f'{error}\n'
        parser.exit(1, message)


if __name__ == '__main__':
    raise SystemExit(main())
