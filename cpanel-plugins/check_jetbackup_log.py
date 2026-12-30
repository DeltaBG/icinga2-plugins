#!/usr/bin/python3
"""Check account backup results exported by a JetBackup post-backup hook.

Reads a tab-separated log without API access or root privileges.
Record format: timestamp, result, job_id, job_name, status, start, end, log_id.
The hook must export account jobs only; this format contains no job type.
"""

import argparse
import math
import sys
import time
from collections import Counter, namedtuple


Run = namedtuple("Run", "stamp name status incomplete_line")


def format_time(stamp):
    return time.strftime('%d.%m.%y %H:%Mh', time.localtime(stamp))


def check(args):
    """Evaluate the latest N account runs across all jobs."""
    records = {}
    ordering = {}
    last_seen = 0
    now = int(time.time())
    # Validate all retained records before evaluating job states.
    with open(args.log, 'rb') as stream:
        for number, raw in enumerate(stream, 1):
            location = '{} line {}'.format(args.log, number)
            try:
                line = raw.decode('utf-8')
            except UnicodeDecodeError as error:
                raise ValueError('{}: invalid UTF-8 at byte {}'.format(location, error.start + 1))
            if not line.strip():
                continue
            fields = line.rstrip('\r\n').split('\t')
            if len(fields) != 8:
                raise ValueError('{}: expected 8 tab-separated fields, found {}'.format(location, len(fields)))
            stamp, result, job_id, name, status, start, end, log_id = fields
            context = '{} (job {!r}, status {!r})'.format(location, name[:64], status[:16])

            def integer(field, value):
                try:
                    return int(value)
                except ValueError:
                    raise ValueError('{}: invalid {} {!r}'.format(context, field, value[:32]))

            stamp = integer('timestamp', stamp)
            status = integer('status', status)
            start = integer('start', start)
            end = integer('end', end)
            expected = {100: 'OK', 101: 'WARNING', 102: 'CRITICAL',
                        103: 'CRITICAL', 104: 'CRITICAL'}.get(status)
            issues = []
            if not job_id:
                issues.append('missing job ID')
            if not name:
                issues.append('missing job name')
            if expected is None:
                issues.append('unknown JetBackup status')
            elif result != expected:
                issues.append('result {!r}, expected {}'.format(result[:24], expected))
            # Keep the source line for incomplete events, even with no log ID.
            incomplete = status == 104 and start == end == 0 and not log_id
            if incomplete:
                if not 0 <= stamp <= now + 300:
                    issues.append('invalid observation timestamp {}'.format(stamp))
                log_id = ('missing', number)
            else:
                if not log_id:
                    issues.append('missing log ID')
                if stamp != end:
                    issues.append('timestamp {} differs from end {}'.format(stamp, end))
                if not 0 < start <= end:
                    issues.append('invalid times start={} end={}'.format(start, end))
                if end > now + 300:
                    issues.append('end {} is over 5 minutes in the future'.format(end))
            if issues:
                raise ValueError('{}: {}'.format(context, ', '.join(issues)))
            record = Run(stamp, name, status, number if incomplete else None)
            key = (job_id, log_id)
            if key in records:
                if records[key] != record:
                    raise ValueError('{}: log ID {!r} conflicts with line {}'.format(
                        context, log_id[:64], ordering[key][1]))
                continue
            # Preserve append order for legacy 104 rows with no timestamp.
            last_seen = max(last_seen, stamp)
            records[key] = record
            ordering[key] = (stamp or last_seen, number)
    if not records:
        return 0, 'No backup runs recorded in log({}), make sure JetBackup hook and backups are configured. If this is a new host, wait for the first backup to complete and the hook to export results.'.format(args.log)

    keys = sorted(records, key=ordering.get, reverse=True)[:args.count]
    runs = [records[key] for key in keys]
    counts = Counter(run.status for run in runs)
    collecting = len(runs) < args.count
    level = 0
    if not collecting and not counts[100]:
        if not counts[101]:
            level = 2
        else:
            level = 1

    # A partial result proves activity, but is never a full success.
    history = records.values()
    latest = max((r.stamp for r in history if r.status in (100, 101)), default=0)
    success = max((r.stamp for r in history if r.status == 100), default=0)
    finished = max((r.stamp for r in history if r.status != 104), default=0)
    # Allow new jobs without a usable result to collect history for at most max-age.
    baseline = latest or min((r.stamp for r in history if r.stamp), default=0)
    stale = baseline and now - baseline > args.max_age * 86400
    if stale:
        level = 2

    title = ('Collecting backup history ({}/{} runs recorded)'.format(len(runs), args.count)
             if collecting else 'Last {} {}'.format(len(runs), 'backup' if len(runs) == 1 else 'backups'))
    summary = '{}: {} successful, {} partial, {} failed'.format(
        title, counts[100], counts[101], counts[102] + counts[103] + counts[104])
    if stale:
        summary = 'No successful or partial backup in {:g} days. {}'.format(args.max_age, summary)
    lines = [summary]
    labels = ('successful', 'partial', 'failed', 'aborted', 'never finished')
    for name in sorted({run.name for run in runs}, key=str.casefold):
        totals = Counter(run.status for run in runs if run.name == name)
        outcomes = ['{} {}'.format(totals[code], label)
                    for code, label in enumerate(labels, 100) if totals[code]]
        lines.append('{}: {}'.format(name, ', '.join(outcomes)))
    missing = [r for r in runs if r.incomplete_line]
    if missing:
        note = 'Status 104 missing start, end and log ID in {} at line(s) {}'.format(
            args.log, ', '.join(str(r.incomplete_line) for r in missing))
        if missing[0].stamp:
            note += ', hook observed ' + format_time(missing[0].stamp)
        lines.append(note)
    lines.append('Last finished backup: ' + (format_time(finished) if finished else 'None recorded'))
    lines.append('Last fully successful backup: ' + (format_time(success) if success else 'None recorded'))
    if args.ignore_warnings and level == 1:
        level = 0
        lines.append('Warnings ignored')
    return level, '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Read JetBackup monitoring hook results without privileges.')
    parser.add_argument('-l', '--log', default='/var/log/jetbackup-monitor/results.log')
    parser.add_argument('-n', '--count', type=int, default=3, help='Latest N runs across all account jobs (default: 3)')
    parser.add_argument('-i', '--ignore-warnings', action='store_true', help='Report WARNING as OK, preserving CRITICAL and UNKNOWN')
    parser.add_argument('--max-age', type=float, default=3, help='Maximum days since any account job succeeded or partially completed (default: 3)')
    # Argument errors must return UNKNOWN rather than argparse's CRITICAL code.
    try:
        args = parser.parse_args(argv)
    except SystemExit as error:
        if error.code == 0:
            return 0
        print('UNKNOWN - Invalid arguments; use --help for usage')
        return 3
    try:
        if not (args.count > 0 and math.isfinite(args.max_age) and args.max_age > 0):
            raise ValueError('require count > 0 and a positive finite max-age in days')
        level, message = check(args)
    except (OSError, ValueError, UnicodeError) as error:
        level, message = 3, str(error)
    # Preserve job boundaries without sending log text as performance data.
    message = '\n'.join(' '.join(line.split()) for line in message.replace('|', '/').split('\n'))
    print('{} - {}'.format(('OK', 'WARNING', 'CRITICAL', 'UNKNOWN')[level], message))
    return level


if __name__ == '__main__':
    sys.exit(main())
