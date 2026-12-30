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
from collections import defaultdict, namedtuple


Run = namedtuple("Run", "stamp name status incomplete_line")


def format_time(stamp):
    return time.strftime('%d.%m.%y %H:%Mh', time.localtime(stamp))


def check(args):
    """Evaluate recent runs per job and successful-backup age globally."""
    jobs = defaultdict(dict)
    last_seen = defaultdict(int)
    ordering = defaultdict(dict)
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
            if log_id in jobs[job_id]:
                if jobs[job_id][log_id] != record:
                    raise ValueError('{}: log ID {!r} conflicts with line {}'.format(
                        context, log_id[:64], ordering[job_id][log_id][1]))
                continue
            order = stamp or last_seen[job_id]
            last_seen[job_id] = max(last_seen[job_id], order)
            jobs[job_id][log_id] = record
            ordering[job_id][log_id] = (order, number)
    if not jobs:
        return 0, 'No backup runs recorded in log({}), make sure JetBackup hook and backups are configured. If this is a new host, wait for the first backup to complete and the hook to export results.'.format(args.log)

    level = 0
    details = []
    successful = []
    for job_id, executions in sorted(jobs.items()):
        ids = sorted(executions, key=ordering[job_id].get, reverse=True)
        runs = [executions[key] for key in ids[:args.count]]
        history = executions.values()
        weekly_runs = sum(not r.incomplete_line and now - 7 * 86400 <= r.stamp <= now for r in history)
        successful.extend(r.stamp for r in history if r.status == 100)
        statuses = [r.status for r in runs]
        completed, warned = statuses.count(100), statuses.count(101)
        failed, aborted, unfinished = (statuses.count(code) for code in (102, 103, 104))
        details.append('{}: {} successful, {} failed, {} aborted, {} never finished, '
                       '{} with warnings in last {} runs checked'.format(
                           runs[0].name, completed, failed, aborted, unfinished, warned, len(runs)))
        if len(runs) < args.count:
            details.append('collecting backup history ({}/{} runs recorded)'.format(len(runs), args.count))
        elif not completed:
            # With no successes, any failure takes precedence over warnings.
            if failed or aborted or unfinished:
                level = 2
            elif not args.ignore_warnings:
                level = max(level, 1)
        missing = [r for r in runs if r.incomplete_line]
        if missing:
            note = 'status 104 missing start, end and log ID in {} at line(s) {}'.format(
                args.log, ', '.join(str(r.incomplete_line) for r in missing))
            if missing[0].stamp:
                note += ', hook observed ' + format_time(missing[0].stamp)
            details.append(note)
        details.append('{} finished runs recorded in last 7 days'.format(weekly_runs))
        last_finished = max((r.stamp for r in history if not r.incomplete_line), default=0)
        if last_finished and (len(runs) < args.count or missing):
            details.append('last finished backup ' + format_time(last_finished))

    # One successful account job satisfies the global age requirement.
    # Ignoring warnings never makes a partial backup count as successful.
    if successful:
        latest_success = max(successful)
        age_seconds = max(0, now - latest_success)
        completed_at = format_time(latest_success)
        details.append('latest successful backup {}'.format(completed_at))
        if age_seconds > args.max_age * 86400:
            level = 2
            details.append('exceeds maximum age of {:g} days'.format(args.max_age))
    else:
        details.append('no successful account backup recorded')
    return level, '; '.join(details)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Read JetBackup monitoring hook results without privileges.')
    parser.add_argument('-l', '--log', default='/var/log/jetbackup-monitor/results.log')
    parser.add_argument('-n', '--count', type=int, default=3, help='Require N consecutive non-OK runs per job (default: 3)')
    parser.add_argument('-i', '--ignore-warnings', action='store_true', help='Suppress warnings only when every run is a warning')
    parser.add_argument('--max-age', type=float, default=3, help='Maximum days since any account job last succeeded (default: 3)')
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
    if args.ignore_warnings:
        message += '; warnings ignored'
    # Keep one output line and prevent embedded text becoming perfdata.
    message = ' '.join(message.replace('|', '/').split())
    print('{} - {}'.format(('OK', 'WARNING', 'CRITICAL', 'UNKNOWN')[level], message))
    return level


if __name__ == '__main__':
    sys.exit(main())
