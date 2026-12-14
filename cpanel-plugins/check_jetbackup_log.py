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
from collections import defaultdict


def check(args):
    """Evaluate recent runs per job and successful-backup age globally."""
    jobs = defaultdict(dict)
    now = int(time.time())
    # Validate all retained records before evaluating job states.
    with open(args.log, encoding='utf-8') as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            fields = line.rstrip('\n').split('\t')
            if len(fields) != 8:
                raise ValueError('invalid record at line {}'.format(number))
            stamp, result, job_id, name, status, start, end, log_id = fields
            stamp, status, start, end = map(int, (stamp, status, start, end))
            expected = {100: 'OK', 101: 'WARNING', 102: 'CRITICAL',
                        103: 'CRITICAL', 104: 'CRITICAL'}.get(status)
            if (not job_id or not name or not log_id or expected is None or result != expected or
                    stamp != end or not 0 < start <= end or end > now + 300):
                raise ValueError('invalid record at line {}'.format(number))
            # Count repeated exports of the same execution only once.
            record = (end, name, result, status)
            if log_id in jobs[job_id] and jobs[job_id][log_id] != record:
                raise ValueError('conflicting duplicate log ID {}'.format(log_id))
            jobs[job_id][log_id] = record
    if not jobs:
        return 0, 'No backup runs recorded in log(/var/log/jetbackup-monitor/results.log), make sure JetBackup hook and backups are configured. If this is a new host, wait for the first backup to complete and the hook to export results.'

    level = 0
    details = []
    successful = []
    for job_id, executions in sorted(jobs.items()):
        history = sorted(executions.values(), key=lambda item: item[0], reverse=True)
        runs = history[:args.count]
        # Report the rolling seven-day volume independently of the alert window.
        weekly_runs = sum(now - 7 * 86400 <= run[0] <= now for run in history)
        # Freshness considers all retained successes, outside the run window too.
        successful.extend(run[0] for run in history if run[2] == 'OK')
        # Preserve the specific JetBackup reason while sharing one Icinga state.
        completed = sum(run[3] == 100 for run in runs)
        failed = sum(run[3] == 102 for run in runs)
        aborted = sum(run[3] == 103 for run in runs)
        unfinished = sum(run[3] == 104 for run in runs)
        warned = sum(run[2] == 'WARNING' for run in runs)
        if failed or aborted or unfinished:
            level = 2
        elif warned and not args.ignore_warnings:
            level = max(level, 1)
        details.append('{}: {} successful, {} failed, {} aborted, {} never finished, {} with warnings in last {} finished runs checked; {} finished runs recorded in last 7 days'.format(
            history[0][1], completed, failed, aborted, unfinished, warned, len(runs), weekly_runs))

    # One successful account job satisfies the global age requirement.
    # Ignoring warnings never makes a partial backup count as successful.
    if successful:
        latest_success = max(successful)
        age_seconds = max(0, now - latest_success)
        completed_at = time.strftime('%d.%m.%y %H:%Mh', time.localtime(latest_success))
        details.append('latest successful backup {}'.format(completed_at))
        if age_seconds > args.max_age * 86400:
            level = 2
            details.append('exceeds maximum age of {:g} days'.format(args.max_age))
    else:
        level = 2
        details.append('no successful account backup recorded')
    return level, '; '.join(details)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Read JetBackup monitoring hook results without privileges.')
    parser.add_argument('-l', '--log', default='/var/log/jetbackup-monitor/results.log')
    parser.add_argument('-n', '--count', type=int, default=3, help='Finished runs per job (default: 3)')
    parser.add_argument('-i', '--ignore-warnings', action='store_true', help='Ignore warning results; failures and backup age still apply')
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
