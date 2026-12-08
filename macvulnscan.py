#!/usr/bin/env python3
"""MacVulCheck: vulnerability, virus and malware check for one Mac.

    python3 macvulnscan.py                 full check of this machine
    python3 macvulnscan.py --demo          sample run on bundled data, no network
    python3 macvulnscan.py --scan quick    also run a ClamAV scan of the usual hiding places

Reports go to the "reports" folder next to this file (for the packaged app:
~/Library/Application Support/MacVulCheck/reports).
"""
import argparse
import os
import plistlib
import platform
import subprocess
import sys
import time
from datetime import datetime

from mvs import __version__, fix_matrix, hardening, macutil, packages, plural, report
from mvs.cve_fetcher import DB_FILE, FIRST_YEAR, CveStore, FeedSync, MemoryStore, load_demo_cves
from mvs.inventory import DEMO_INVENTORY, InventoryCollector, load_snapshot, os_label, save_snapshot
from mvs.macutil import c
from mvs.malware_scan import MalwareScanner, autostart_text
from mvs.matcher import USER_PRODUCTS_FILE, Matcher, load_user_products, use_user_products
from mvs.virus_scan import VirusScanner

HERE = macutil.app_home()
PARTS = ('vulnerabilities', 'virus', 'malware', 'hardening')


class _Parser(argparse.ArgumentParser):
    # argparse exits 2 on a usage error, and 2 here means "something urgent".
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(1, '%s: error: %s\n' % (self.prog, message))


def parse_args(argv=None):
    p = _Parser(
        description='Vulnerability, virus and malware check for one Mac.',
        epilog='Exit code: 0 nothing urgent, 2 something urgent was found, 1 the run failed or the options were wrong.')
    src = p.add_argument_group('what to check')
    src.add_argument('--demo', action='store_true',
                     help='run on a bundled sample Mac and sample CVE data (no network, any OS)')
    src.add_argument('--inventory', metavar='FILE',
                     help='check a saved inventory snapshot instead of this machine')
    src.add_argument('--snapshot-out', metavar='FILE',
                     help='save this machine\'s inventory to FILE (for --inventory elsewhere)')
    src.add_argument('--packages', action='store_true',
                     help='also look up the Python and Node packages installed for the whole Mac on '
                          'osv.dev (sends their names and versions there)')
    src.add_argument('--skip', action='append', choices=PARTS, default=[],
                     help='leave a part out; can be given more than once')
    db = p.add_argument_group('CVE database')
    db.add_argument('--no-network', action='store_true',
                    help='do not download anything; use the CVE data already on disk, and do not '
                         'ask Apple for pending updates')
    db.add_argument('--refresh', action='store_true',
                    help='download and re-import every NVD feed, even if unchanged')
    db.add_argument('--since', type=int, default=FIRST_YEAR, metavar='YEAR',
                    help='download the yearly feeds from YEAR on (default %d: all of them); recent changes to older CVEs still arrive' % FIRST_YEAR)
    av = p.add_argument_group('scans')
    av.add_argument('--scan', choices=('quick', 'full', 'custom'),
                    help='run a ClamAV scan and wait for it (needs: brew install clamav)')
    av.add_argument('--scan-path', metavar='PATH', help='folder or file for --scan custom')
    av.add_argument('--scan-timeout', type=int, default=3600, metavar='SECONDS',
                    help='give up waiting for a scan after this long (default 3600)')
    av.add_argument('--vt-key', metavar='KEY', default=os.environ.get('VT_API_KEY', ''),
                    help='VirusTotal API key: look up the hashes of flagged files. Only hashes are '
                         'sent. Prefer setting VT_API_KEY: a key given here shows in ps and in '
                         'your shell history.')
    out = p.add_argument_group('output')
    out.add_argument('--out', metavar='DIR', default=os.path.join(HERE, 'reports'),
                     help='folder for the reports (default: reports)')
    out.add_argument('--data-dir', metavar='DIR', default=os.path.join(HERE, 'data'),
                     help='folder for the CVE database and IOC list (default: data)')
    out.add_argument('--open', action='store_true', help='open the HTML report when done')
    out.add_argument('--schedule-plist', metavar='FILE',
                     help='write a launchd job file that runs this check (with the same --out, '
                          '--data-dir, --skip and --packages) every Monday at 09:00, then stop. Nothing is '
                          'installed: the output says how to load it.')
    out.add_argument('-v', '--verbose', action='store_true', help='show progress details')
    out.add_argument('--version', action='version', version='MacVulCheck ' + __version__)
    args = p.parse_args(argv)
    if args.scan_path and not args.scan:  # a path alone can only mean a scan of that path
        args.scan = 'custom'
    if args.scan_path and args.scan == 'custom' and not os.path.exists(args.scan_path):
        p.error('--scan-path %s does not exist' % args.scan_path)
    if set(args.skip or []) >= set(PARTS):
        p.error('every part is skipped, so there is nothing to check')
    if args.scan == 'custom' and not args.scan_path:
        p.error('--scan custom needs --scan-path')
    if args.demo and args.inventory:
        p.error('--demo and --inventory cannot be combined')
    if (args.demo or args.inventory) and args.packages:
        p.error('--packages reads this Mac, so it cannot be combined with --demo or --inventory')
    if (args.demo or args.inventory) and 'vulnerabilities' in (args.skip or []):
        p.error('--demo and --inventory check software only, so --skip vulnerabilities leaves nothing')
    return args


SCHEDULE_LABEL = 'local.macvulcheck.weekly'


def schedule_job(args):
    """The launchd job for --schedule-plist, as a dict for plistlib."""
    out, data = os.path.abspath(args.out), os.path.abspath(args.data_dir)
    command = [sys.executable, os.path.abspath(__file__), '--out', out, '--data-dir', data]
    for part in args.skip or []:
        command += ['--skip', part]
    if args.packages:
        command.append('--packages')
    log = os.path.join(out, 'scheduled-check.log')
    return {'Label': SCHEDULE_LABEL, 'ProgramArguments': command,
            'StartCalendarInterval': {'Weekday': 1, 'Hour': 9, 'Minute': 0},
            # launchd runs a missed time when the Mac wakes, so a Mac asleep at 09:00 still checks.
            'StandardOutPath': log, 'StandardErrorPath': log, 'ProcessType': 'Background'}


def write_schedule(args):
    path = os.path.abspath(args.schedule_plist)
    with macutil.new_file(path, binary=True) as f:
        plistlib.dump(schedule_job(args), f)
    say('Wrote %s' % path)
    say('It runs the check every Monday at 09:00 and writes reports to %s.' % os.path.abspath(args.out))
    say('To turn it on:')
    say('  cp %s ~/Library/LaunchAgents/%s.plist' % (fix_matrix.sh_quote(path), SCHEDULE_LABEL))
    say('  launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/%s.plist' % SCHEDULE_LABEL)
    say('To turn it off:')
    say('  launchctl bootout gui/$(id -u)/%s' % SCHEDULE_LABEL)
    say('  rm ~/Library/LaunchAgents/%s.plist' % SCHEDULE_LABEL)


def say(text=''):
    print(text, flush=True)


def head(text):
    say()
    say(c(text, 'bold'))


def sev_color(severity):
    return {'Critical': 'red', 'High': 'red', 'Medium': 'yellow', 'Low': 'green'}.get(severity, 'gray')


# -------------------------------------------------------------------- parts --
# NVD publishes about a hundred CVEs a day; after two weeks the gap is worth a warning.
STALE_DAYS = 14


def stale_note(last_sync, now):
    """A note when the CVE data on disk is older than STALE_DAYS, else ''."""
    days = int((now - last_sync) // 86400) if last_sync else 0
    if days <= STALE_DAYS:
        return ''
    return ('The CVE data is %d days old (last updated %s), so CVEs published since then are not '
            'checked. To update it, tick "Download updates first" in the window, or leave out '
            '--no-network on the command line.'
            % (days, datetime.fromtimestamp(last_sync).strftime('%Y-%m-%d')))


def open_store(args, notes):
    """Return (store, database info) or (None, info) when there is no CVE data."""
    if args.demo:
        return MemoryStore(load_demo_cves()), {'records': 0, 'last_sync': 'bundled sample'}
    store = CveStore(os.path.join(args.data_dir, DB_FILE))
    if not args.no_network:
        if store.is_empty():
            say('  first run: downloading the NVD feeds (about 250 MB, a few minutes)')
        try:
            summary = FeedSync(store, os.path.join(args.data_dir, 'feeds'), log=say).sync(
                since_year=args.since, force=args.refresh)
            if summary.get('skipped'):
                say('  CVE data is current (%s)' % summary['skipped'])
            else:
                say('  CVE data updated: %d new, %d changed, %d removed'
                    % (summary['new'], summary['changed'], summary['removed']))
        except Exception as e:  # network, disk or feed format: keep going on old data
            store.rollback()
            notes.append('CVE data could not be updated (%s). The report uses the data from '
                         'the last successful update.' % e)
            say(c('  update failed: %s' % e, 'yellow'))
    last = store.last_sync()
    info = {'records': store.count(),
            'last_sync': datetime.fromtimestamp(last).strftime('%Y-%m-%d %H:%M') if last else ''}
    stale = stale_note(last, time.time()) if info['records'] else ''
    if stale:
        notes.append(stale)
    if not info['records']:
        notes.append('No CVE data on disk, so software versions were not checked. '
                     'Run once without --no-network.')
        store.close()
        return None, info
    return store, info


def run_vulnerabilities(args, inventory, notes):
    head('Vulnerabilities')
    store, db = open_store(args, notes)
    if store is None:
        say(c('  skipped: no CVE data', 'yellow'))
        return None, db
    if args.demo:
        db['records'] = store.count()
    # The demo stays the same everywhere; real checks add entries approved in the window.
    used = use_user_products([] if args.demo else
                             load_user_products(os.path.join(args.data_dir, USER_PRODUCTS_FILE)))
    if used:
        say('  using %s you approved (%s)' % (plural(used, 'product mapping'), USER_PRODUCTS_FILE))
    matched = Matcher(store).run(inventory)
    store.close()
    real = [f for f in matched['findings'] if f['confidence'] != 'name']
    named = [f for f in matched['findings'] if f['confidence'] == 'name']
    vuln = {'findings': fix_matrix.build_matrix(real),
            'name_matches': fix_matrix.build_matrix(named),
            'plan': fix_matrix.build_plan(matched['findings']),
            'coverage': matched['coverage'], 'superseded': matched['superseded'],
            'unversioned': matched['unversioned'], 'other_os': matched['other_os']}
    counts = report.count_by_severity(real)
    kev = sum(1 for f in real if f['kev'])
    checked = sum(1 for r in matched['coverage'] if r['status'] in ('checked', 'name-matched'))
    say('  %s compared against %s CVE records' % (plural(checked, 'product'), '{:,}'.format(db['records'])))
    say('  %s open CVEs: %s critical, %s high, %d medium, %d low%s' % (
        c(len(real), 'bold'), c(counts['Critical'], 'red'), c(counts['High'], 'red'),
        counts['Medium'], counts['Low'],
        c(', %d exploited in real attacks' % kev, 'red') if kev else ''))
    for p in [p for p in vuln['plan'] if p['confidence'] != 'name'][:12]:
        say('    %s %-44s %8s  update to %s' % (
            c('%-8s' % p['worst_severity'], sev_color(p['worst_severity'])),
            ('%s %s' % (p['product'], p['installed_version']))[:44], plural(p['cve_count'], 'CVE'),
            p['target_version'] or 'the current release'))
    if named:
        say(c('  %s by name only: see the report' % plural(len(named), 'more possible match', 'more possible matches'), 'gray'))
    return vuln, db


def run_virus(args):
    head('Virus scan')
    result = VirusScanner(scan=args.scan or '', scan_path=args.scan_path or '',
                          scan_timeout=args.scan_timeout, log=say).run()
    xp = result['xprotect']
    if xp.get('available'):
        say('  XProtect: definitions %s%s, background scans %s; Gatekeeper %s' % (
            xp['version'], ' from ' + xp['updated'] if xp.get('updated') else '',
            {True: c('on', 'green'), False: c('off', 'red')}.get(xp.get('background_scans'), 'unknown'),
            {True: c('on', 'green'), False: c('off', 'red')}.get(result['gatekeeper'], 'unknown')))
    else:
        say(c('  XProtect status not available', 'yellow'))
    h = result['history']
    if h.get('available'):
        say('  XProtect Remediator: %s in the log, last %s' % (plural(h['scans'], 'scan result'), h['last_scan'] or '?'))
    if result.get('defender'):
        say('  Microsoft Defender: real-time protection %s' % (
            c('on', 'green') if result['defender']['realtime'] else c('off', 'red')))
    for scan in result['scans']:
        say('  %s %s scan: %s' % (scan['engine'], scan['type'], scan['message']))
    say('  %s on record, %s unresolved' % (
        plural(len(result['detections']), 'detection'), c(len(result['findings']), 'red' if result['findings'] else 'green')))
    for f in result['findings']:
        say('    %s %s' % (c('%-8s' % f['severity'], sev_color(f['severity'])), f['title']))
    return result


def run_malware(args):
    head('Malware scan')
    scanner = MalwareScanner(ioc_path=os.path.join(args.data_dir, 'iocs.json'), vt_key=args.vt_key,
                             log=say if args.verbose else None)
    result = scanner.run()
    real = [f for f in result['findings'] if f['severity'] != 'Info']
    s = result['stats']
    say('  checked %d processes, %s, %d files' % (s.get('processes', 0), autostart_text(s), s.get('files', 0)))
    say('  %s %s to review' % (c(len(real), 'red' if real else 'green'), 'lead' if len(real) == 1 else 'leads'))
    for f in real[:15]:
        say('    %s %s' % (c('%-8s' % f['severity'], sev_color(f['severity'])), f['title'][:110]))
    return result


def run_hardening(args, inventory, virus):
    head('Suggested system changes')
    if not args.no_network:
        say('  asking Software Update for pending updates')
    items = hardening.run(virus, inventory.get('os'), check_pending=not args.no_network)
    counts = hardening.summarize(items)
    say('  %s to fix, %s suggested, %d fine' % (
        c(counts['fail'], 'red' if counts['fail'] else 'green'), c(counts['warn'], 'yellow'),
        counts['pass']))
    for h in [h for h in items if h['status'] in ('fail', 'warn')][:15]:
        say('    %s %s (now: %s)' % (c('%-8s' % h['severity'], sev_color(h['severity'])
                                       if h['status'] == 'fail' else 'gray'), h['title'], h['current']))
    return items


def run_packages(args, notes):
    head('Python and Node packages')
    found = packages.collect()
    say('  %s installed for the whole Mac' % plural(len(found), 'package'))
    if args.no_network:
        notes.append('Python and Node packages were not looked up: the lookup needs osv.dev, '
                     'and this run was told not to use the network.')
        say(c('  not looked up (no network)', 'gray'))
        return None
    if not found:
        return {'checked': 0, 'findings': [], 'notes': []}
    say('  asking osv.dev')
    try:
        result = packages.check(found)
    except (OSError, ValueError, TypeError, AttributeError, KeyError) as e:
        # Runs after the other parts: a bad answer from osv.dev must not lose their report.
        notes.append('Python and Node packages could not be looked up on osv.dev (%s).' % e)
        say(c('  lookup failed: %s' % e, 'yellow'))
        return None
    say('  %s' % plural(len(result['findings']), 'advisory', 'advisories'))
    for g in packages.by_package(result['findings'])[:15]:
        say('    %s %s %s: %s%s' % (c('%-8s' % g['worst'], sev_color(g['worst'])), g['package'], g['version'],
                                   plural(g['advisories'], 'advisory', 'advisories'),
                                   ', update to %s or later' % g['update_to'] if g['update_to'] else ''))
    return result


def is_urgent(result):
    vuln = result.get('vulnerabilities') or {}
    if any(f.get('kev') or f.get('severity') == 'Critical' for f in vuln.get('findings') or []):
        return True
    if (result.get('virus') or {}).get('findings'):
        return True
    return any(f['severity'] in ('Critical', 'High')
               for f in (result.get('malware') or {}).get('findings') or [])


# --------------------------------------------------------------------- main --
def main(argv=None):
    args = parse_args(argv)
    macutil.enable_color()
    if args.schedule_plist:
        write_schedule(args)
        return 0
    outcome = execute(args)
    if outcome is None:
        return 1
    if args.open and macutil.is_mac():
        subprocess.run([macutil.tool('open'), outcome['paths']['html']])
    return outcome['code']


def execute(args):
    """One full run. Returns {'code', 'result', 'paths'}, or None when this
    machine cannot be checked. The desktop app calls this too."""
    started = time.time()
    notes = []
    # Refused here too, before the check, so a long root run is not lost at the end.
    macutil.refuse_user_links(args.out)
    live = not (args.demo or args.inventory)
    if live and not macutil.is_mac():
        say('This tool checks a Mac. On another system use --demo, or --inventory FILE '
            'with a snapshot made on a Mac.')
        return None

    say(c('MacVulCheck %s' % __version__, 'bold'))
    if args.demo:
        inventory, mode_note = DEMO_INVENTORY, 'Demo run on sample data, not this machine.'
    elif args.inventory:
        inventory = load_snapshot(args.inventory)
        mode_note = 'From the inventory snapshot %s. Host checks were not run.' % os.path.basename(args.inventory)
    else:
        say('Reading installed software')
        inventory, mode_note = InventoryCollector(log=say).collect(), ''
    if args.snapshot_out and live:
        save_snapshot(inventory, args.snapshot_out)
        say('Inventory saved to %s' % args.snapshot_out)
    say('%s, %d installed programs, %s on record' % (
        os_label(inventory['os']), len(inventory['software']),
        plural(len(inventory.get('updates') or []), 'macOS update')))
    if mode_note:
        say(c(mode_note, 'yellow'))

    result = {'meta': {'tool': 'MacVulCheck', 'version': __version__,
                       'generated': datetime.now().strftime('%Y-%m-%d %H:%M'),
                       'host': platform.node().split('.')[0] if live else ('sample Mac' if args.demo else 'snapshot'),
                       'os_label': os_label(inventory['os']), 'mode_note': mode_note,
                       'root': macutil.is_root() if live else False, 'notes': notes},
              'inventory': inventory, 'vulnerabilities': None, 'virus': None, 'malware': None,
              'hardening': None, 'packages': None}
    if 'vulnerabilities' not in args.skip:
        result['vulnerabilities'], result['meta']['database'] = run_vulnerabilities(args, inventory, notes)
    if live:
        if 'virus' not in args.skip:
            result['virus'] = run_virus(args)
        if 'malware' not in args.skip:
            result['malware'] = run_malware(args)
        if 'hardening' not in args.skip:
            virus = result['virus'] or VirusScanner().run()
            result['hardening'] = run_hardening(args, inventory, virus)
        if args.packages:
            result['packages'] = run_packages(args, notes)
    result['meta']['elapsed'] = int(time.time() - started)
    if all(result[k] is None for k in PARTS):
        # A report saying "nothing urgent" would read as a clean bill of health.
        raise RuntimeError('nothing could be checked' + (': ' + ' '.join(notes) if notes else ''))

    macutil.refuse_user_links(args.out)
    os.makedirs(args.out, exist_ok=True)
    result['meta']['since_last'] = report.compare_with_previous(args.out, result)
    stamp = report.unused_stamp(args.out, datetime.now().strftime('%Y%m%d-%H%M%S'))
    paths = {k: os.path.join(args.out, 'report-%s.%s' % (stamp, k)) for k in ('html', 'json', 'csv')}
    report.write_json(paths['json'], result)
    report.write_html(paths['html'], result)
    if result['meta']['since_last']:
        say('  %s' % report.since_last_text(result['meta']['since_last']))
    head('Reports')
    say('  %s' % paths['html'])
    say('  %s' % paths['json'])
    if result['vulnerabilities'] is not None:
        report.write_csv(paths['csv'], result)
        say('  %s' % paths['csv'])
    else:
        del paths['csv']
    if result['vulnerabilities'] is not None or result['hardening'] is not None:
        paths['sh'] = os.path.join(args.out, 'fix-plan-%s.sh' % stamp)
        vuln = result['vulnerabilities']
        fix_matrix.write_fix_script(paths['sh'], vuln['plan'] if vuln is not None else None,
                                    result['hardening'], result['meta']['generated'])
        say('  %s  (review it, then run it with bash to apply the updates)' % paths['sh'])
    for note in notes:
        say(c('  note: ' + note, 'gray'))
    return {'code': 2 if is_urgent(result) else 0, 'result': result, 'paths': paths}


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('\nStopped.')
        sys.exit(1)
    except (OSError, ValueError, RuntimeError) as err:
        print('Error: %s' % err, file=sys.stderr)
        sys.exit(1)
