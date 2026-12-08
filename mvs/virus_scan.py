"""Virus scanner: reports on the malware protection already on the Mac.

macOS carries its own: XProtect checks files against Apple's signatures when
they are opened, and XProtect Remediator scans the disk in the background and
removes what it knows. A script cannot do better than those signatures, so
this module reports their state and their scan results, and adds ClamAV (if
installed) for an on-demand scan of a folder. Microsoft Defender for Endpoint
is read too when it is installed.
"""
import json
import os
import re
import subprocess
import time
from datetime import datetime

from . import macutil, plural

XPROTECT_BUNDLE = '/Library/Apple/System/Library/CoreServices/XProtect.bundle'
XPROTECT_APP = '/Library/Apple/System/Library/CoreServices/XProtect.app'
LOG_PREDICATE = 'subsystem == "com.apple.XProtectFramework.PluginAPI" AND category == "XPEvent.structured"'
HISTORY_DAYS = 30

# Security products that announce themselves with an app or a command.
_PRODUCTS = (
    ('Microsoft Defender', ('/Applications/Microsoft Defender.app', '/usr/local/bin/mdatp')),
    ('Malwarebytes', ('/Applications/Malwarebytes.app',)),
    ('CrowdStrike Falcon', ('/Applications/Falcon.app',)),
    ('SentinelOne', ('/Applications/SentinelOne', '/Library/Sentinel')),
    ('Sophos', ('/Applications/Sophos', '/Applications/Sophos Home.app')),
    ('Bitdefender', ('/Applications/Bitdefender', '/Applications/Antivirus for Mac.app')),
    ('Norton', ('/Applications/Norton 360.app', '/Applications/Norton Security.app')),
    ('Avast', ('/Applications/Avast.app',)),
    ('AVG', ('/Applications/AVG AntiVirus.app',)),
    ('ESET', ('/Applications/ESET Endpoint Security.app', '/Applications/ESET Cyber Security.app')),
    ('Intego VirusBarrier', ('/Applications/VirusBarrier.app',)),
    ('Kaspersky', ('/Applications/Kaspersky Security.app', '/Applications/Kaspersky Internet Security.app')),
    ('Trend Micro', ('/Applications/Trend Micro Antivirus.app', '/Applications/TrendMicroSecurity.app')),
    ('ClamXAV', ('/Applications/ClamXAV.app',)),
)

_CLEAN = {'nothreatdetected', 'success', 'plugincanceled', 'plugintimeout', 'notapplicable'}


def protection_on(virus):
    """XProtect is present and Gatekeeper was not found switched off."""
    return bool((virus.get('xprotect') or {}).get('available')) and virus.get('gatekeeper') is not False


def xprotect_state():
    """Version, last update and scan settings of XProtect and its remediator."""
    info = macutil.read_plist(os.path.join(XPROTECT_BUNDLE, 'Contents', 'version.plist')) or \
        macutil.read_plist(os.path.join(XPROTECT_BUNDLE, 'Contents', 'Info.plist'))
    version = str(info.get('CFBundleShortVersionString') or '')
    updated = ''
    ok, out, _err = macutil.run(['xprotect', 'version'], timeout=20)
    if ok:  # "Version: 5377 Installed: 2026-11-20 23:29:37 +0000"
        m = re.search(r'Version:\s*(\S+)', out)
        version = m.group(1) if m else version
        m = re.search(r'Installed:\s*(\d{4}-\d\d-\d\d \d\d:\d\d)', out)
        updated = m.group(1) if m else ''
    if not updated:
        try:
            updated = datetime.fromtimestamp(os.path.getmtime(
                os.path.join(XPROTECT_BUNDLE, 'Contents', 'Info.plist'))).strftime('%Y-%m-%d %H:%M')
        except OSError:
            pass
    remediator = macutil.read_plist(os.path.join(XPROTECT_APP, 'Contents', 'Info.plist'))
    state = {'available': bool(version), 'version': version, 'updated': updated,
             'age_days': _age_days(updated),
             'remediator_version': str(remediator.get('CFBundleShortVersionString') or ''),
             'launch_scans': None, 'background_scans': None}
    ok, out, _err = macutil.run(['xprotect', 'status'], timeout=20)
    # In a sandbox where codesign fails, xprotect also says "disabled" for scans that are on.
    if ok and macutil.codesign_works():
        state.update(parse_xprotect_status(out))
    return state


def parse_xprotect_status(text):
    """'XProtect launch scans: enabled' lines as booleans."""
    out = {}
    for key, label in (('launch_scans', 'launch scans'), ('background_scans', 'background scans')):
        m = re.search(r'%s:\s*(\w+)' % label, text or '', re.I)
        if m:
            out[key] = m.group(1).lower() == 'enabled'
    return out


def _age_days(stamp):
    try:
        return (datetime.now() - datetime.strptime(stamp[:10], '%Y-%m-%d')).days
    except (TypeError, ValueError):
        return None


def remediator_history(days=HISTORY_DAYS):
    """XProtect Remediator scan results from the unified log."""
    ok, out, err = macutil.run(['log', 'show', '--last', '%dd' % days, '--style', 'ndjson',
                                '--predicate', LOG_PREDICATE], timeout=120)
    if not out:
        return {'available': False, 'error': (err.splitlines() or ['no log output'])[0][:200],
                'scans': 0, 'plugins': 0, 'last_scan': '', 'events': []}
    return parse_remediator_log(out.splitlines())


def parse_remediator_log(lines):
    events, plugins, last = [], set(), ''
    scans = 0
    for line in lines:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        msg = d.get('eventMessage')
        if not msg:
            continue
        try:
            body = json.loads(msg)
        except ValueError:
            continue
        status = str(body.get('status_message') or '')
        plugin = os.path.basename(d.get('processImagePath') or '').replace('XProtectRemediator', '') or '?'
        when = (d.get('timestamp') or '')[:16].replace('T', ' ')
        scans += 1
        plugins.add(plugin)
        last = max(last, when)
        if status.lower() not in _CLEAN:
            events.append({'plugin': plugin, 'status': status, 'when': when,
                           'detail': json.dumps(body.get('caused_by') or '')[:300]})
    return {'available': True, 'error': '', 'scans': scans, 'plugins': len(plugins),
            'last_scan': last, 'events': events}


def installed_products():
    found = []
    for name, paths in _PRODUCTS:
        if any(os.path.exists(p) for p in paths):
            found.append({'name': name, 'enabled': None, 'up_to_date': None})
    return found


def defender_state():
    """Microsoft Defender for Endpoint, when its command is installed."""
    mdatp = '/usr/local/bin/mdatp'
    if not os.path.exists(mdatp):
        return None
    data = macutil.run_json([mdatp, 'health', '--output', 'json'], timeout=60) or {}
    threats = macutil.run_json([mdatp, 'threat', 'list', '--output', 'json'], timeout=60) or []
    realtime = data.get('realTimeProtectionEnabled')
    if isinstance(realtime, dict):
        realtime = realtime.get('value')
    return {'healthy': bool(data.get('healthy')),
            'realtime': bool(realtime),
            'definitions': str(data.get('definitionsVersion') or ''),
            'threats': threats if isinstance(threats, list) else []}


def collect():
    xp = xprotect_state()
    ok, out, _err = macutil.run(['spctl', '--status'], timeout=20)
    gatekeeper = None if not out else 'enabled' in out
    history = remediator_history()
    products = installed_products()
    defender = defender_state()
    detections = []
    for e in history['events']:
        handled = 'remediat' in e['status'].lower() and 'fail' not in e['status'].lower()
        detections.append({'engine': 'XProtect Remediator', 'threat': e['plugin'], 'status': e['status'],
                           'detected': e['when'], 'handled': handled, 'resources': [e['detail']]})
    if defender:
        for p in products:
            if p['name'] == 'Microsoft Defender':
                p['enabled'] = defender['realtime']
        for t in defender['threats']:
            state = str(t.get('state') or t.get('status') or '')
            detections.append({'engine': 'Microsoft Defender', 'threat': str(t.get('name') or t.get('threatName') or '?'),
                               'status': state, 'detected': str(t.get('detectionTime') or '')[:16],
                               'handled': state.lower() in ('quarantined', 'removed', 'cleaned', 'blocked'),
                               'resources': [str(r) for r in (t.get('resources') or [])][:6]})
    detections.sort(key=lambda d: d['detected'], reverse=True)
    return {'xprotect': xp, 'gatekeeper': gatekeeper, 'history': history, 'products': products,
            'defender': defender, 'detections': detections}


# ------------------------------------------------------------------ scans ----
def find_clamscan():
    for path in ('/opt/homebrew/bin/clamscan', '/usr/local/bin/clamscan'):
        if os.path.isfile(path):
            return path
    return macutil.which_trusted('clamscan')


def scan_targets(kind, path=''):
    home = os.path.expanduser('~')
    if kind == 'custom':
        # Absolute, so a folder named like an option ("--remove=yes x") stays a path to clamscan.
        return [os.path.abspath(path)] if path else []
    if kind == 'full':
        return [home, '/Applications', '/Library/LaunchAgents', '/Library/LaunchDaemons', '/Users/Shared']
    return [os.path.join(home, d) for d in ('Downloads', 'Desktop', 'Library/LaunchAgents')] + \
        ['/Library/LaunchAgents', '/Library/LaunchDaemons', '/Users/Shared', '/tmp']


def parse_clam_output(text):
    hits = []
    for line in text.splitlines():
        m = re.match(r'^(.*): (.+) FOUND$', line.strip())
        if m:
            hits.append({'path': m.group(1), 'signature': m.group(2)})
    return hits


def run_clam_scan(kind='quick', path='', timeout=3600):
    targets = [t for t in scan_targets(kind, path) if t and os.path.exists(t)]
    result = {'engine': 'ClamAV', 'type': kind, 'path': ', '.join(targets), 'ok': False, 'seconds': 0,
              'message': '', 'hits': []}
    exe = find_clamscan()
    if not exe:
        result['message'] = 'ClamAV is not installed. Install it with "brew install clamav", then run freshclam.'
        return result
    if not targets:
        result['message'] = 'Scan path does not exist: %s' % path
        return result
    started = time.time()
    try:
        p = subprocess.run([exe, '--recursive', '--infected', '--no-summary', '--cross-fs=no'] + targets,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        result['message'] = 'ClamAV scan stopped after %d s.' % timeout
        return result
    except OSError as e:
        result['message'] = str(e)
        return result
    result['seconds'] = int(time.time() - started)
    result['hits'] = parse_clam_output(p.stdout.decode('utf-8', 'replace'))
    # clamscan exits 0 for clean, 1 for "virus found", 2 for any error, and
    # folders under ~ that macOS privacy controls hide are errors. A run with
    # its definitions loaded still checked everything else.
    err = p.stderr.decode('utf-8', 'replace')
    low = err.lower()
    no_definitions = 'no supported database' in low
    unreadable = "can't open" in low or 'access denied' in low
    partial = p.returncode == 2 and not no_definitions and bool(result['hits'] or unreadable)
    result['ok'] = p.returncode in (0, 1) or partial
    if result['ok']:
        result['message'] = '%s.%s' % (plural(len(result['hits']), 'infected file'),
                                       ' Some folders could not be read.' if p.returncode == 2 else '')
    elif no_definitions:
        result['message'] = 'ClamAV has no virus definitions yet. Run "freshclam" once, then scan again.'
    else:
        result['message'] = (err.strip().splitlines() or ['ClamAV failed.'])[-1][:300]
    return result


# ------------------------------------------------------------------ module ---
class VirusScanner:
    def __init__(self, scan='', scan_path='', scan_timeout=3600, log=None):
        self.scan = scan
        self.scan_path = scan_path
        self.scan_timeout = scan_timeout
        self.log = log or (lambda msg: None)

    def run(self):
        scans = []
        if self.scan:
            self.log('  starting ClamAV %s scan (this can take a while)' % self.scan)
            scans.append(run_clam_scan(self.scan, self.scan_path, self.scan_timeout))
        result = collect()
        result['scans'] = scans
        result['findings'] = findings(result)
        return result


def findings(result):
    out = []
    for d in result.get('detections') or []:
        if d['handled']:
            continue
        out.append({
            'severity': 'High',
            'title': 'Unresolved detection by %s: %s' % (d['engine'], d['threat']),
            'detail': 'Status "%s", %s. %s' % (d['status'], d['detected'] or 'at an unknown time',
                                               '; '.join(r for r in d['resources'][:3] if r)),
            'fix': 'Restart the Mac so XProtect Remediator runs again, then check this report. If it '
                   'stays, run a full scan with a second engine (ClamAV, Malwarebytes) and remove what '
                   'it finds.' if d['engine'] == 'XProtect Remediator' else
                   'Open Microsoft Defender, Protection history, and remove or quarantine the item.',
        })
    for scan in result.get('scans') or []:
        for hit in scan.get('hits') or []:
            out.append({
                'severity': 'High',
                'title': 'ClamAV detection: %s' % hit['signature'],
                'detail': hit['path'],
                'fix': 'Do not open the file. Check its hash on VirusTotal to confirm, then move it to '
                       'the Trash and empty it.',
            })
    return out
