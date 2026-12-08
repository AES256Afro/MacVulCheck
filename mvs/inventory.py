"""macOS system and software enumeration, plus inventory snapshots.

Software comes from four places:
  * applications, from system_profiler (Spotlight's index of .app bundles),
    with a plain walk of the Applications folders when that returns nothing
  * Homebrew formulae and casks, from "brew info --json=v2 --installed"
  * a few runtimes that install without an app: Node.js, Java and others from
    the installer receipts, python.org Python from /Library/Frameworks/Python.framework
  * the macOS version, from sw_vers, and its update history, from
    /Library/Receipts/InstallHistory.plist
"""
import glob
import json
import os
import platform
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from . import macutil

NAMES = {'10.13': 'High Sierra', '10.14': 'Mojave', '10.15': 'Catalina', '11': 'Big Sur',
         '12': 'Monterey', '13': 'Ventura', '14': 'Sonoma', '15': 'Sequoia', '26': 'Tahoe'}

# Application folders worth checking. Apps elsewhere are system parts, build
# products, disk images, caches, templates or copies inside the Trash.
_HOME = os.path.expanduser('~')
_KEEP_PREFIXES = ('/Applications/', os.path.join(_HOME, 'Applications') + '/',
                  '/Library/Application Support/', '/Library/PrivilegedHelperTools/',
                  '/opt/homebrew/', '/usr/local/')
_SKIP_PREFIXES = ('/Library/Application Support/Script Editor/',)
# Safari lives in a cryptex under /System and is linked into /Applications.
SAFARI = '/Applications/Safari.app'

# Installer receipts that stand for a runtime with no app bundle of its own.
RECEIPTS = (
    (r'^org\.nodejs\.node\.pkg$', 'Node.js', 'Node.js Foundation'),
    (r'^com\.oracle\.jre$', 'Java 8 Runtime (Oracle)', 'Oracle'),
    (r'^com\.oracle\.jdk-?(\d+)', 'Java SE Development Kit (Oracle)', 'Oracle'),
    (r'^com\.amazon\.aws\.cli2$', 'AWS Command Line Interface v2', 'Amazon'),
    (r'^com\.microsoft\.powershell$', 'PowerShell', 'Microsoft'),
    (r'^org\.wireshark\.', 'Wireshark', 'Wireshark Foundation'),
    (r'^com\.docker\.', 'Docker', 'Docker'),
)
RECEIPTS = [(re.compile(p), n, pub) for p, n, pub in RECEIPTS]


def describe_os(version='', build='', extra='', arch=''):
    """Build the OS record from sw_vers values."""
    version = (version or '').strip()
    nums = re.findall(r'\d+', version)
    major = nums[0] if nums else ''
    line = '10.%s' % nums[1] if major == '10' and len(nums) > 1 else major
    return {
        'product_name': 'macOS',
        'marketing_name': NAMES.get(line, ''),
        'version': version,
        'major': int(major) if major.isdigit() else None,
        'line': line,
        'build': (build or '').strip(),
        'extra': (extra or '').strip(),  # a Rapid Security Response, such as "(a)"
        'architecture': {'x86_64': 'x64', 'arm64': 'arm64'}.get(arch, arch or ''),
    }


def os_label(os_info):
    """Short text such as 'macOS 15.7.2 Sequoia (24G325)'."""
    bits = ['macOS', os_info.get('version') or '?']
    if os_info.get('extra'):
        bits.append(os_info['extra'])
    if os_info.get('marketing_name'):
        bits.append(os_info['marketing_name'])
    if os_info.get('build'):
        bits.append('(%s)' % os_info['build'])
    return ' '.join(bits)


def _keep_app(path):
    if not path or not path.startswith(_KEEP_PREFIXES) or path.startswith(_SKIP_PREFIXES):
        return False
    # An app inside another app's bundle is that app's helper.
    return '.app/' not in path.rstrip('/')


def _publisher(signed_by, obtained_from, bundle_id):
    for authority in signed_by or []:
        name = macutil.signer_name(authority)
        if name:
            return name
    if obtained_from == 'apple' or (bundle_id or '').startswith('com.apple.'):
        return 'Apple'
    return ''


def parse_profiler_apps(items):
    """Shape system_profiler SPApplicationsDataType records. Split out for tests."""
    out = []
    for a in items or []:
        path = a.get('path') or ''
        if not _keep_app(path):
            continue
        info = macutil.bundle_info(path) if os.path.isdir(path) else {}
        name = macutil.strip_invisible(a.get('_name') or info.get('name') or '')
        if path.endswith('/Firefox.app') and firefox_channel(path) == 'esr':
            name = 'Firefox ESR'
        out.append({
            'name': name.strip(),
            'version': macutil.strip_invisible(str(a.get('version') or info.get('version') or '')),
            'publisher': _publisher(a.get('signed_by'), a.get('obtained_from'), info.get('bundle_id')),
            'source': 'mas' if a.get('obtained_from') == 'mac_app_store' else 'app',
            'path': path, 'bundle_id': info.get('bundle_id') or '',
        })
    return out


def firefox_channel(app_path):
    """'esr' for Firefox ESR, which installs under the same name as Firefox."""
    resources = os.path.join(app_path, 'Contents', 'Resources')
    try:
        with macutil.open_regular(os.path.join(resources, 'defaults', 'pref', 'channel-prefs.js'), binary=False,
                                  encoding='utf-8', errors='replace', max_size=1 << 20) as f:
            m = re.search(r'app\.update\.channel"\s*,\s*"([^"]+)"', f.read())
        if m:
            return m.group(1)
    except OSError:
        pass
    # Newer builds keep the channel inside a framework binary; application.ini
    # names the source tree instead: releases/mozilla-esr140.
    try:
        with macutil.open_regular(os.path.join(resources, 'application.ini'), binary=False, encoding='utf-8',
                                  errors='replace', max_size=1 << 20) as f:
            m = re.search(r'^SourceRepository=.*/mozilla-(esr|release|beta)\d*\s*$', f.read(), re.M)
    except OSError:
        return ''
    return m.group(1) if m else ''


def safari():
    """Safari as an inventory item, or None. system_profiler lists it under
    /System, which the app list leaves out."""
    if not os.path.isdir(SAFARI):
        return None
    info = macutil.bundle_info(SAFARI)
    if not info['version']:
        return None
    return {'name': 'Safari', 'version': info['version'], 'publisher': 'Apple', 'source': 'app',
            'path': SAFARI, 'bundle_id': info['bundle_id']}


class InventoryCollector:
    """Enumerate the OS, applications, Homebrew packages and update history."""

    def __init__(self, log=None):
        self.log = log or (lambda msg: None)

    def collect(self):
        if not macutil.is_mac():
            raise RuntimeError('a live inventory needs macOS; use --demo or --inventory FILE')
        # brew and system_profiler each wait on their own process, so they can overlap.
        with ThreadPoolExecutor(max_workers=1) as pool:
            brew = pool.submit(self._homebrew)
            software = self._apps()
            casks, formulae = brew.result()
        if not any(s['path'] == SAFARI for s in software) and safari():
            software.append(safari())
        _tag_casks(software, casks)
        software += formulae + pick_receipts(self._receipts(), software) + self._python_frameworks()
        software = _dedupe(software)
        return {'schema': 1, 'os': self._os_info(), 'software': software, 'updates': self._updates()}

    def _os_info(self):
        _ok, version, _e = macutil.run(['sw_vers', '-productVersion'])
        _ok, build, _e = macutil.run(['sw_vers', '-buildVersion'])
        _ok, extra, _e = macutil.run(['sw_vers', '-productVersionExtra'])
        return describe_os(version or platform.mac_ver()[0], build, extra, platform.machine())

    def _apps(self):
        data = macutil.run_json(['system_profiler', '-json', '-detailLevel', 'mini',
                                 'SPApplicationsDataType'], timeout=180) or {}
        apps = parse_profiler_apps(data.get('SPApplicationsDataType'))
        if apps:
            return apps
        # Spotlight indexing off (or system_profiler blocked): read the bundles directly.
        self.log('  system_profiler listed no applications; reading the Applications folders')
        out = []
        for base in ('/Applications', '/Applications/Utilities', os.path.join(_HOME, 'Applications')):
            for path in glob.glob(os.path.join(base, '*.app')) + glob.glob(os.path.join(base, '*', '*.app')):
                if not _keep_app(path):
                    continue
                info = macutil.bundle_info(path)
                receipt = os.path.exists(os.path.join(path, 'Contents', '_MASReceipt'))
                out.append({'name': info['name'], 'version': info['version'],
                            'publisher': 'Apple' if info['bundle_id'].startswith('com.apple.') else '',
                            'source': 'mas' if receipt else 'app', 'path': path,
                            'bundle_id': info['bundle_id']})
        return out

    def _homebrew(self):
        brew = find_brew()
        if not brew:
            return {}, []
        data = macutil.run_json([brew, 'info', '--json=v2', '--installed'], timeout=180) or {}
        return parse_brew(data)

    def _receipts(self):
        out = []
        for path in glob.glob('/var/db/receipts/*.plist'):
            r = macutil.read_plist(path)
            ident = r.get('PackageIdentifier') or ''
            for rx, name, pub in RECEIPTS:
                if rx.search(ident):
                    version = str(r.get('PackageVersion') or '').lstrip('v')
                    if re.match(r'\d', version) and version != '0':
                        out.append({'name': name, 'version': version, 'publisher': pub,
                                    'source': 'pkg', 'path': '', 'bundle_id': ident})
                    break
        return out

    def _python_frameworks(self):
        out = []
        for path in glob.glob('/Library/Frameworks/Python.framework/Versions/*/Resources/Info.plist'):
            info = macutil.read_plist(path)
            version = str(info.get('CFBundleVersion') or info.get('CFBundleShortVersionString') or '')
            if re.match(r'^\d+\.\d+\.\d+', version):
                # The version has its own column; the name keeps only the line, as the folder does.
                out.append({'name': 'Python %s (python.org)' % '.'.join(version.split('.')[:2]), 'version': version,
                            'publisher': 'Python Software Foundation', 'source': 'pkg',
                            'path': os.path.dirname(os.path.dirname(path)), 'bundle_id': ''})
        return out

    def _updates(self):
        return parse_install_history(macutil.read_plist_list('/Library/Receipts/InstallHistory.plist'))


def find_brew():
    for path in ('/opt/homebrew/bin/brew', '/usr/local/bin/brew'):
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return macutil.which_trusted('brew')


def parse_brew(data):
    """({app name: {'token', 'outdated'}}, [formula items])
    from brew info JSON."""
    casks, formulae = {}, []
    for cask in data.get('casks') or []:
        token = cask.get('token') or ''
        for art in cask.get('artifacts') or []:
            names = []
            for app in (art.get('app') or []) if isinstance(art, dict) else []:
                # ["Foo.app", {"target": "Bar.app"}] installs Foo.app as Bar.app.
                if isinstance(app, dict) and names and isinstance(app.get('target'), str):
                    names[-1] = app['target']
                elif isinstance(app, str):
                    names.append(app)
            for app in names:
                if app.endswith('.app'):
                    casks[os.path.basename(app)[:-4].lower()] = {
                        'token': token, 'outdated': bool(cask.get('outdated'))}
    for formula in data.get('formulae') or []:
        installed = formula.get('installed') or []
        if not installed:
            continue
        version = str(installed[-1].get('version') or '')
        # Homebrew appends its own revision: 3.5.4_1 is upstream 3.5.4.
        version = re.sub(r'_\d+$', '', version)
        formulae.append({'name': formula.get('full_name') or formula.get('name') or '', 'version': version,
                         'publisher': 'Homebrew', 'source': 'brew', 'path': '', 'bundle_id': '',
                         'brew': formula.get('full_name') or formula.get('name') or '',
                         'brew_outdated': bool(formula.get('outdated')),
                         'requested': any(i.get('installed_on_request') for i in installed)})
    return casks, formulae


def _tag_casks(apps, casks):
    for a in apps:
        cask = casks.get(os.path.basename(a.get('path') or '')[:-4].lower()) if a.get('path') else None
        if cask:
            a['cask'] = cask['token']
            a['brew_outdated'] = cask['outdated']


def pick_receipts(receipts, apps):
    """Receipts for runtimes whose app bundle is not installed.

    Wireshark and Docker install helper packages (ChmodBPF, vmnetd) whose
    versions stay put while the app updates itself, so the app's own version
    is the one to check.
    """
    have = {a['name'].lower() for a in apps}
    return [r for r in receipts if r['name'].lower() not in have]


def _dedupe(items):
    seen, out = set(), []
    for item in items:
        key = (item['name'].lower(), item['version'], item.get('source') == 'brew')
        if not item['name'] or key in seen:
            continue
        seen.add(key)
        out.append(item)
    out.sort(key=lambda s: s['name'].lower())
    return out


_OS_UPDATE = re.compile(r'^(macOS|Mac OS X|OS X|Background Security|Rapid Security|Security Update)', re.I)


def parse_install_history(entries):
    """Apple OS updates from InstallHistory.plist, oldest first."""
    out = []
    for e in entries or []:
        name = str(e.get('displayName') or '')
        # The name alone decides: Apple's updates come from several installer processes.
        if not _OS_UPDATE.match(name):
            continue
        when = e.get('date')
        out.append({'name': name, 'version': str(e.get('displayVersion') or ''),
                    'installed_on': when.strftime('%Y-%m-%d') if isinstance(when, datetime) else ''})
    out.sort(key=lambda u: u['installed_on'])
    return out


def save_snapshot(inventory, path):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    with macutil.new_file(path, encoding='utf-8') as f:
        json.dump(inventory, f, indent=2)


def load_snapshot(path):
    try:
        inv = macutil.load_json(path, named=True)
    except OSError as err:
        raise ValueError('cannot read the inventory snapshot %s: %s' % (path, err.strerror or err)) from err
    except ValueError as err:
        raise ValueError('%s is not valid JSON (%s)' % (path, err)) from err
    if not isinstance(inv, dict) or not isinstance(inv.get('software'), list):
        raise ValueError('%s is not an inventory snapshot (needs a "software" list)' % path)
    # Snapshots can be written by hand or by other tools: settle the shapes here
    # so the rest of the run can trust them.
    os_info = inv.get('os') if isinstance(inv.get('os'), dict) else {}
    inv['os'] = {k: v if k == 'major' else str(v) for k, v in os_info.items() if v is not None}
    inv['software'] = [i for i in inv['software'] if isinstance(i, dict)]
    inv['updates'] = [u for u in inv.get('updates') or [] if isinstance(u, dict)] \
        if isinstance(inv.get('updates'), list) else []
    for u in inv['updates']:
        if not isinstance(u.get('installed_on'), str):
            u['installed_on'] = ''
    return inv


def _app(name, version, publisher, source='app', **extra):
    item = {'name': name, 'version': version, 'publisher': publisher, 'source': source,
            'path': '/Applications/%s.app' % name if source in ('app', 'mas') else '', 'bundle_id': ''}
    item.update(extra)
    return item


# A deliberately outdated Mac on macOS Sonoma 14.2.1, last updated December 2023.
DEMO_INVENTORY = {
    'schema': 1,
    'os': describe_os('14.2.1', '23C71', '', 'arm64'),
    'software': [
        _app('Contoso Label Printer', '2.1.0', 'Contoso Ltd'),
        _app('Firefox', '115.0.2', 'Mozilla Corporation', cask='firefox'),
        _app('Google Chrome', '115.0.5790.102', 'Google LLC'),
        _app('Microsoft Word', '16.79', 'Microsoft Corporation'),
        _app('Node.js', '18.12.0', 'Node.js Foundation', source='pkg'),
        _app('Python 3.9 (python.org)', '3.9.0', 'Python Software Foundation', source='pkg'),
        _app('Safari', '17.2', 'Apple'),
        _app('VLC', '3.0.16', 'VideoLAN', cask='vlc'),
        _app('zoom.us', '5.13.0', 'Zoom Video Communications, Inc.'),
        _app('git', '2.39.0', 'Homebrew', source='brew', brew='git'),
        _app('openssl@3', '3.0.7', 'Homebrew', source='brew', brew='openssl@3'),
        _app('curl', '7.86.0', 'Homebrew', source='brew', brew='curl'),
    ],
    'updates': [
        {'name': 'macOS Sonoma 14.2.1', 'version': '14.2.1', 'installed_on': '2023-12-19'},
    ],
}
