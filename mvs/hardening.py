"""Suggested system changes: checks the settings that decide how much damage
an attack can do, and says how to change each one that is weak.

gather() reads the machine into a plain dict of facts; evaluate() turns facts
into check results. Keeping them apart lets the rules be tested without a
Mac in a particular state.

Each result: id, title, severity, status (pass, warn, fail, unknown), current
(what was found), why, steps (clicks) and commands (Terminal, most with sudo).
"""
import os
import re
from datetime import date

from . import macutil

SEVERITY_ORDER = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}
_STATUS_ORDER = {'fail': 0, 'warn': 1, 'unknown': 2, 'pass': 3}

_SU = '/Library/Preferences/com.apple.SoftwareUpdate'
_LOGINWINDOW = '/Library/Preferences/com.apple.loginwindow'
_FW = '/usr/libexec/ApplicationFirewall/socketfilterfw'
SOFTWARE_UPDATE = 'System Settings > General > Software Update'
SHARING = 'System Settings > General > Sharing'

# launchd jobs that exist only while a sharing service is switched on.
SHARING_SERVICES = (
    ('com.openssh.sshd', 'remote-login', 'Remote Login (SSH) is off', 'Medium',
     'Anyone who learns or guesses a password can log in from the network.',
     'Remote Login', 'sudo systemsetup -f -setremotelogin off'),
    ('com.apple.screensharing', 'screen-sharing', 'Screen Sharing is off', 'Medium',
     'Screen Sharing gives full control of the Mac to anyone with an account password.',
     'Screen Sharing', 'sudo launchctl disable system/com.apple.screensharing'),
    ('com.apple.AEServer', 'remote-apple-events', 'Remote Apple Events are off', 'Low',
     'Remote Apple Events let other computers send commands to apps on this Mac.',
     'Remote Application Scripting', 'sudo systemsetup -setremoteappleevents off'),
    ('com.apple.smbd', 'file-sharing', 'File Sharing is off', 'Low',
     'Shared folders are reachable from the network, and SMB has a long history of flaws.',
     'File Sharing', 'sudo launchctl disable system/com.apple.smbd'),
    ('com.apple.ftpd', 'ftp', 'FTP server is off', 'High',
     'FTP sends passwords in clear text.', '', 'sudo launchctl disable system/com.apple.ftpd'),
)


def supported_majors(today=None):
    """macOS releases that still get security updates on a given date.

    Apple ships a new major release every September and patches it plus the
    two before it. Releases are numbered by year from macOS 26 (2025); 15 to
    11 came the five years before.
    """
    today = today or date.today()
    current = today.year % 100 + (1 if today.month >= 10 else 0)
    return {current - n for n in range(3)}


def year_major(major):
    """macOS 15 is the 2024 release, so it counts as 25 next to 26 and 27."""
    if major is None:
        return None
    return major + 10 if 11 <= major <= 15 else major if major >= 26 else 0


def parse_print_disabled(text):
    """{job: True when enabled} from launchctl print-disabled system."""
    return {m.group(1): m.group(2) in ('enabled', 'false')
            for m in re.finditer(r'"([^"]+)"\s*=>\s*(enabled|disabled|true|false)', text or '')}


def parse_screen_lock(text):
    """Seconds before a password is needed after sleep or the screen saver:
    0 immediate, None off, -1 unknown."""
    t = (text or '').lower()
    if 'immediate' in t:
        return 0
    if 'screenlock is off' in t or 'disabled' in t:
        return None
    m = re.search(r'delay is (\d+) seconds', t)
    return int(m.group(1)) if m else -1


def parse_pending_updates(text):
    """[(title, needs restart)] from softwareupdate -l."""
    out = []
    for line in (text or '').splitlines():
        m = re.search(r'Title:\s*([^,]+)', line)
        if m:
            out.append((m.group(1).strip(), bool(re.search(r'Action:\s*restart', line, re.I))))
    return out


def gather(virus=None, os_info=None, check_pending=True):
    """Read the machine. `virus` is the virus_scan result, reused so XProtect
    is asked only once."""
    virus = virus or {}
    run = macutil.run
    facts = {'xprotect': virus.get('xprotect') or {}, 'gatekeeper': virus.get('gatekeeper'),
             'os': os_info or {}, 'today': date.today().isoformat(), 'is_root': macutil.is_root()}
    _ok, out, _e = run(['csrutil', 'status'], timeout=15)
    facts['sip'] = None if not out else 'enabled.' in out.lower() or 'status: enabled' in out.lower()
    _ok, out, _e = run(['fdesetup', 'status'], timeout=15)
    facts['filevault'] = None if 'FileVault is' not in out else 'FileVault is On' in out
    facts['filevault_text'] = out.splitlines()[0] if out else ''
    _ok, out, _e = run([_FW, '--getglobalstate'], timeout=15)
    facts['firewall'] = None if 'State' not in out and 'abled' not in out else \
        bool(re.search(r'\bis enabled|State = [12]', out))
    _ok, out, _e = run([_FW, '--getstealthmode'], timeout=15)
    facts['stealth'] = None if not out else bool(re.search(r'mode is on|\bis enabled', out.lower()))
    facts['su'] = {k: macutil.pref(_SU, k) for k in (
        'AutomaticCheckEnabled', 'AutomaticDownload', 'ConfigDataInstall', 'CriticalUpdateInstall',
        'AutomaticallyInstallMacOSUpdates')}
    facts['pending'] = None
    if check_pending:
        ok, out, err = run(['softwareupdate', '--list'], timeout=120)
        text = out + '\n' + err
        if 'No new software available' in text:
            facts['pending'] = []
        elif 'Title:' in text:
            facts['pending'] = parse_pending_updates(text)
    _ok, out, err = run(['sysadminctl', '-screenLock', 'status'], timeout=15)
    facts['screen_lock'] = parse_screen_lock(out + '\n' + err)
    facts['auto_login'] = macutil.pref(_LOGINWINDOW, 'autoLoginUser') or ('kcpassword' if os.path.exists(
        '/etc/kcpassword') else '')
    facts['guest'] = macutil.as_bool(macutil.pref(_LOGINWINDOW, 'GuestEnabled'))
    facts['show_full_name'] = macutil.as_bool(macutil.pref(_LOGINWINDOW, 'SHOWFULLNAME'))
    facts['hint_retries'] = macutil.pref(_LOGINWINDOW, 'RetriesUntilHint')
    _ok, out, _e = run(['launchctl', 'print-disabled', 'system'], timeout=15)
    facts['services'] = parse_print_disabled(out)
    try:
        with open('/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd') as f:
            facts['remote_management'] = 'enabled' in f.read()
    except OSError:
        facts['remote_management'] = False
    nat = macutil.pref('/Library/Preferences/SystemConfiguration/com.apple.nat', 'NAT') or {}
    facts['internet_sharing'] = macutil.as_bool(nat.get('Enabled')) if isinstance(nat, dict) else None
    _ok, out, _e = run(['id', '-Gn'], timeout=10)
    facts['user_is_admin'] = None if not out else 'admin' in out.split()
    _ok, out, err = run(['dscl', '.', '-read', '/Users/root', 'AuthenticationAuthority'], timeout=10)
    facts['root_enabled'] = None if not (out or err) else 'ShadowHash' in out
    _ok, out, err = run(['/usr/bin/tmutil', 'destinationinfo'], timeout=20)
    text = out + err
    facts['time_machine'] = False if 'No destinations' in text else True if 'Name' in text else None
    hw = macutil.run_json(['system_profiler', '-json', 'SPHardwareDataType'], timeout=60) or {}
    hw = (hw.get('SPHardwareDataType') or [{}])[0]
    facts['activation_lock'] = hw.get('activation_lock_status')
    return facts


class _Results:
    def __init__(self):
        self.items = []

    def add(self, id, title, severity, ok, current, why, steps=(), commands=(), caution='',
            warn=False):
        """ok: True pass, False fail (or warn when warn=True), None unknown."""
        status = 'unknown' if ok is None else 'pass' if ok else 'warn' if warn else 'fail'
        self.items.append({'id': id, 'title': title, 'severity': severity, 'status': status,
                           'current': current, 'why': why, 'steps': list(steps),
                           'commands': list(commands), 'caution': caution})


def _onoff(value, on='On', off='Off'):
    return 'Unknown' if value is None else on if value else off


def evaluate(facts):
    """Turn facts into check results, worst first."""
    r = _Results()
    today = facts.get('today') or date.today().isoformat()
    _protection(r, facts)
    _updates(r, facts, today)
    _access(r, facts)
    _sharing(r, facts)
    _data(r, facts)
    r.items.sort(key=lambda i: (_STATUS_ORDER[i['status']], SEVERITY_ORDER.get(i['severity'], 9)))
    return r.items


def _protection(r, facts):
    sip = facts.get('sip')
    r.add('sip', 'System Integrity Protection is on', 'High', sip, _onoff(sip),
          'SIP stops any program, even one running as root, from changing the system files.',
          ['Start up in Recovery (hold the power button on Apple silicon, Cmd-R on Intel), open '
           'Terminal from the Utilities menu, run "csrutil enable", then restart.'])
    gk = facts.get('gatekeeper')
    r.add('gatekeeper', 'Gatekeeper checks downloaded apps', 'High', gk, _onoff(gk),
          'Gatekeeper blocks downloaded apps that Apple has not notarised or that were changed after signing.',
          ['System Settings > Privacy & Security > Security: allow apps from "App Store & Known Developers".'],
          ['sudo spctl --global-enable'])
    xp = facts.get('xprotect') or {}
    age = xp.get('age_days')
    r.add('xprotect-age', 'XProtect malware definitions are recent', 'High',
          None if age is None else age <= 30,
          'Version %s, updated %s' % (xp.get('version') or '?', xp.get('updated') or 'unknown'),
          'Apple ships new malware signatures every week or two. Old ones miss current threats.',
          ['%s > the (i) next to Automatic Updates: turn on "Install Security Responses and system '
           'files".' % SOFTWARE_UPDATE], ['sudo /usr/bin/xprotect update'])
    if xp.get('background_scans') is not None:
        r.add('xprotect-scans', 'XProtect background scans are on', 'Medium', xp['background_scans'],
              _onoff(xp['background_scans'], 'Enabled', 'Disabled'),
              'XProtect Remediator finds and removes known malware in the background.',
              ['Background scans are switched off only by a management profile or a tool; remove that '
               'profile or ask your administrator.'])
    fw = facts.get('firewall')
    r.add('firewall', 'Firewall is on', 'Medium', fw, _onoff(fw),
          'The firewall blocks incoming connections to programs that did not ask for them.',
          ['System Settings > Network > Firewall: On.'],
          ['sudo %s --setglobalstate on' % _FW], warn=True)
    if fw:
        st = facts.get('stealth')
        r.add('stealth', 'Firewall stealth mode is on', 'Low', st, _onoff(st),
              'Stealth mode makes the Mac ignore probes, so network scans do not find it.',
              ['System Settings > Network > Firewall > Options: turn on "Enable stealth mode".'],
              ['sudo %s --setstealthmode on' % _FW], warn=True)


def _updates(r, facts, today):
    os_info = facts.get('os') or {}
    major = os_info.get('major')
    ym = year_major(major)
    if ym is not None:
        supported = supported_majors(date.fromisoformat(today[:10]))
        ok = ym in supported or ym > max(supported)
        r.add('os-supported', 'macOS release still gets security updates', 'Critical', ok,
              'macOS %s%s' % (os_info.get('version') or '?',
                              ' ' + os_info['marketing_name'] if os_info.get('marketing_name') else ''),
              'Apple patches only the current macOS and the two before it. Older releases keep their '
              'known holes for good.',
              ['%s: upgrade to the newest macOS this Mac supports. If it supports none that is still '
               'patched, plan to replace it.' % SOFTWARE_UPDATE],
              ['open "x-apple.systempreferences:com.apple.Software-Update-Settings.extension"'])
    pending = facts.get('pending')
    if pending is not None:
        r.add('pending-updates', 'No updates are waiting to be installed', 'High', not pending,
              'Nothing waiting' if not pending else '%d waiting: %s' % (
                  len(pending), ', '.join(t for t, _ in pending[:4])),
              'An update that is downloaded but not installed protects nothing.',
              ['%s: install everything offered, then restart.' % SOFTWARE_UPDATE],
              ['sudo softwareupdate --install --all --restart'],
              caution='The Mac restarts when an update needs it. Save open work first.')
    su = facts.get('su') or {}

    def on(key):  # macOS treats a missing key as on for these
        v = macutil.as_bool(su.get(key))
        return True if v is None else v
    sec = on('ConfigDataInstall') and on('CriticalUpdateInstall')
    r.add('auto-security', 'Security responses and system files install automatically', 'High', sec,
          'On' if sec else 'Off (%s)' % ', '.join(k for k in ('ConfigDataInstall', 'CriticalUpdateInstall')
                                                   if not on(k)),
          'This keeps XProtect, Gatekeeper rules and urgent security fixes current without waiting '
          'for a full update.',
          ['%s > (i) next to Automatic Updates: turn on "Install Security Responses and system files".'
           % SOFTWARE_UPDATE],
          ['sudo defaults write %s ConfigDataInstall -bool true' % _SU,
           'sudo defaults write %s CriticalUpdateInstall -bool true' % _SU])
    check = on('AutomaticCheckEnabled')
    r.add('auto-check', 'macOS checks for updates automatically', 'Medium', check, _onoff(check),
          'Without the check you learn about fixes only by looking yourself.',
          ['%s > (i) next to Automatic Updates: turn on "Check for updates".' % SOFTWARE_UPDATE],
          ['sudo defaults write %s AutomaticCheckEnabled -bool true' % _SU])
    if check:
        dl = on('AutomaticDownload')
        inst = macutil.as_bool(su.get('AutomaticallyInstallMacOSUpdates'))
        r.add('auto-install', 'macOS updates download and install automatically', 'Low',
              bool(dl and inst), 'Download %s, install %s' % (_onoff(dl).lower(), _onoff(bool(inst)).lower()),
              'Automatic installs close holes within days instead of whenever someone gets to it.',
              ['%s > (i) next to Automatic Updates: turn on "Download new updates when available" and '
               '"Install macOS updates".' % SOFTWARE_UPDATE],
              ['sudo defaults write %s AutomaticDownload -bool true' % _SU,
               'sudo defaults write %s AutomaticallyInstallMacOSUpdates -bool true' % _SU],
              caution='The Mac restarts overnight to install; it asks first if apps have unsaved work.',
              warn=True)


def _access(r, facts):
    lock = facts.get('screen_lock')
    if lock != -1:
        ok = lock is not None and lock <= 300
        r.add('screen-lock', 'A password is needed soon after sleep or the screen saver', 'Medium', ok,
              'Off' if lock is None else 'Immediately' if lock == 0 else 'After %d seconds' % lock,
              'Without it anyone who walks up to the Mac while it sleeps gets in.',
              ['System Settings > Lock Screen: "Require password after screen saver begins or display is '
               'turned off": Immediately.'],
              ['sysadminctl -screenLock immediate -password -'],
              caution='The command asks for your password.')
    auto = facts.get('auto_login')
    r.add('auto-login', 'Automatic login is off', 'High', not auto,
          'On for %s' % auto if auto and auto != 'kcpassword' else 'On' if auto else 'Off',
          'With automatic login anyone who restarts the Mac is logged in, and FileVault is weakened: '
          'the password is stored on disk in reversible form.',
          ['System Settings > Users & Groups: "Automatically log in as": Off.'],
          ['sudo defaults delete %s autoLoginUser' % _LOGINWINDOW, 'sudo rm -f /etc/kcpassword'])
    guest = facts.get('guest')
    r.add('guest', 'Guest account is off', 'Low', None if guest is None else not guest, _onoff(guest),
          'A guest can use the Mac and its network without a password.',
          ['System Settings > Users & Groups > Guest User: off.'],
          ['sudo defaults write %s GuestEnabled -bool false' % _LOGINWINDOW], warn=True)
    root = facts.get('root_enabled')
    r.add('root', 'The root account is disabled', 'High', None if root is None else not root,
          'Enabled' if root else 'Disabled' if root is not None else 'Unknown',
          'An enabled root account is one more password to guess, with no limits once it is.',
          ['Directory Utility > Edit > Disable Root User.'], ['dsenableroot -d'])
    hints = facts.get('hint_retries')
    if hints:
        r.add('password-hints', 'Password hints are not shown', 'Low', False, 'Shown after %s tries' % hints,
              'A hint often gives the password away to whoever is at the keyboard.',
              ['System Settings > Lock Screen: "Show password hints": off.'],
              ['sudo defaults write %s RetriesUntilHint -int 0' % _LOGINWINDOW], warn=True)
    full = facts.get('show_full_name')
    r.add('login-names', 'Login window asks for a name and password', 'Low', bool(full),
          'Name and password' if full else 'List of users',
          'A list of users hands a stranger half of what is needed to log in.',
          ['System Settings > Lock Screen: "Display login window as": Name and password.'],
          ['sudo defaults write %s SHOWFULLNAME -bool true' % _LOGINWINDOW], warn=True)
    admin = facts.get('user_is_admin')
    r.add('daily-admin', 'Daily account is a standard user', 'Low', None if admin is None else not admin,
          'Administrator' if admin else 'Standard' if admin is not None else 'Unknown',
          'Malware running as an administrator needs only one password prompt to own the Mac.',
          ['Create a second administrator account, then in System Settings > Users & Groups untick '
           '"Allow this user to administer this computer" for the daily one.'], warn=True)


def _sharing(r, facts):
    services = facts.get('services') or {}
    for job, id, title, severity, why, label, command in SHARING_SERVICES:
        # Every sharing job is off by default, so a job missing from the list is off.
        if job not in services and job != 'com.openssh.sshd':
            continue
        on = services.get(job, False if services else None)
        r.add(id, title, severity, None if on is None else not on, _onoff(on), why,
              ['%s: turn off %s unless you use it.' % (SHARING, label)] if label else [],
              [command], warn=severity != 'High')
    rm = facts.get('remote_management')
    r.add('remote-management', 'Remote Management is off', 'Medium', not rm, _onoff(rm),
          'Remote Management (Apple Remote Desktop) gives another computer full control of this one.',
          ['%s: turn off Remote Management unless your organisation uses it.' % SHARING],
          ['sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart '
           '-deactivate -stop'], warn=True)
    nat = facts.get('internet_sharing')
    if nat:
        r.add('internet-sharing', 'Internet Sharing is off', 'Medium', False, 'On',
              'The Mac acts as a router for other devices, and their traffic passes through it.',
              ['%s: turn off Internet Sharing.' % SHARING], warn=True)


def _data(r, facts):
    fv = facts.get('filevault')
    r.add('filevault', 'FileVault disk encryption is on', 'High', fv, facts.get('filevault_text') or _onoff(fv),
          'Without encryption anyone who takes the Mac or its disk can read every file.',
          ['System Settings > Privacy & Security > FileVault: Turn On, and keep the recovery key '
           'somewhere other than this Mac.'],
          ['sudo fdesetup enable'],
          caution='Keep the recovery key. Without it a forgotten password locks you out for good.')
    tm = facts.get('time_machine')
    r.add('backup', 'A Time Machine backup is set up', 'Medium', tm,
          'Configured' if tm else 'No backup disk' if tm is not None else 'Unknown',
          'A backup is the only real way back from ransomware, theft or a dead disk.',
          ['System Settings > General > Time Machine > Add Backup Disk.'], warn=True)
    lock = facts.get('activation_lock')
    if lock:
        on = lock == 'activation_lock_enabled'
        r.add('find-my', 'Find My Mac and Activation Lock are on', 'Low', on, _onoff(on),
              'Activation Lock makes a stolen Mac useless without your Apple Account.',
              ['System Settings > (your name) > iCloud > Find My Mac: on.'], warn=True)


def summarize(items):
    counts = {'fail': 0, 'warn': 0, 'pass': 0, 'unknown': 0}
    for i in items:
        counts[i['status']] += 1
    return counts


def run(virus=None, os_info=None, check_pending=True):
    return evaluate(gather(virus, os_info, check_pending))
