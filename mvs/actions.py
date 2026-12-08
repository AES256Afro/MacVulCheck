"""What the window's Run and Open buttons do for a fix-plan entry or a finding.

The *_action() functions only decide (and run anywhere, so they are tested);
run_in_terminal() and open_target() do the macOS part. An action is a dict:
  run      [(label, shell command)], run one after another in a Terminal window
  admin    whether some command needs sudo (it asks for the password itself)
  open     (button label, URL or path, reveal) or None; reveal shows a file in
           Finder instead of opening it
  caution  text to show before running
"""
import os
import re
import stat
import subprocess
import tempfile
from datetime import datetime

from . import fix_matrix, macutil, matcher, packages
from .cve_fetcher import NVD_CVE_URL
from .fix_matrix import sh_quote

_PANE = 'x-apple.systempreferences:'
SOFTWARE_UPDATE = ('Open Software Update', fix_matrix.SOFTWARE_UPDATE_URL, False)
APP_STORE = ('Open App Store updates', fix_matrix.APP_STORE_UPDATES_URL, False)
PRIVACY_SECURITY = ('Open Privacy & Security', _PANE + 'com.apple.settings.PrivacySecurity.extension', False)
SHARING = ('Open Sharing settings', _PANE + 'com.apple.Sharing-Settings.extension', False)
USERS = ('Open Users & Groups', _PANE + 'com.apple.Users-Groups-Settings.extension', False)
LOCK_SCREEN = ('Open Lock Screen settings', _PANE + 'com.apple.Lock-Screen-Settings.extension', False)
LOGIN_ITEMS = ('Open Login Items', _PANE + 'com.apple.LoginItems-Settings.extension', False)

# Where each setting check can be changed by hand.
SETTING_PAGES = {
    'gatekeeper': PRIVACY_SECURITY,
    'filevault': ('Open FileVault settings', _PANE + 'com.apple.settings.PrivacySecurity.extension?FileVault',
                  False),
    'firewall': ('Open Firewall settings', _PANE + 'com.apple.Network-Settings.extension?Firewall', False),
    'stealth': ('Open Firewall settings', _PANE + 'com.apple.Network-Settings.extension?Firewall', False),
    'os-supported': SOFTWARE_UPDATE,
    'pending-updates': SOFTWARE_UPDATE,
    'auto-security': SOFTWARE_UPDATE,
    'auto-check': SOFTWARE_UPDATE,
    'auto-install': SOFTWARE_UPDATE,
    'xprotect-age': SOFTWARE_UPDATE,
    'screen-lock': LOCK_SCREEN,
    'password-hints': LOCK_SCREEN,
    'login-names': LOCK_SCREEN,
    'auto-login': USERS,
    'guest': USERS,
    'daily-admin': USERS,
    'remote-login': SHARING,
    'screen-sharing': SHARING,
    'remote-management': SHARING,
    'file-sharing': SHARING,
    'remote-apple-events': SHARING,
    'internet-sharing': SHARING,
    'backup': ('Open Time Machine settings', _PANE + 'com.apple.Time-Machine-Settings.extension', False),
    'find-my': ('Open Apple Account settings', _PANE + 'com.apple.systempreferences.AppleIDSettings', False),
}

# The product map names the vendor's site in its update text ("from python.org").
_SITE = re.compile(r'\bfrom ((?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[a-z0-9._/-]*[a-z0-9/])?)', re.I)
_CVE_ID = re.compile(r'^CVE-\d{4}-\d{4,}$')
_OPEN_URL = re.compile(r'^open "([^"]+)"$')
# What an Open button may lead to when the text came from a report on disk: the sites
# the product map names, and the settings pages this tool itself links.
MAP_SITES = {m.group(1).lower() for p in matcher.PRODUCTS for m in [_SITE.search(p['update'] or '')] if m}
_KNOWN_PAGES = {fix_matrix.SOFTWARE_UPDATE_URL, fix_matrix.APP_STORE_UPDATES_URL}


def _action(run=(), admin=False, open=None, caution=''):
    return {'run': list(run), 'admin': admin, 'open': open, 'caution': caution}


def plan_action(entry):
    """Run: the entry's brew upgrade. Open: Software Update, the App Store, the
    vendor's site named in the product map's update text, or the first CVE on the NVD site."""
    command = fix_matrix.run_command(entry)
    run = [(entry.get('product') or 'program', command)] if command else []
    if entry.get('method') == 'softwareupdate':
        return _action(run, open=SOFTWARE_UPDATE)
    if entry.get('method') == 'appstore':
        return _action(run, open=APP_STORE)
    # Only the product map's own update text: steps also carry the app's name, which
    # the app's maker chooses ("Zoom from evil.example").
    m = _SITE.search(entry.get('update_hint') or '')
    if m and m.group(1).lower() in MAP_SITES:
        site = m.group(1).lower()
        return _action(run, open=('Open %s' % site.split('/')[0], 'https://' + site, False))
    cves = [c for c in entry.get('cves') or [] if _CVE_ID.match(c)]
    if cves:
        return _action(run, open=('Open %s' % cves[0], NVD_CVE_URL + cves[0], False))
    return _action(run)


def run_all_action(plan):
    """Every Homebrew update in the plan, one after another."""
    return _action(fix_matrix.brew_steps(plan),
                   caution='Casks of apps that are open may ask you to quit them first.')


def setting_action(check):
    run, page = [], SETTING_PAGES.get(check.get('id'))
    for command in check.get('commands') or []:
        m = _OPEN_URL.match(command.strip())
        if m:
            if m.group(1) in _KNOWN_PAGES:
                page = page or ('Open System Settings', m.group(1), False)
        else:
            run.append((check.get('title') or 'Change the setting', command))
    admin = any(c.lstrip().startswith('sudo ') for _label, c in run)
    return _action(run, admin=admin, open=page, caution=check.get('caution') or '')


def package_action(finding):
    # Rebuilt from the id: the report JSON on disk could carry any url, file:// included.
    vid = finding.get('id') or ''
    if not packages.OSV_ID.match(vid):
        return _action()
    return _action(open=('Open advisory', packages.OSV_PAGE + vid, False))


def virus_action(finding):
    title = finding.get('title') or ''
    if title.startswith('ClamAV detection') and finding.get('detail') and os.path.exists(finding['detail']):
        return _action(open=('Show in Finder', finding['detail'], True))
    return _action(open=PRIVACY_SECURITY)


def malware_action(finding):
    path = finding.get('path') or ''
    if path and os.path.exists(path):
        # Reveal only selects the file in Finder; nothing is opened or run.
        return _action(open=('Show in Finder', path, True))
    if finding.get('category') == 'Autorun':
        return _action(open=LOGIN_ITEMS)
    return _action()


# ------------------------------------------------------------------- macOS --
def shell_script(title, steps):
    """A script that shows each command before it runs it."""
    title = macutil.strip_invisible(title)
    lines = ['#!/bin/bash', "printf '\\033]0;%%s\\007' %s" % sh_quote('MacVulCheck: ' + title),
             'echo %s' % sh_quote('MacVulCheck: ' + title)]
    for i, (label, command) in enumerate(steps, 1):
        label = macutil.strip_invisible(label)
        head = '[%d/%d] %s' % (i, len(steps), label) if len(steps) > 1 else label
        lines += ['echo', 'echo %s' % sh_quote(head), 'echo %s' % sh_quote('> ' + command), command]
    lines += ['echo', 'echo %s' % sh_quote(
        'Finished. Read the output above, then run the check again in MacVulCheck to confirm.')]
    # The script deletes itself so fix scripts do not pile up in the temp folder.
    lines.append('rm -f "$0"; rmdir "$(dirname "$0")" 2>/dev/null')
    return '\n'.join(lines) + '\n'


def run_in_terminal(title, steps):
    """Open a Terminal window that runs the steps and stays open. sudo asks
    for the password there. Returns (started, message)."""
    # A fresh private folder: with TMPDIR=/tmp a fixed folder name could be made
    # or swapped by another user before Terminal runs the script (often with sudo).
    folder = tempfile.mkdtemp(prefix='MacVulCheck-')
    path = os.path.join(folder, 'fix-%s.command' % datetime.now().strftime('%Y%m%d-%H%M%S'))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRWXU)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(shell_script(title, steps))
    return _open(['-a', 'Terminal', path])


def _open(args):
    try:
        p = subprocess.run([macutil.tool('open')] + args, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    if p.returncode != 0:
        return False, (p.stderr.decode('utf-8', 'replace').strip() or 'open failed')[:300]
    return True, ''


def open_target(target):
    """Open a (label, URL or path, reveal) target. Returns (started, message)."""
    _label, where, reveal = target
    return _open(['-R', where] if reveal else [where])
