"""macOS helpers: command runner, property lists, preferences, console colors."""
import json
import os
import shutil
import plistlib
import xml.parsers.expat
import re
import subprocess
import unicodedata
import sys


def is_mac():
    return sys.platform == 'darwin'


def is_frozen():
    return bool(getattr(sys, 'frozen', False))


def app_home():
    """The folder that holds data/ and reports/. From source that is the
    project folder. The packaged app uses ~/Library/Application Support/MacVulCheck:
    an .app bundle must not write into itself (it would break its signature),
    and one in /Applications is not writable for a normal user anyway."""
    if not is_frozen():
        return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    home = os.path.join(os.path.expanduser('~'), 'Library', 'Application Support', 'MacVulCheck')
    iocs = os.path.join(home, 'data', 'iocs.json')
    if not os.path.exists(iocs):
        # The app carries the empty known-bad hash list; copy it out once so it can be edited.
        os.makedirs(os.path.dirname(iocs), exist_ok=True)
        bundled = os.path.join(getattr(sys, '_MEIPASS', ''), 'data', 'iocs.json')
        if os.path.exists(bundled):
            with open(bundled, 'rb') as src, open(iocs, 'wb') as dst:
                dst.write(src.read())
    return home


def is_root():
    return hasattr(os, 'geteuid') and os.geteuid() == 0


# Full paths: a security tool must never run a same-named program planted
# earlier on PATH.
TOOLS = {
    'sw_vers': '/usr/bin/sw_vers', 'system_profiler': '/usr/sbin/system_profiler',
    'defaults': '/usr/bin/defaults', 'codesign': '/usr/bin/codesign', 'spctl': '/usr/sbin/spctl',
    'csrutil': '/usr/bin/csrutil', 'fdesetup': '/usr/bin/fdesetup', 'ps': '/bin/ps',
    'launchctl': '/bin/launchctl', 'scutil': '/usr/sbin/scutil', 'profiles': '/usr/bin/profiles',
    'dscl': '/usr/bin/dscl', 'sysadminctl': '/usr/sbin/sysadminctl', 'xprotect': '/usr/bin/xprotect',
    'socketfilterfw': '/usr/libexec/ApplicationFirewall/socketfilterfw', 'crontab': '/usr/bin/crontab',
    'softwareupdate': '/usr/sbin/softwareupdate', 'kextstat': '/usr/sbin/kextstat',
    'systemextensionsctl': '/usr/bin/systemextensionsctl', 'pwpolicy': '/usr/bin/pwpolicy',
    'xattr': '/usr/bin/xattr', 'pmset': '/usr/bin/pmset', 'sysctl': '/usr/sbin/sysctl',
    'osascript': '/usr/bin/osascript', 'open': '/usr/bin/open', 'mdfind': '/usr/bin/mdfind',
    'networksetup': '/usr/sbin/networksetup', 'id': '/usr/bin/id', 'log': '/usr/bin/log',
}


def tool(name):
    path = TOOLS.get(name, name)
    return path if os.path.exists(path) else ''


# "brew info" otherwise sends analytics and may update itself, which a check
# (above all one run with --no-network) must not do.
_ENV = dict(os.environ, HOMEBREW_NO_ANALYTICS='1', HOMEBREW_NO_AUTO_UPDATE='1', HOMEBREW_NO_ENV_HINTS='1')


_CODESIGN_WORKS = []
CODESIGN_CONTROL = '/bin/ls'


def codesign_works():
    """False when codesign rejects even an Apple binary, as it does inside some
    sandboxes. There other system tools (xprotect status) misreport too."""
    if not _CODESIGN_WORKS:
        ok, _out, _err = run(['codesign', '--verify', '--strict', CODESIGN_CONTROL], timeout=30)
        _CODESIGN_WORKS.append(bool(ok) or not os.path.exists(CODESIGN_CONTROL))
    return _CODESIGN_WORKS[0]


def which_trusted(name):
    """shutil.which, but only from a folder other users cannot write to:
    PATH can name ~/bin or '.', and the checks run these tools as you."""
    found = shutil.which(name)
    if not found:
        return ''
    try:
        st = os.stat(os.path.dirname(os.path.realpath(found)))
    except OSError:
        return ''
    if st.st_mode & 0o022 or st.st_uid not in (0, os.getuid()):
        return ''
    return found


def run(args, timeout=60, input_bytes=None):
    """Run a program. Returns (ok, stdout_text, stderr_text); never raises."""
    if not args or not args[0]:
        return False, '', 'program not found'
    exe = tool(args[0]) if not os.path.isabs(args[0]) else args[0]
    if not exe:
        return False, '', '%s not found' % args[0]
    try:
        p = subprocess.run([exe] + list(args[1:]), input=input_bytes,
                           stdin=None if input_bytes is not None else subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, env=_ENV)
    except subprocess.TimeoutExpired:
        return False, '', '%s timed out after %ss' % (os.path.basename(exe), timeout)
    except OSError as e:
        return False, '', str(e)
    return (p.returncode == 0, p.stdout.decode('utf-8', 'replace').strip(),
            p.stderr.decode('utf-8', 'replace').strip())


def run_json(args, timeout=120):
    """Run a program that prints JSON. Returns the parsed value or None."""
    ok, out, _err = run(args, timeout)
    if not out:
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


def read_plist(path):
    """A property list file (XML or binary) as a dict, or {} when unreadable."""
    try:
        with open(path, 'rb') as f:
            data = plistlib.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, plistlib.InvalidFileException, xml.parsers.expat.ExpatError, ValueError, TypeError,
            AttributeError, OverflowError):
        return {}


def read_plist_list(path):
    """A property list file whose top level is an array, or []."""
    try:
        with open(path, 'rb') as f:
            data = plistlib.load(f)
        return data if isinstance(data, list) else []
    except (OSError, plistlib.InvalidFileException, xml.parsers.expat.ExpatError, ValueError, TypeError,
            AttributeError, OverflowError):
        return []


def pref(domain, key, default=None):
    """One preference value read straight from its plist file (no cfprefsd),
    or default. domain is a full path without .plist, such as
    /Library/Preferences/com.apple.SoftwareUpdate."""
    return read_plist(domain + '.plist').get(key, default)


def defaults_read(domain, key):
    """The same value through "defaults read", which sees managed (MDM) values
    and the preference cache. Returns the text, or None when not set."""
    ok, out, _err = run(['defaults', 'read', domain, key], timeout=15)
    return out if ok else None


def as_bool(value):
    """1/0, true/false, YES/NO as a bool; None when not set or unclear."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    text = str(value).strip().lower()
    if text in ('1', 'true', 'yes', 'on'):
        return True
    if text in ('0', 'false', 'no', 'off'):
        return False
    return None


def clean_name(text):
    """A display name without invisible format characters: WhatsApp's starts with U+200E."""
    return ''.join(c for c in str(text) if unicodedata.category(c) != 'Cf').strip()


def bundle_info(app_path):
    """Name, version and bundle id of an .app from its Info.plist."""
    info = read_plist(os.path.join(app_path, 'Contents', 'Info.plist'))
    name = (info.get('CFBundleDisplayName') or info.get('CFBundleName') or
            os.path.splitext(os.path.basename(app_path.rstrip('/')))[0])
    version = str(info.get('CFBundleShortVersionString') or info.get('CFBundleVersion') or '').strip()
    return {'name': clean_name(name), 'version': version,
            'bundle_id': str(info.get('CFBundleIdentifier') or ''),
            'executable': str(info.get('CFBundleExecutable') or '')}


_TEAM = re.compile(r'^(?:Developer ID Application|Apple Development|Apple Distribution|Mac Developer'
                   r'|3rd Party Mac Developer Application): (.+?)(?: \(([A-Z0-9]{10})\))?$')


def signer_name(authority):
    """'Developer ID Application: Google LLC (EQHXZ8M8AV)' -> 'Google LLC'."""
    m = _TEAM.match((authority or '').strip())
    if m:
        return m.group(1)
    if (authority or '').strip() in ('Software Signing', 'Apple Code Signing Certification Authority'):
        return 'Apple'
    return ''


# ---------------------------------------------------------------- console ----
_COLORS = {
    'reset': '\x1b[0m', 'bold': '\x1b[1m', 'red': '\x1b[31m',
    'green': '\x1b[32m', 'yellow': '\x1b[33m', 'blue': '\x1b[34m',
    'cyan': '\x1b[36m', 'gray': '\x1b[90m',
}
_use_color = False


def enable_color():
    """Turn on ANSI colors when stdout is a terminal."""
    global _use_color
    if os.environ.get('NO_COLOR') or not sys.stdout.isatty():
        return
    _use_color = True


def c(text, color):
    if not _use_color or color not in _COLORS:
        return str(text)
    return _COLORS[color] + str(text) + _COLORS['reset']
