"""macOS helpers: command runner, property lists, preferences, console colors, and file
reads and writes that stay safe in folders other accounts can change (and, under sudo,
in the user's own)."""
import json
import os
import shutil
import stat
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
            with open(bundled, 'rb') as src, new_file(iocs, binary=True) as dst:
                dst.write(src.read())
    return home


def user_link(path):
    """The first part of path that is a symlink not owned by root, or a file with a
    second hard link, or ''. /var, /tmp and /etc are symlinks too, but root's. The hard
    link counts whoever owns it: a user can hard-link a file of root's, such as
    /etc/sudoers, into a folder of their own."""
    current = ''
    for part in os.path.abspath(path).split('/')[1:]:
        current += '/' + part
        try:
            st = os.lstat(current)
        except OSError:
            return ''
        if stat.S_ISLNK(st.st_mode) and st.st_uid != 0:
            return current
        if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
            return current
    return ''


def refuse_user_links(path):
    """Run as root, refuse a path that goes through a link its user could have planted:
    the data and reports folders are the user's, so a linked folder or file would let
    them aim root's writes at /etc or /Library."""
    if is_root():
        link = user_link(path)
        if link:
            raise OSError('%s is a link another account could have made; not writing through it as root'
                          % link)


def new_file(path, binary=False, perms=0o666, **kwargs):
    """open(path, 'w') that replaces whatever is at path instead of writing through it.
    A check run as root (sudo) can write into a folder its user controls, where a
    link planted under the file's name would otherwise make root overwrite its target."""
    refuse_user_links(os.path.dirname(os.path.abspath(path)))
    if os.path.lexists(path) and not os.path.isdir(path):
        os.unlink(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), perms)
    return os.fdopen(fd, 'wb' if binary else 'w', **kwargs)


def load_json(path, max_size=64 << 20, named=False):
    """json.load of a regular file at most max_size bytes. JSON nested too deep to
    parse is a ValueError like any other bad file, not a RecursionError that ends
    the run: the files read this way sit in folders their user can write. named: the
    person gave this path themselves, so it is opened as given, a pipe included
    (--inventory /dev/stdin), with no size limit."""
    opened = open(path, encoding='utf-8') if named else \
        open_regular(path, binary=False, max_size=max_size, encoding='utf-8')
    with opened as f:
        try:
            return json.load(f)
        except RecursionError as e:
            raise ValueError('%s is nested too deeply to read' % path) from e
        except MemoryError as e:
            raise ValueError('%s is too large to read' % path) from e


def load_json_dict(path):
    """A JSON file whose top level is an object, or {} when it is missing, unreadable
    or something else."""
    try:
        data = load_json(path)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def open_regular(path, binary=True, max_size=None, **kwargs):
    """open(path) for reading that refuses anything but a regular file. Opening a
    named pipe planted where the scan looks (any user can make one in /tmp or
    /Users/Shared) would otherwise wait forever."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError('%s is not a regular file' % path)
        if max_size is not None and st.st_size > max_size:
            raise OSError('%s is larger than %d bytes' % (path, max_size))
    except OSError:
        os.close(fd)
        raise
    return os.fdopen(fd, 'rb' if binary else 'r', **kwargs)


def is_root():
    return hasattr(os, 'geteuid') and os.geteuid() == 0


# Full paths: a security tool must never run a same-named program planted
# earlier on PATH.
TOOLS = {
    'sw_vers': '/usr/bin/sw_vers', 'system_profiler': '/usr/sbin/system_profiler',
    'codesign': '/usr/bin/codesign', 'spctl': '/usr/sbin/spctl',
    'csrutil': '/usr/bin/csrutil', 'fdesetup': '/usr/bin/fdesetup', 'ps': '/bin/ps',
    'launchctl': '/bin/launchctl', 'scutil': '/usr/sbin/scutil', 'profiles': '/usr/bin/profiles',
    'dscl': '/usr/bin/dscl', 'sysadminctl': '/usr/sbin/sysadminctl', 'xprotect': '/usr/bin/xprotect',
    'crontab': '/usr/bin/crontab', 'softwareupdate': '/usr/sbin/softwareupdate',
    'osascript': '/usr/bin/osascript', 'open': '/usr/bin/open', 'id': '/usr/bin/id', 'log': '/usr/bin/log',
    'security': '/usr/bin/security',
}


def tool(name):
    """The absolute path of a system tool, or '' when it is unknown or missing. A name
    outside TOOLS is never looked up on PATH or in the current folder."""
    path = TOOLS.get(name, '')
    return path if path and os.path.exists(path) else ''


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


# RecursionError: a binary plist nested thousands of levels deep, which any app or
# launch agent file can be.
_PLIST_ERRORS = (OSError, plistlib.InvalidFileException, xml.parsers.expat.ExpatError, ValueError, TypeError,
                 AttributeError, OverflowError, RecursionError, MemoryError)
# Real Info.plist and launchd files are KB.
_PLIST_MAX = 16 << 20


def load_plist(path, kind=dict):
    """A property list file (XML or binary) whose top level is a kind, or None when
    it is unreadable or of another type."""
    try:
        with open_regular(path, max_size=_PLIST_MAX) as f:
            data = plistlib.load(f)
    except _PLIST_ERRORS:
        return None
    return data if isinstance(data, kind) else None


def read_plist(path):
    """A property list file as a dict, or {} when unreadable."""
    plist = load_plist(path)
    return {} if plist is None else plist


def read_plist_list(path):
    """A property list file whose top level is an array, or []."""
    plist = load_plist(path, list)
    return [] if plist is None else plist


def pref(domain, key, default=None):
    """One preference value read straight from its plist file (no cfprefsd),
    or default. domain is a full path without .plist, such as
    /Library/Preferences/com.apple.SoftwareUpdate."""
    return read_plist(domain + '.plist').get(key, default)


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


def strip_invisible(text):
    """A display name without invisible format characters (WhatsApp's starts with U+200E)
    or control characters (a terminal escape in a name could redraw what Terminal shows)."""
    text = ''.join(c for c in str(text) if unicodedata.category(c) != 'Cf')
    if any(unicodedata.category(c) == 'Cc' for c in text):
        # A tab or line break between words is a space ("Google\nChrome" is Google Chrome).
        text = ' '.join(''.join(' ' if unicodedata.category(c) == 'Cc' else c for c in text).split())
    return text.strip()


def bundle_info(app_path):
    """Name, version and bundle id of an .app from its Info.plist."""
    info = read_plist(os.path.join(app_path, 'Contents', 'Info.plist'))
    name = (info.get('CFBundleDisplayName') or info.get('CFBundleName') or
            os.path.splitext(os.path.basename(app_path.rstrip('/')))[0])
    version = strip_invisible(str(info.get('CFBundleShortVersionString') or info.get('CFBundleVersion') or ''))
    return {'name': strip_invisible(name), 'version': version,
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
