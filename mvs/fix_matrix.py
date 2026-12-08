"""Turn findings into something a person can act on.

Two views of the same data:

  * the fix matrix: one row per finding (a CVE in one program), worst first, with the action that closes it
  * the fix plan: one entry per product, because one update usually closes
    many CVEs at once

plus a shell script that carries out the plan.
"""
import re

from . import SEVERITY_ORDER, plural
from .versioncmp import compare_versions, version_key

_BREW_NAME = re.compile(r'[a-z0-9][a-z0-9.+@_\-/]*')
SOFTWARE_UPDATE_URL = 'x-apple.systempreferences:com.apple.Software-Update-Settings.extension'
APP_STORE_UPDATES_URL = 'macappstore://showUpdatesPage'


def brew_command(formula='', cask=''):
    if cask:
        return 'brew upgrade --cask %s' % cask
    return 'brew upgrade %s' % formula


def is_brew_update(entry):
    """A plan entry Homebrew updates; name-only matches are never run."""
    return entry.get('method') == 'brew' and entry.get('confidence') != 'name'


def brew_names(formula, cask):
    """(formula, cask), each '' unless it is a plain Homebrew name. Both end up in
    shell commands, and a snapshot from another Mac (--inventory) or a report read
    back from disk can carry anything."""
    def checked(name):
        return name if isinstance(name, str) and _BREW_NAME.fullmatch(name) else ''
    return checked(formula), checked(cask)


def run_command(entry):
    """The brew command a Run button may start for this entry, or ''. Rebuilt from
    the checked names rather than taken from entry['command'], since the window
    also shows plans read back from report files."""
    formula, cask = brew_names(entry.get('brew'), entry.get('cask'))
    return brew_command(formula, cask) if is_brew_update(entry) and (formula or cask) else ''


def brew_steps(plan):
    """(program, brew command) for every plan entry Homebrew updates."""
    steps = [(e.get('product') or 'program', run_command(e)) for e in plan]
    return [(name, command) for name, command in steps if command]


def combined_command(plan):
    """Every Homebrew update in the plan as one line: one "brew upgrade" for
    the formulae and one for the casks. ';' rather than '&&', so a cask that
    fails does not stop the formulae."""
    names = [brew_names(e.get('brew'), e.get('cask')) for e in plan if is_brew_update(e)]
    formulae = [formula for formula, cask in names if formula and not cask]
    casks = [cask for _formula, cask in names if cask]
    calls = []
    if formulae:
        calls.append('brew upgrade %s' % ' '.join(dict.fromkeys(formulae)))
    if casks:
        calls.append('brew upgrade --cask %s' % ' '.join(dict.fromkeys(casks)))
    return '; '.join(calls)


def severity_rank(severity):
    """4 for Critical down to 1 for Low, 0 for anything else: higher is worse."""
    return max(0, 4 - SEVERITY_ORDER.get(severity, 4))


def sort_key(f):
    return (not f.get('kev'), -severity_rank(f.get('severity')),
            -(f.get('cvss_score') or 0), f.get('cve_id') or '')


def priority(f):
    if f.get('kev'):
        return 'Now'
    return {4: 'Now', 3: 'Soon', 2: 'Planned'}.get(severity_rank(f.get('severity')), 'Low')


# "a2" and "b1" need their number: OpenSSL's 1.1.1b is a release.
_PRE_RELEASE = re.compile(r'^v?(\d+(?:\.\d+)*)[-.]?(?:(?:a|b)\d+|(?:rc|alpha|beta|pre)[.-]?\d*)$', re.I)


def action_for(f):
    fixed = f.get('fixed_in') or ''
    what = 'macOS' if f.get('component') == 'os' else f.get('product') or 'the product'
    if f.get('component') == 'os':
        if fixed and f.get('fix_exact'):
            text = 'Update macOS to %s or later (Software Update).' % fixed
        else:
            text = 'Install the latest macOS update from Software Update.'
    elif fixed and f.get('fix_exact'):
        pre = _PRE_RELEASE.match(fixed)
        if pre:
            # "Update Python to 3.16.0a2" would point people at an alpha.
            text = 'Update %s to %s or later (the fix first shipped in pre-release %s).' % (
                what, pre.group(1), fixed)
        else:
            text = 'Update %s to %s or later.' % (what, fixed)
    elif fixed:
        text = 'Update %s to a version %s.' % (what, fixed.replace('after', 'newer than'))
    else:
        text = 'No fixed version is on record. Update %s to the current release and read the advisory.' % what
    if f.get('kev'):
        text += ' Exploited in real attacks (CISA KEV%s).' % (
            ', remediation due ' + f['kev_due'] if f.get('kev_due') else '')
    return text


PLAN_GROUPS = (('brew', 'Update with Homebrew'), ('appstore', 'Update through the App Store'),
               ('softwareupdate', 'Update through Software Update'), ('manual', 'Update by hand'),
               ('name', 'Matched by name only: check before acting'))


def plan_groups(plan):
    """Plan entries grouped by how they are updated: [(title, entries)], empty groups left out."""
    buckets = {key: [] for key, _ in PLAN_GROUPS}
    for p in plan:
        key = 'name' if p.get('confidence') == 'name' else p.get('method')
        buckets.get(key, buckets['manual']).append(p)
    return [(title, buckets[key]) for key, title in PLAN_GROUPS if buckets[key]]


def build_matrix(findings):
    """One row per finding, most urgent first."""
    rows = []
    for f in sorted(findings, key=sort_key):
        row = dict(f)
        row['priority'] = priority(f)
        row['action'] = action_for(f)
        rows.append(row)
    return rows


def _line(version, depth):
    return [int(n) for n in re.findall(r'\d+', version or '')][:depth]


def build_plan(findings):
    """One entry per product."""
    groups = {}
    for f in findings:
        # Two copies of one app (/Applications and ~/Applications) are two
        # installs to update, each with its own CVE count.
        groups.setdefault((f.get('component'), f.get('product'), f.get('installed_version'),
                           f.get('path') or '', f.get('source') or ''), []).append(f)
    plan = []
    for (component, product, installed, _path, _source), items in groups.items():
        items.sort(key=sort_key)
        first = items[0]
        depth = first.get('line_depth') or 1
        exact = [f['fixed_in'] for f in items if f.get('fix_exact') and f.get('fixed_in')]
        same = [v for v in exact if _line(v, depth) == _line(installed, depth)]
        if same or not _pinned(first, depth):
            target = _max_version(same or exact)
            later = _max_version(exact) if same else ''
        else:
            # Updating python@3.15 or a python.org 3.15 install stays on 3.15,
            # so a fix only in a newer line is a move, not an update.
            target, later = '', _max_version(exact)
        if later and compare_versions(later, target) <= 0:
            later = ''
        later_count = sum(1 for v in exact if _line(v, depth) != _line(installed, depth)) if later else 0
        no_fix = sum(1 for f in items if not f.get('fix_exact'))
        entry = {
            'component': component, 'product': product, 'installed_version': installed,
            'cve_count': len(items),
            'kev_count': sum(1 for f in items if f.get('kev')),
            'worst_severity': max((f.get('severity') or 'Unknown' for f in items),
                                  key=severity_rank),
            'confidence': 'name' if first.get('confidence') == 'name' else 'mapped',
            'target_version': target, 'later_line_version': later,
            'later_line_count': later_count, 'no_fixed_version_count': no_fix,
            'cves': [f['cve_id'] for f in items],
            'source': first.get('source') or '', 'path': first.get('path') or '',
            'method': 'manual', 'command': '', 'steps': [],
        }
        _fill_method(entry, first)
        plan.append(entry)
    plan.sort(key=lambda e: (e['confidence'] == 'name', not e['kev_count'],
                             -severity_rank(e['worst_severity']), -e['cve_count']))
    return plan


def _pinned_formula(formula, depth):
    """python@3.15 holds one line; openssl@3 follows every 3.x release."""
    return len(re.findall(r'\d+', formula.split('@', 1)[1])) >= depth


def _pinned(finding, depth):
    """True for an install tied to one release line: python@3.15, Python 3.15 (python.org)."""
    if '@' in (finding.get('brew') or ''):
        return _pinned_formula(finding['brew'], depth)
    line = '.'.join(str(n) for n in _line(finding.get('installed_version'), depth))
    return depth >= 2 and bool(line) and re.search(r'(?<![\d.])%s(?![\d.])' % re.escape(line),
                                                   finding.get('product') or '') is not None


def _max_version(versions):
    return max(versions, key=version_key, default='')


def _line_note(n, version, what, tail):
    return '%d of these CVEs %s fixed only in %s, a newer %s. %s.' % (
        n, 'is' if n == 1 else 'are', version, what, tail)


def _updates_with_macos(entry, first):
    return entry['component'] == 'os' or (first.get('source') != 'mas' and entry['product'] == 'Safari'
                                          and (first.get('path') or '').startswith('/Applications/Safari'))


def _fill_softwareupdate(entry):
    steps = entry['steps']
    entry['method'] = 'softwareupdate'
    entry['command'] = 'open "%s"' % SOFTWARE_UPDATE_URL
    steps.append('Open System Settings > General > Software Update and install what it offers, '
                 'then restart.')
    steps.append('Or in Terminal: sudo softwareupdate --install --all --restart')
    if entry['component'] != 'os':
        steps.append('Safari is updated together with macOS.')
    if entry['target_version']:
        steps.append('Done when %s shows %s or higher.' % (
            'About This Mac' if entry['component'] == 'os' else 'Safari > About Safari',
            entry['target_version']))
    if entry['component'] == 'os' and entry['later_line_version']:
        entry['line_note'] = _line_note(entry['later_line_count'], 'macOS ' + entry['later_line_version'],
                                        'major release', 'Plan the upgrade')
        steps.append(entry['line_note'])


def _fill_method(entry, first):
    if _updates_with_macos(entry, first):
        _fill_softwareupdate(entry)
        return
    steps = entry['steps']
    goal = ('to %s or later' % entry['target_version'] if entry['target_version']
            else 'to the current release')
    if entry['confidence'] == 'name':
        steps.append('This match was made by name only. Open the CVE and confirm it is about '
                     'this program before acting.')
    formula, cask = brew_names(first.get('brew'), first.get('cask'))
    if formula or cask:
        entry['method'] = 'brew'
        entry['brew'], entry['cask'] = formula, cask
        entry['command'] = brew_command(formula, cask)
        steps.append('Run its command (in the Commands list) in Terminal. It updates %s %s.'
                     % (entry['product'], goal))
        if cask:
            steps.append('If Homebrew reports it already up to date, the app has updated itself; '
                         'use its own updater instead.')
    elif first.get('source') == 'mas':
        entry['method'] = 'appstore'
        entry['command'] = 'open "%s"' % APP_STORE_UPDATES_URL
        steps.append('Open the App Store, choose Updates, and update %s %s.' % (entry['product'], goal))
    hint = first.get('update_hint') or ''
    if hint and entry['method'] != 'appstore':
        steps.append(hint)
        entry['update_hint'] = hint
    elif entry['method'] == 'manual':
        steps.append('Update %s %s from the vendor\'s site or its built-in updater.'
                     % (entry['product'], goal))
    if entry['later_line_version']:
        move = ''
        depth = first.get('line_depth') or 1
        if '@' in formula and _pinned_formula(formula, depth):
            move = ' (brew install %s@%s)' % (formula.split('@')[0], '.'.join(
                str(n) for n in _line(entry['later_line_version'], depth)))
        entry['line_note'] = _line_note(entry['later_line_count'], entry['later_line_version'],
                                        'release line', 'Plan the move to that line' + move)
        steps.append(entry['line_note'])
    if entry['no_fixed_version_count']:
        n = entry['no_fixed_version_count']
        steps.append('%s no exact fixed version on record: read %s.' % (
            '1 CVE has' if n == 1 else '%d CVEs have' % n, 'its advisory' if n == 1 else 'their advisories'))


# ------------------------------------------------------------ fix script ----
def _comment(text):
    return '# ' + re.sub(r'[\r\n]+', ' ', text)


def sh_quote(text):
    """text as one single-quoted bash word."""
    return "'%s'" % text.replace("'", "'\\''")


def render_fix_script(plan, hardening=(), generated=''):
    """Shell script that applies the plan. Software updates run; changes to
    system settings are written commented out, to be enabled one by one."""
    out = [
        '#!/bin/bash',
        '# MacVulCheck fix plan' + (', generated ' + generated if generated else ''),
        '# Review before running: bash fix-plan-<time>.sh',
        '# Part 1 updates software through Homebrew and opens the App Store and',
        '# Software Update where those do the update. Part 2 lists setting changes;',
        '# each is commented out. Remove the "#" in front of the ones you want.',
        '',
        '# ---- Part 1: updates ----',
    ]
    if plan is None:
        out.append('# Software was not checked in this run.')
    opened = set()
    for e in plan or ():
        if e['confidence'] == 'name':
            continue
        out.append('')
        out.append(_comment('%s %s: %s, worst %s%s' % (
            e['product'], e['installed_version'], plural(e['cve_count'], 'CVE'), e['worst_severity'],
            ', %d exploited in real attacks' % e['kev_count'] if e['kev_count'] else '')))
        if e.get('line_note') and e['method'] != 'manual':
            # Updating stays on the installed line; say what that leaves open.
            out.append(_comment(e['line_note']))
        if e['method'] == 'brew':
            out.append('echo %s' % sh_quote('Updating ' + e['product']))
            out.append(e['command'])
        elif e['method'] in ('appstore', 'softwareupdate'):
            where = 'the App Store' if e['method'] == 'appstore' else 'Software Update'
            # macOS and Safari both update through Software Update: open it once.
            if e['command'] in opened:
                out.append(_comment('%s is already opened above; it updates this too.' % where))
                continue
            opened.add(e['command'])
            out.append('echo %s' % sh_quote('Opening %s for %s' % (where, e['product'])))
            out.append(e['command'])
        else:
            out.append('# No Homebrew or App Store package for this one. Do it by hand:')
            out.extend(_comment('  ' + s) for s in e['steps'])
    todo = [h for h in hardening or () if h.get('status') in ('fail', 'warn') and h.get('commands')]
    out += ['', '# ---- Part 2: settings (commented out on purpose) ----']
    if hardening is None:
        out.append('# Settings were not checked in this run.')
    elif not todo:
        out.append('# Nothing to change.')
    for h in todo:
        out.append('')
        out.append(_comment('[%s] Goal: %s' % (h.get('severity', ''), h.get('title', ''))))
        if h.get('caution'):
            out.append(_comment('Caution: ' + h['caution']))
        out.extend('# ' + cmd for cmd in h['commands'])
    out.append('')
    return '\n'.join(out)


def write_fix_script(path, plan, hardening=(), generated=''):
    from .report import new_file  # report imports this module
    with new_file(path, encoding='utf-8', newline='\n') as f:
        f.write(render_fix_script(plan, hardening, generated))
    return path
