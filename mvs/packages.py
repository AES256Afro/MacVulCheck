"""Python and Node packages installed for the whole Mac, checked against OSV.

Advisories for PyPI and npm packages are filed per package ecosystem (GitHub
advisories, PyPA, OSV), mostly without the NVD CPE names the CVE matcher
uses, so these packages are looked up on osv.dev instead. Only on request
(--packages): the lookup sends each package's name and version to osv.dev.

Read: site-packages of python.org Python, Homebrew Python and the user's own
(pip install --user), and the global node_modules of Homebrew and npm. Project
folders and virtual environments are not read; they belong to their projects.
"""
import functools
import glob
import json
import os
import re

from . import netutil
from .versioncmp import compare_versions

OSV_BATCH = 'https://api.osv.dev/v1/querybatch'
OSV_VULN = 'https://api.osv.dev/v1/vulns/'
OSV_PAGE = 'https://osv.dev/vulnerability/'
# osv.dev takes up to 1000 queries in one batch; each record is one more request.
_BATCH = 500
MAX_DETAILS = 300

_HOME = os.path.expanduser('~')
PYTHON_DIRS = ('/Library/Frameworks/Python.framework/Versions/*/lib/python*/site-packages',
               '/opt/homebrew/lib/python3*/site-packages',
               '/usr/local/lib/python3*/site-packages',
               _HOME + '/Library/Python/*/lib/python/site-packages')
NODE_DIRS = ('/opt/homebrew/lib/node_modules', '/usr/local/lib/node_modules',
             _HOME + '/.npm-global/lib/node_modules')

# Names in these folder names have '-' escaped to '_', so the first '-' ends the name;
# old egg-info names add the Python version (six-1.16.0-py3.9.egg-info).
_DIST_INFO = re.compile(r'^(?P<name>[^-]+)-(?P<version>[^-]+)(?:-py\d[^-]*)?\.(dist-info|egg-info)$')
# OSV ids go into a URL path; anything else in a server answer is left out.
OSV_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,100}$')
_GHSA_SEVERITY = {'CRITICAL': 'Critical', 'HIGH': 'High', 'MODERATE': 'Medium', 'MEDIUM': 'Medium',
                  'LOW': 'Low'}


def pypi_name(name):
    """PEP 503 form, the one OSV files PyPI packages under."""
    return re.sub(r'[-_.]+', '-', name).lower()


def python_packages(patterns=PYTHON_DIRS):
    out = []
    for folder in sorted({f for p in patterns for f in glob.glob(p)}):
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for entry in names:
            m = _DIST_INFO.match(entry)
            if m:
                out.append({'ecosystem': 'PyPI', 'name': pypi_name(m.group('name')),
                            'version': m.group('version'), 'location': folder})
    return _dedupe(out)


def node_packages(folders=NODE_DIRS):
    out = []
    for folder in folders:
        try:
            entries = sorted(os.listdir(folder))
        except OSError:
            continue
        for entry in entries:
            # Scoped packages (@scope/name) sit one folder deeper.
            subs = [os.path.join(entry, s) for s in _listdir(os.path.join(folder, entry))] \
                if entry.startswith('@') else [entry]
            for sub in subs:
                info = _read_json(os.path.join(folder, sub, 'package.json'))
                if isinstance(info.get('name'), str) and isinstance(info.get('version'), str):
                    out.append({'ecosystem': 'npm', 'name': info['name'], 'version': info['version'],
                                'location': folder})
    return _dedupe(out)


def _listdir(path):
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


def _read_json(path):
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _dicts(value):
    """The dict entries of a list from a server answer; anything else is skipped."""
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _text(value):
    return value if isinstance(value, str) else ''


def _dedupe(packages):
    seen, out = set(), []
    for p in packages:
        key = (p['ecosystem'], p['name'], p['version'])
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _post(url, body):
    return netutil.http_post_json(url, body, timeout=60)


def _get(url):
    return netutil.http_get_json(url, timeout=60)


def query(packages, post=_post):
    """{index into packages: [OSV ids]} for the packages with known vulnerabilities."""
    hits = {}
    for start in range(0, len(packages), _BATCH):
        chunk = packages[start:start + _BATCH]
        answer = post(OSV_BATCH, {'queries': [
            {'package': {'name': p['name'], 'ecosystem': p['ecosystem']}, 'version': p['version']}
            for p in chunk]})
        results = answer.get('results') if isinstance(answer, dict) else None
        for i, result in enumerate(results if isinstance(results, list) else []):
            vulns = _dicts(result.get('vulns')) if isinstance(result, dict) else []
            ids = [v['id'] for v in vulns if OSV_ID.match(_text(v.get('id')))]
            if ids and i < len(chunk):
                hits[start + i] = ids
    return hits


def severity(record):
    """GitHub's rating when the record carries one; OSV's own CVSS vectors need a
    calculator this tool does not have, so other records are Unknown."""
    specific = record.get('database_specific')
    rating = _text(specific.get('severity') if isinstance(specific, dict) else '').upper()
    return _GHSA_SEVERITY.get(rating, 'Unknown')


def affected_ranges(record, package):
    """[introduced, fixed, last_affected] for this package in an OSV record, '' where
    a bound is missing. GIT ranges are left out: their bounds are commit ids."""
    out = []
    for affected in _dicts(record.get('affected')):
        pkg = affected.get('package') if isinstance(affected.get('package'), dict) else {}
        if pkg.get('ecosystem') != package['ecosystem']:
            continue
        name = _text(pkg.get('name'))
        if (pypi_name(name) if package['ecosystem'] == 'PyPI' else name) != package['name']:
            continue
        for r in _dicts(affected.get('ranges')):
            if r.get('type') == 'GIT':
                continue
            current = None
            for e in _dicts(r.get('events')):
                if _text(e.get('introduced')):
                    if current:
                        out.append(current)
                    current = [e['introduced'], '', '']
                elif _text(e.get('fixed')) or _text(e.get('last_affected')):
                    # A fix listed with no introduced event (seen in real records) covers
                    # everything below it.
                    current = current or ['0', '', '']
                    current[1], current[2] = _text(e.get('fixed')), _text(e.get('last_affected'))
                    out.append(current)
                    current = None
            if current:
                out.append(current)
    return out


def is_affected(version, ranges):
    for introduced, fixed, last in ranges:
        if introduced not in ('', '0') and compare_versions(version, introduced) < 0:
            continue
        if fixed and compare_versions(version, fixed) >= 0:
            continue
        if last and compare_versions(version, last) > 0:
            continue
        return True
    return False


def fixed_version(record, package):
    """The lowest fixed version above the installed one for this package in an OSV
    record, or ''. A record can list one fix per release line."""
    fixes = [r[1] for r in affected_ranges(record, package) if r[1]]
    later = [f for f in fixes if compare_versions(f, package['version']) > 0]
    if not later:
        return ''
    best = later[0]
    for f in later[1:]:
        if compare_versions(f, best) < 0:
            best = f
    return best


def finding(package, record):
    aliases = record.get('aliases') if isinstance(record.get('aliases'), list) else []
    cves = sorted(a for a in aliases if _text(a).startswith('CVE-'))
    fix = fixed_version(record, package)
    vid = _text(record.get('id'))
    return {'ecosystem': package['ecosystem'], 'package': package['name'], 'version': package['version'],
            'location': package['location'], 'id': vid, 'cves': cves,
            'summary': (_text(record.get('summary')) or _text(record.get('details'))).strip().split('\n')[0][:240],
            'severity': severity(record), 'fixed_in': fix, 'ranges': affected_ranges(record, package),
            'action': ('Update %s to %s or later.' % (package['name'], fix)) if fix
            else 'No fixed version on record: read the advisory.',
            'url': OSV_PAGE + vid}


def check(packages, post=_post, get=_get):
    """Look the packages up on osv.dev. Returns {'checked', 'findings', 'notes'}."""
    notes = []
    hits = query(packages, post)
    ids = sorted({i for found in hits.values() for i in found})
    records = {}
    for vid in ids[:MAX_DETAILS]:
        try:
            record = get(OSV_VULN + vid)
        except (OSError, ValueError, netutil.HttpError) as e:
            notes.append('Could not read %s from osv.dev (%s).' % (vid, e))
            continue
        if isinstance(record, dict) and _text(record.get('id')) == vid:
            records[vid] = record
    if len(ids) > MAX_DETAILS:
        notes.append('%d advisories were found; the first %d were read.' % (len(ids), MAX_DETAILS))
    findings = []
    for index, found in sorted(hits.items()):
        # PyPA and GitHub often both file the same CVE; one finding per CVE per package,
        # keeping the record that carries a severity.
        kept = {}
        for vid in found:
            f = finding(packages[index], records.get(vid) or {'id': vid})
            key = f['cves'][0] if f['cves'] else f['id']
            if key not in kept or (kept[key]['severity'] == 'Unknown' and f['severity'] != 'Unknown'):
                kept[key] = f
        findings += kept.values()
    order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Unknown': 4}
    findings.sort(key=lambda f: (order.get(f['severity'], 9), f['package'], f['id']))
    return {'checked': len(packages), 'findings': findings, 'notes': notes}


def by_package(findings):
    """One summary per package: advisories, worst severity and the lowest named fix
    that is outside every advisory's affected ranges ('' when there is none)."""
    order = ['Critical', 'High', 'Medium', 'Low', 'Unknown']
    groups = {}
    for f in findings:
        g = groups.setdefault((f['ecosystem'], f['package'], f['version']),
                              {'ecosystem': f['ecosystem'], 'package': f['package'], 'version': f['version'],
                               'advisories': 0, 'worst': 'Unknown', 'update_to': '', 'ranges': []})
        g['advisories'] += 1
        if order.index(f['severity']) < order.index(g['worst']):
            g['worst'] = f['severity']
        g['ranges'].append(f.get('ranges') or [])
    for g in groups.values():
        candidates = sorted({r[1] for ranges in g['ranges'] for r in ranges
                             if r[1] and compare_versions(r[1], g['version']) > 0},
                            key=functools.cmp_to_key(compare_versions))
        g['update_to'] = next((v for v in candidates if not any(is_affected(v, r) for r in g['ranges'])), '')
        del g['ranges']
    return sorted(groups.values(), key=lambda g: (order.index(g['worst']), g['package']))


def collect():
    return python_packages() + node_packages()
