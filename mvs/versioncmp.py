"""CPE 2.3 parsing and version comparison."""
import re
from functools import lru_cache

CPE_FIELDS = ('part', 'vendor', 'product', 'version', 'update', 'edition',
              'language', 'sw_edition', 'target_sw', 'target_hw', 'other')

_COLON = re.compile(r'(?<!\\):')
_ESCAPE = re.compile(r'\\(.)')


def parse_cpe(criteria):
    """Parse a CPE 2.3 string into its 11 fields (lowercase, unescaped).

    Trailing fields that are left out count as '*'. Returns None for anything
    that is not a CPE 2.3 formatted string.
    """
    if not isinstance(criteria, str) or not criteria.startswith('cpe:2.3:'):
        return None
    parts = _COLON.split(criteria)[2:]
    if len(parts) < 3:
        return None
    parts = (parts + ['*'] * len(CPE_FIELDS))[:len(CPE_FIELDS)]
    return {k: _ESCAPE.sub(r'\1', v).lower() for k, v in zip(CPE_FIELDS, parts)}


def cpe_pair(cpe):
    """The 'part:vendor:product' key the CVE database is indexed by."""
    return '%s:%s:%s' % (cpe['part'], cpe['vendor'], cpe['product'])


_TOKEN = re.compile(r'\d+|[a-z]+')
_PRE_WORDS = {'dev': 0, 'nightly': 0, 'snapshot': 0, 'canary': 0,
              'alpha': 1, 'beta': 2, 'pre': 3, 'preview': 3, 'rc': 4}
_PRE_LETTERS = {'a': 1, 'b': 2, 'c': 4}
# Token kinds. Their order is the sort order at one position:
# a pre-release tag sorts below text, text below a number.
_PRE, _TEXT, _NUM = 0, 1, 2
_ZERO = (_NUM, (1, '0'))


# The same few thousand version strings are compared hundreds of thousands
# of times in one check.
@lru_cache(maxsize=65536)
def _tokens(version):
    s = str(version or '').strip().lower()
    if s[:1] == 'v' and s[1:2].isdigit():
        s = s[1:]
    raw = _TOKEN.findall(s)
    out = []
    for i, t in enumerate(raw):
        between_digits = (0 < i < len(raw) - 1
                          and raw[i - 1].isdigit() and raw[i + 1].isdigit())
        if t.isdigit():
            # (length, digits) orders like the number without int(), which
            # refuses runs over 4300 digits from a damaged Info.plist.
            t = t.lstrip('0') or '0'
            out.append((_NUM, (len(t), t)))
        elif t in ('update', 'u') and between_digits:
            continue  # Java style: 1.8.0 update 291 == 1.8.0_291
        elif t in _PRE_WORDS:
            out.append((_PRE, _PRE_WORDS[t]))
        elif t in _PRE_LETTERS and between_digits:
            out.append((_PRE, _PRE_LETTERS[t]))  # 3.12.0a1, 1.0b2
        else:
            out.append((_TEXT, t))  # 1.1.1k (patch letter), 6000.0.58f2
    return tuple(out)


def compare_versions(a, b):
    """Compare two version strings. Returns -1, 0 or 1.

    Numbers compare numerically, missing trailing parts count as zero
    (1.0 == 1.0.0), a pre-release tag sorts before the release
    (1.0rc1 < 1.0) and a trailing letter after it (1.1.1k > 1.1.1).
    """
    ta, tb = _tokens(a), _tokens(b)
    i = j = 0
    while i < len(ta) and j < len(tb):
        x, y = ta[i], tb[j]
        if x != y:
            # A padding zero before a suffix: 2.0.0-beta == 2.0-beta.
            if x == _ZERO and y[0] != _NUM:
                i += 1
                continue
            if y == _ZERO and x[0] != _NUM:
                j += 1
                continue
            return -1 if x < y else 1
        i += 1
        j += 1
    if i < len(ta):
        rest, sign = ta[i:], 1
    else:
        rest, sign = tb[j:], -1
    for tok in rest:
        kind = tok[0]
        if tok == _ZERO:
            continue
        return -sign if kind == _PRE else sign
    return 0


def version_in_range(version, start_incl=None, start_excl=None,
                     end_incl=None, end_excl=None):
    """NVD range semantics: every bound that is given must hold."""
    if start_incl and compare_versions(version, start_incl) < 0:
        return False
    if start_excl and compare_versions(version, start_excl) <= 0:
        return False
    if end_incl and compare_versions(version, end_incl) > 0:
        return False
    if end_excl and compare_versions(version, end_excl) >= 0:
        return False
    return True
