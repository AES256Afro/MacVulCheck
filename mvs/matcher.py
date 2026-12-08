"""Match the inventory against the CVE store.

How a CVE is decided for one installed product:

  * A record with NVD configurations is evaluated as NVD defines them: nodes
    of CPE criteria joined by AND/OR, each criterion a product plus a version
    range. "Application X running on operating system Y" only matches when
    Y is macOS.
  * A record without configurations is evaluated on the vendor's "affected"
    ranges. Vendors write these in several dialects; see affected_status().
  * macOS itself is matched by its version (15.7.2), under both of the names
    NVD has used (mac_os_x, macos) and Apple's own ("macOS Sequoia").

Which records are looked at for a product comes from PRODUCTS below. Software
without an entry is tried by name (see guess_keys); those results are kept
apart as "matched by name" because a name can collide.
"""
import json
import os
import re
from datetime import datetime, timedelta
from functools import lru_cache

from . import macutil
from .cve_fetcher import NVD_CVE_URL, every_product_key, key_in, name_key, norm
from .versioncmp import compare_versions, parse_cpe as _parse_cpe, version_in_range

parse_cpe = lru_cache(maxsize=65536)(_parse_cpe)

UNBOUNDED_MAX_AGE_DAYS = 365


# ------------------------------------------------------------ product map ----
def _name_version(pattern):
    """Version taken from the version text or the name, for products whose
    bundle version is written in another form ("Unity version 6000.0.23f1")."""
    rx = re.compile(pattern, re.I)

    def get(item):
        for text in (item.get('version') or '', item.get('name') or ''):
            m = rx.search(text)
            if m:
                return m.group(1)
        return item.get('version') or ''
    return get


def _brave_version(item):
    # Brave prefixes its own version with the Chromium major: 156.1.98.63.
    parts = (item.get('version') or '').split('.')
    return '.'.join(parts[1:]) if len(parts) == 4 else item.get('version') or ''


def _java_version(item):
    # Oracle's receipt writes Java 8 update 501 build 8 as 1.8.501.08; NVD as 1.8.0 update 501.
    m = re.match(r'^1\.8\.(\d+)(?:\.\d+)?$', item.get('version') or '')
    if m:
        return '1.8.0.%s' % m.group(1)
    return (item.get('version') or '').split('+')[0]


def _first_word(item):
    # Zoom writes "6.4.10 (58956)": the build number in brackets is not part of the version.
    return (item.get('version') or '').split(' ')[0]


def P(match, names=(), update='', version=None, pub=None, skip='', esr_of='', src='', line=1):
    """One product map entry.

    match   regex searched in the lowercased name
    pub     optional regex the lowercased publisher must match too
    src     only match items of this kind: 'brew' (a Homebrew formula) or
            'app' (an application, from the App Store or not); '' matches any
    names   (vendor, product) pairs as NVD or the vendor spell them; {major}
            and {minor} are filled from the installed version
    update  how to update when neither Homebrew nor the App Store does it
    skip    reason this product cannot be compared by version
    esr_of  key of the product this is the extended-support edition of
    line    how many leading version numbers name a release line that gets
            its own fixes (Python 3.13 and 3.14: 2)
    """
    return {'match': re.compile(match), 'pub': re.compile(pub) if pub else None,
            'names': tuple(names), 'update': update, 'version': version, 'skip': skip,
            'esr_of': esr_of, 'src': src, 'line': line}


def B(formula, names, line=1):
    """A Homebrew formula, matched by its exact name with or without @version."""
    return P(r'^%s(@[\d.]+)?$' % re.escape(formula), names, src='brew', line=line)


_SELF_UPDATING = 'It updates itself; restart it to apply a pending update.'
_CREATIVE_CLOUD = 'Update it in the Creative Cloud app.'

PRODUCTS = [
    # --- browsers
    P(r'^google chrome$', [('google', 'chrome')],
      'Chrome menu > Google Chrome > About Google Chrome, then Relaunch.', src='app'),
    P(r'^microsoft edge$', [('microsoft', 'edge_chromium'), ('microsoft', 'edge'),
                            ('microsoft', 'Microsoft Edge (Chromium-based)')],
      'Edge menu > Microsoft Edge > About Microsoft Edge, then Restart.', src='app'),
    P(r'^firefox esr$', [('mozilla', 'firefox_esr'), ('mozilla', 'Firefox ESR')],
      'Firefox menu > Firefox > About Firefox.', esr_of='mozilla:firefox', src='app'),
    P(r'^firefox$', [('mozilla', 'firefox')], 'Firefox menu > Firefox > About Firefox, then Restart.',
      src='app'),
    P(r'^firefox (developer edition|nightly)$', skip='Pre-release channel: it updates daily and '
      'CVE records name only release and ESR versions.'),
    P(r'^thunderbird$', [('mozilla', 'thunderbird')], 'Thunderbird menu > About Thunderbird.', src='app'),
    P(r'^brave browser$', [('brave', 'brave'), ('brave', 'browser')],
      'Brave menu > Brave Browser > About Brave.', version=_brave_version, src='app'),
    P(r'^opera( gx)?$', [('opera', 'opera_browser'), ('opera', 'opera')], 'Opera menu > Update & Recovery.',
      src='app'),
    P(r'^vivaldi$', [('vivaldi', 'vivaldi')], 'Vivaldi menu > Check for Updates.', src='app'),
    P(r'^tor browser$', [('torproject', 'tor_browser')], 'Tor Browser menu > About Tor Browser.', src='app'),
    P(r'^safari$', [('apple', 'safari')], 'Safari updates with macOS: System Settings > General > '
      'Software Update.', pub=r'^apple$', src='app'),
    # --- Apple applications
    P(r'^xcode$', [('apple', 'xcode')], pub=r'^apple$', src='app'),
    P(r'^pages$', [('apple', 'pages')], pub=r'^apple$', src='app'),
    P(r'^numbers$', [('apple', 'numbers')], pub=r'^apple$', src='app'),
    P(r'^keynote$', [('apple', 'keynote')], pub=r'^apple$', src='app'),
    P(r'^garageband$', [('apple', 'garageband')], pub=r'^apple$', src='app'),
    P(r'^imovie$', [('apple', 'imovie')], pub=r'^apple$', src='app'),
    P(r'^final cut pro$', [('apple', 'final_cut_pro')], pub=r'^apple$', src='app'),
    P(r'^logic pro( x)?$', [('apple', 'logic_pro'), ('apple', 'logic_pro_x')], pub=r'^apple$', src='app'),
    P(r'^testflight$', [('apple', 'testflight')], pub=r'^apple$', src='app'),
    P(r'^apple configurator', [('apple', 'apple_configurator'), ('apple', 'apple_configurator_2')],
      pub=r'^apple$', src='app'),
    # --- Microsoft
    P(r'^microsoft (word|excel|powerpoint|outlook|onenote)$',
      skip='Microsoft records Office for Mac fixes per release, not as comparable version ranges. '
           'Keep Microsoft AutoUpdate on: Help > Check for Updates.'),
    P(r'^microsoft teams', [('microsoft', 'teams'), ('microsoft', 'Microsoft Teams for Mac')],
      _SELF_UPDATING, src='app'),
    P(r'^visual studio code$', [('microsoft', 'visual_studio_code')], 'VS Code: Code > Check for Updates.',
      src='app'),
    P(r'^onedrive$', [('microsoft', 'onedrive')], _SELF_UPDATING, src='app'),
    P(r'^powershell$', [('microsoft', 'powershell'), ('microsoft', 'PowerShell {major}.{minor}')],
      'Install the current PowerShell release from github.com/PowerShell/PowerShell.'),
    P(r'^microsoft remote desktop$|^windows app$', [('microsoft', 'remote_desktop'),
                                                     ('microsoft', 'remote_desktop_client')], src='app'),
    # --- runtimes and Homebrew formulae
    B('git', [('git-scm', 'git'), ('git', 'git')]),
    B('node', [('nodejs', 'node.js'), ('nodejs', 'node'), ('nodejs', 'nodejs')]),
    P(r'^node\.js$', [('nodejs', 'node.js'), ('nodejs', 'node'), ('nodejs', 'nodejs')],
      'Install the current release of your Node.js line from nodejs.org.'),
    B('python', [('python', 'python'), ('Python Software Foundation', 'CPython')], line=2),
    P(r'^python \d+\.\d+(\.\d+\S*)? \(python\.org\)$', [('python', 'python'),
                                                    ('Python Software Foundation', 'CPython')],
      'Install the current Python {major}.{minor} from python.org.', line=2),
    # The Go project's own records name the package ("Go standard library" /
    # "net/http"), and every package ships with the toolchain.
    B('go', [('golang', 'go'), ('Go standard library', '*'), ('Go toolchain', '*')], line=2),
    B('openssl', [('openssl', 'openssl')], line=2),
    B('curl', [('haxx', 'curl'), ('curl', 'curl')]),
    B('libssh2', [('libssh2', 'libssh2')]),
    B('sqlite', [('sqlite', 'sqlite')]),
    B('nmap', [('nmap', 'nmap')]),
    B('libnghttp2', [('nghttp2', 'nghttp2')]),
    B('nghttp2', [('nghttp2', 'nghttp2')]),
    B('c-ares', [('c-ares', 'c-ares'), ('c-ares_project', 'c-ares')]),
    B('pcre2', [('pcre', 'pcre2')]),
    B('libxml2', [('xmlsoft', 'libxml2'), ('gnome', 'libxml2')]),
    B('libxslt', [('xmlsoft', 'libxslt'), ('gnome', 'libxslt')]),
    B('expat', [('libexpat_project', 'libexpat'), ('libexpat', 'libexpat')]),
    B('zlib', [('zlib', 'zlib')]),
    B('xz', [('tukaani', 'xz')]),
    B('libpng', [('libpng', 'libpng')]),
    B('libtiff', [('libtiff', 'libtiff')]),
    B('jpeg-turbo', [('libjpeg-turbo', 'libjpeg-turbo')]),
    B('webp', [('webmproject', 'libwebp')]),
    B('libvpx', [('webmproject', 'libvpx')]),
    B('freetype', [('freetype', 'freetype')]),
    B('libarchive', [('libarchive', 'libarchive')]),
    B('lz4', [('lz4_project', 'lz4')]),
    B('gitleaks', [('gitleaks', 'gitleaks')]),
    B('cloudflared', [('cloudflare', 'cloudflared')]),
    B('ffmpeg', [('ffmpeg', 'ffmpeg')]),
    B('imagemagick', [('imagemagick', 'imagemagick')]),
    B('ghostscript', [('artifex', 'ghostscript')]),
    B('gnutls', [('gnu', 'gnutls')]),
    B('gnupg', [('gnupg', 'gnupg')]),
    B('wget', [('gnu', 'wget')]),
    B('bash', [('gnu', 'bash')]),
    B('vim', [('vim', 'vim')]),
    B('neovim', [('neovim', 'neovim')]),
    B('openssh', [('openbsd', 'openssh')]),
    B('php', [('php', 'php')], line=2),
    B('ruby', [('ruby-lang', 'ruby')], line=2),
    B('perl', [('perl', 'perl')], line=2),
    B('postgresql', [('postgresql', 'postgresql')]),
    B('mysql', [('oracle', 'mysql'), ('Oracle Corporation', 'MySQL Server')], line=2),
    B('mariadb', [('mariadb', 'mariadb'), ('mariadb', 'server')], line=2),
    B('redis', [('redis', 'redis')], line=2),
    B('nginx', [('f5', 'nginx'), ('nginx', 'nginx')], line=2),
    B('httpd', [('apache', 'http_server')]),
    B('tomcat', [('apache', 'tomcat')]),
    B('mongodb-community', [('mongodb', 'mongodb')], line=2),
    B('rust', [('rust-lang', 'rust')]),
    B('rustup', [('rust-lang', 'rustup')]),
    B('gh', [('github', 'cli'), ('cli', 'cli')]),
    B('git-lfs', [('git-lfs', 'git-lfs'), ('git-lfs_project', 'git_large_file_storage')]),
    B('libuv', [('libuv', 'libuv')]),
    B('llhttp', [('llhttp', 'llhttp'), ('nodejs', 'llhttp')]),
    B('brotli', [('google', 'brotli')]),
    B('unbound', [('nlnetlabs', 'unbound')]),
    B('dnsmasq', [('thekelleys', 'dnsmasq')]),
    B('tor', [('torproject', 'tor')]),
    B('wireshark', [('wireshark', 'wireshark')]),
    B('tcpdump', [('tcpdump', 'tcpdump')]),
    B('exiftool', [('exiftool_project', 'exiftool')]),
    B('yt-dlp', [('yt-dlp_project', 'yt-dlp'), ('yt-dlp', 'yt-dlp')]),
    B('deno', [('deno', 'deno')]),
    B('terraform', [('hashicorp', 'terraform')]),
    B('vault', [('hashicorp', 'vault')]),
    B('helm', [('helm', 'helm')]),
    B('jq', [('jqlang', 'jq'), ('jq_project', 'jq')]),
    B('qemu', [('qemu', 'qemu')]),
    B('openvpn', [('openvpn', 'openvpn')]),
    B('icu4c', [('icu-project', 'international_components_for_unicode')]),
    B('rsync', [('samba', 'rsync')]),
    B('lua', [('lua', 'lua')]),
    B('sevenzip', [('7-zip', '7-zip')]),
    B('p7zip', [('7-zip', 'p7zip'), ('p7zip_project', 'p7zip')]),
    B('openjdk', [('oracle', 'openjdk')]),
    B('ollama', [('ollama', 'ollama')]),
    P(r'^ollama$', [('ollama', 'ollama')], _SELF_UPDATING, src='app'),
    P(r'^java 8 runtime \(oracle\)$', [('oracle', 'jre'), ('oracle', 'jdk')],
      'Install the current Java 8 release from java.com.', version=_java_version),
    P(r'^java se development kit', [('oracle', 'jdk'), ('oracle', 'jre')],
      'Install the current JDK of your line from oracle.com/java.', version=_java_version),
    # --- developer applications
    # Docker.app is Docker Desktop (4.x); NVD files the Engine (18.x, 19.x) apart, and a
    # name match against Engine ranges flags every Desktop release. The second entry
    # catches Docker.app with no Docker publisher.
    P(r'^docker( desktop)?$', [('docker', 'desktop'), ('docker', 'docker_desktop')],
      'Docker Desktop: Settings > Software updates.', pub=r'docker', src='app'),
    P(r'^docker( desktop)?$', [('docker', 'desktop'), ('docker', 'docker_desktop')],
      'Docker menu > Check for updates, then Download and Restart.', src='app'),
    P(r'^github desktop$', [('github', 'desktop'), ('desktop', 'desktop')], _SELF_UPDATING, src='app'),
    P(r'^iterm2?$', [('iterm2', 'iterm2')], 'iTerm2 menu > Check for Updates.', src='app'),
    P(r'^sublime text$', [('sublimehq', 'sublime_text')], src='app'),
    P(r'^intellij idea\b', [('jetbrains', 'intellij_idea')], 'Help > Check for Updates.', src='app'),
    P(r'^pycharm\b', [('jetbrains', 'pycharm')], 'Help > Check for Updates.', src='app'),
    P(r'^webstorm$', [('jetbrains', 'webstorm')], 'Help > Check for Updates.', src='app'),
    P(r'^goland$', [('jetbrains', 'goland')], 'Help > Check for Updates.', src='app'),
    P(r'^rider$', [('jetbrains', 'rider')], 'Help > Check for Updates.', src='app'),
    P(r'^android studio$', [('google', 'android_studio')], 'Android Studio > Check for Updates.', src='app'),
    P(r'^unity$', [('unity', 'editor'), ('unity3d', 'unity_editor'), ('unity', 'unity_editor')],
      'Install the patched editor version through Unity Hub.', pub=r'unity',
      version=_name_version(r'(\d+\.\d+\.\d+[a-z]\d+)'), src='app'),
    P(r'^unity hub$', [('unity', 'hub'), ('unity3d', 'unity_hub')], _SELF_UPDATING, src='app'),
    P(r'^postman$', [('postman', 'postman')], _SELF_UPDATING, src='app'),
    P(r'^wireshark$', [('wireshark', 'wireshark'), ('Wireshark Foundation', 'Wireshark')],
      'Wireshark menu > Check for Updates.', src='app'),
    P(r'^burp suite', [('portswigger', 'burp_suite')], 'Help > Check for updates.', src='app'),
    P(r'^cursor$', [('anysphere', 'cursor')], _SELF_UPDATING, src='app'),
    # --- communication and remote access
    P(r'^zoom\.us$|^zoom( workplace)?$', [('zoom', 'zoom'), ('zoom', 'meetings'),
                                         ('zoom', 'workplace_desktop'), ('zoom', 'workplace')],
      'Zoom: zoom.us menu > Check for Updates.', version=_first_word, src='app'),
    P(r'^slack$', [('slack', 'slack')], _SELF_UPDATING, src='app'),
    P(r'^discord$', [('discord', 'discord')], _SELF_UPDATING, src='app'),
    P(r'^signal$', [('signal', 'signal-desktop')], _SELF_UPDATING, src='app'),
    P(r'^telegram( desktop)?$', [('telegram', 'telegram_desktop'), ('telegram', 'telegram')], src='app'),
    P(r'^whatsapp$', [('whatsapp', 'whatsapp_desktop'), ('meta', 'whatsapp_desktop')], src='app'),
    P(r'^skype$', [('microsoft', 'skype')], src='app'),
    P(r'^webex', [('cisco', 'webex_meetings'), ('cisco', 'webex_app')], src='app'),
    P(r'^teamviewer', [('teamviewer', 'teamviewer')], 'TeamViewer menu > Check for updates.', src='app'),
    P(r'^anydesk$', [('anydesk', 'anydesk')], src='app'),
    P(r'^rustdesk$', [('rustdesk', 'rustdesk'), ('rustdesk-client', 'RustDesk Client')], src='app'),
    P(r'^nomachine$', [('nomachine', 'nomachine'), ('nomachine', 'enterprise_client')], src='app'),
    P(r'^synergy$', [('symless', 'synergy')], src='app'),
    P(r'^tailscale$', [('tailscale', 'tailscale')], 'Tailscale menu bar icon > Check for Updates.',
      pub=r'tailscale', src='app'),
    P(r'^proton ?vpn$', [('protonvpn', 'protonvpn'), ('proton', 'protonvpn'), ('proton', 'vpn')],
      src='app'),
    P(r'^proton mail bridge$', [('proton', 'mail_bridge'), ('protonmail', 'bridge'),
                                ('ProtonMail', 'proton-bridge')], src='app'),
    P(r'^proton pass$', [('proton', 'pass'), ('proton', 'proton_pass')], src='app'),
    P(r'^nordvpn$', [('nordsecurity', 'nordvpn'), ('nordvpn', 'nordvpn')], src='app'),
    P(r'^mullvad vpn$', [('mullvad', 'mullvad_vpn'), ('mullvad', 'mullvadvpn-app')], src='app'),
    P(r'^openvpn connect$', [('openvpn', 'openvpn_connect')], src='app'),
    P(r'^tunnelblick$', [('tunnelblick', 'tunnelblick')], 'Tunnelblick menu > Check for updates.',
      src='app'),
    P(r'^wireguard$', [('wireguard', 'wireguard')], src='app'),
    P(r'^forticlient', [('fortinet', 'forticlient'), ('fortinet', 'FortiClientMac')], src='app'),
    P(r'^globalprotect', [('paloaltonetworks', 'globalprotect'),
                          ('Palo Alto Networks', 'GlobalProtect App')], src='app'),
    P(r'^cisco (secure client|anyconnect)', [('cisco', 'secure_client'),
                                             ('cisco', 'anyconnect_secure_mobility_client')], src='app'),
    P(r'^citrix workspace', [('citrix', 'workspace')], src='app'),
    # --- media, documents and utilities
    P(r'^vlc$', [('videolan', 'vlc_media_player'), ('videolan', 'vlc')], 'VLC menu > Check for Update.',
      src='app'),
    P(r'^handbrake$', [('handbrake', 'handbrake')], src='app'),
    P(r'^obs( studio)?$', [('obsproject', 'obs_studio')], src='app'),
    P(r'^audacity$', [('audacityteam', 'audacity')], src='app'),
    P(r'^gimp', [('gimp', 'gimp')], src='app'),
    P(r'^inkscape$', [('inkscape', 'inkscape')], src='app'),
    P(r'^blender$', [('blender', 'blender'), ('Blender Foundation', 'Blender')], src='app'),
    P(r'^krita$', [('kde', 'krita')], src='app'),
    P(r'^libreoffice$', [('libreoffice', 'libreoffice'), ('The Document Foundation', 'LibreOffice')],
      src='app'),
    P(r'^adobe acrobat( reader)?( dc)?$', [('adobe', 'acrobat_reader_dc'), ('adobe', 'acrobat_dc'),
                                          ('adobe', 'acrobat_reader'), ('adobe', 'acrobat'),
                                          ('adobe', 'Acrobat Reader'), ('adobe', 'Acrobat Reader DC')],
      'Acrobat: Help > Check for Updates.', src='app'),
    P(r'^adobe photoshop', [('adobe', 'photoshop')], _CREATIVE_CLOUD, src='app'),
    P(r'^adobe illustrator', [('adobe', 'illustrator')], _CREATIVE_CLOUD, src='app'),
    P(r'^adobe premiere pro', [('adobe', 'premiere_pro')], _CREATIVE_CLOUD, src='app'),
    P(r'^adobe after effects', [('adobe', 'after_effects')], _CREATIVE_CLOUD, src='app'),
    P(r'^adobe lightroom', [('adobe', 'lightroom'), ('adobe', 'lightroom_classic')], _CREATIVE_CLOUD,
      src='app'),
    P(r'^adobe creative cloud$', [('adobe', 'creative_cloud'),
                                  ('adobe', 'creative_cloud_desktop_application')], _SELF_UPDATING, src='app'),
    P(r'^keepassxc$', [('keepassxc', 'keepassxc')], src='app'),
    P(r'^1password', [('1password', '1password'), ('agilebits', '1password')], _SELF_UPDATING, src='app'),
    P(r'^bitwarden$', [('bitwarden', 'bitwarden'), ('bitwarden', 'desktop')], src='app'),
    P(r'^dropbox$', [('dropbox', 'dropbox')], _SELF_UPDATING, src='app'),
    P(r'^obsidian$', [('obsidian', 'obsidian')], 'Obsidian: Settings > General > Check for updates.',
      src='app'),
    P(r'^evernote$', [('evernote', 'evernote')], src='app'),
    P(r'^steam$', skip='The Steam client updates itself at every start; the app bundle keeps the '
      'version of its bootstrapper, not of the client.'),
    P(r'^parallels desktop', [('parallels', 'parallels_desktop')], 'Parallels Desktop > Check for Updates.',
      src='app'),
    P(r'^vmware fusion', [('vmware', 'fusion'), ('broadcom', 'fusion')], src='app'),
    P(r'^virtualbox$', [('oracle', 'vm_virtualbox'), ('Oracle Corporation', 'Oracle VM VirtualBox')],
      src='app'),
    P(r'^transmission$', [('transmissionbt', 'transmission')], src='app'),
    P(r'^qbittorrent$', [('qbittorrent', 'qbittorrent')], src='app'),
    P(r'^calibre$', [('calibre-ebook', 'calibre'), ('kovidgoyal', 'calibre')], src='app'),
    P(r'^plex media server$', [('plex', 'media_server'), ('plex', 'Plex Media Server')], src='app'),
    P(r'^little snitch', [('obdev', 'little_snitch')], src='app'),
    P(r'^lulu$', [('objective-see', 'lulu')], src='app'),
    P(r'^karabiner-elements$', [('pqrs', 'karabiner-elements')], src='app'),
    P(r'^the unarchiver$', [('macpaw', 'the_unarchiver')], src='app'),
    P(r'^lm studio$', [('Element Labs', 'LM Studio')], _SELF_UPDATING, src='app'),
    P(r'^notion$', [('notion', 'notion')], _SELF_UPDATING, pub=r'^notion', src='app'),
]

# Chrome, Edge, Brave and Chromium install web apps as small app bundles in ~/Applications/<browser> Apps.
_WEB_APP = re.compile(r'/(Chrome|Edge|Brave Browser|Chromium) Apps(\.localized)?/', re.I)


def _version_parts(version):
    nums = re.findall(r'\d+', version or '')
    return {'major': nums[0] if nums else '', 'minor': nums[1] if len(nums) > 1 else '0'}


USER_PRODUCTS_FILE = 'user_products.json'


def load_user_products(path):
    """Entries the person approved in the window (data/user_products.json)."""
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return list(json.load(f).get('products') or [])
    except (OSError, ValueError, AttributeError):
        return []


def save_user_product(path, entry):
    """Add or replace (by its match pattern) one approved entry."""
    products = [p for p in load_user_products(path) if p.get('match') != entry['match']]
    products.append(entry)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with macutil.new_file(path, encoding='utf-8') as f:
        json.dump({'products': products}, f, indent=1)


def use_user_products(raw_entries):
    """Put approved entries after the built-in map (which always wins), in
    place of any added before. Returns how many were usable."""
    PRODUCTS[:] = [e for e in PRODUCTS if not e.get('user')]
    used = 0
    for raw in raw_entries:
        try:
            names = raw.get('names') or []
            if not all(isinstance(n, (list, tuple)) for n in names):  # tuple('ab') would pass as a pair
                continue
            entry = P(raw['match'], [tuple(n) for n in names],
                      raw.get('update') or '', line=int(raw.get('line') or 1))
        except (KeyError, TypeError, ValueError, re.error):
            continue
        if not entry['names'] or any(len(n) != 2 or not all(isinstance(x, str) and x for x in n)
                                     for n in entry['names']):
            continue
        entry['user'] = True
        PRODUCTS.append(entry)
        used += 1
    return used


def find_entry(item):
    name = (item.get('name') or '').lower().strip()
    pub = (item.get('publisher') or '').lower()
    src = 'brew' if item.get('source') == 'brew' else 'app'
    fallback = None
    for entry in PRODUCTS:
        if entry['src'] and entry['src'] != src:
            # Runtimes from installer receipts have no app bundle but keep their
            # names; an app entry still wins over a formula of the same name.
            if item.get('source') != 'pkg':
                continue
            if entry['src'] == 'brew':
                if fallback is None and entry['match'].search(name) and \
                        (not entry['pub'] or entry['pub'].search(pub)):
                    fallback = entry
                continue
        # A saved mapping was made from the cleaned name ("Foo Bar" for
        # "Foo Bar (Intel) Pro"), so it is tried against that too.
        hay = (name, clean_name(name).lower()) if entry.get('user') else (name,)
        if any(entry['match'].search(h) for h in hay) and (not entry['pub'] or entry['pub'].search(pub)):
            return entry
    return fallback


def fill(text, version):
    """Fill {major}/{minor} in a map string from an installed version."""
    try:
        return text.format(**_version_parts(version))
    except (KeyError, IndexError, ValueError):
        return text


# ---------------------------------------------------------- name guessing ----
_ARCH_NOISE = re.compile(
    r'\((?:[^)]*\b(?:x64|x86|64-?bit|arm64|intel|apple silicon|universal|python\.org)\b[^)]*)\)'
    r'|\b(?:x64|x86_64|amd64|arm64|64-?bit|universal|for mac|for macos)\b|\.app$', re.I)
_VERSION_TAIL = re.compile(r'(?:\s+version)?[\s\-_]+v?\d[\w.+\-]*$', re.I)
COMPANY_WORDS = {'inc', 'llc', 'ltd', 'limited', 'corp', 'corporation', 'co', 'company',
                  'gmbh', 'ag', 'sa', 'srl', 'bv', 'pbc', 'oy', 'ab', 'aps', 'the', 'and',
                  'software', 'technologies', 'technology', 'systems', 'solutions', 'team',
                  'project', 'foundation', 'developers', 'development', 'community',
                  'contributors', 'studio', 'studios', 'games', 'entertainment', 'labs',
                  'group', 'international', 'electronics', 'computer'}


def clean_name(name):
    """Display name without architecture tags and the trailing version."""
    # Real names are short; a cut keeps the tail patterns fast on a hand-made snapshot.
    s = _ARCH_NOISE.sub(' ', (name or '')[:256])
    for _ in range(3):
        t = _VERSION_TAIL.sub('', s.strip())
        if t == s:
            break
        s = t
    return ' '.join(s.replace(' - ', ' ').split())


def guess_keys(item):
    """Candidate index keys for software that has no product map entry.

    A key is vendor:product. The product is the cleaned display name (also
    tried without the publisher's words: "Samsung Magician" -> magician). The
    vendor has to come from the publisher or the name itself, which is what
    keeps an unrelated product that merely shares the name from matching.
    """
    name = clean_name(item.get('name'))
    words = re.findall(r'[a-z0-9]+', name.lower())
    pub_words = [w for w in re.findall(r'[a-z0-9]+', (item.get('publisher') or '').lower())
                 if w not in COMPANY_WORDS]
    products = {norm(name)}
    rest = [w for w in words if w not in pub_words]
    if rest and len(rest) < len(words):
        products.add(''.join(rest))
    vendors = {norm(name), ''.join(pub_words)}
    vendors.update(w for w in pub_words if len(w) >= 3)
    if words and len(words[0]) >= 3:
        vendors.add(words[0])
    return {'%s:%s' % (v, p) for v in vendors for p in products
            if len(v) >= 2 and len(p) >= 5}


# ------------------------------------------------------- vendor "affected" ---
_OPEN_LOW = {'', '0', '0.0', '0.0.0', '0.0.0.0', '*', '-', 'unspecified', 'n/a', 'na',
             'none', 'unknown', 'all', 'all versions', 'any'}
_EVERYTHING = {'*', 'all', 'all versions', 'any'}
_COMPARATOR = re.compile(r'(<=|>=|<|>|=)\s*v?(\d[0-9A-Za-z.\-+_]*)', re.I)
_BEFORE = re.compile(r'(?:^|\s)(?:before|prior to)\s+(?:version\s+)?v?(\d[0-9A-Za-z.\-+_]*)$', re.I)
# "23.1 and earlier versions", "macOS 2406 or earlier"
_AND_EARLIER = re.compile(r'(?:^|\s)v?(\d[0-9A-Za-z.\-+_]*)\s+(?:and|or)\s+(?:earlier|prior|lower|older)\b', re.I)
# "1.1.4 to 2.0.3", "1.0 through 1.4"
_SPAN = re.compile(r'^v?(\d[0-9A-Za-z.\-+_]*)\s+(?:to|through|-)\s+v?(\d[0-9A-Za-z.\-+_]*)$', re.I)
# "2.6.x": every release of the 2.6 line
_LINE = re.compile(r'^v?(\d+(?:\.\d+)*)\.[x*]$', re.I)
_VERSIONISH = re.compile(r'^v?\d[0-9A-Za-z.\-+_ ]*$', re.I)
_DESC_OTHER_OS = re.compile(r'\b(?:on|for|under|affects?) (?:Microsoft )?(?:Windows|Android|Linux|iOS|iPadOS|'
                            r'ChromeOS|Chrome OS)\b|\b(?:Windows|Android|Linux)[- ]only\b', re.I)
_DESC_ALSO_MAC = re.compile(r'\b(?:mac ?os|os ?x|darwin|macintosh|mac|unix|posix|bsd|all platforms|'
                            r'other platforms|multiple platforms|cross-platform|non-Windows)\b', re.I)


# A record about a browser extension, web client or library cannot be about an
# installed Mac app of the same name. Used only for matches made by name.
_DESC_OTHER_KIND = re.compile(r'\b(?:browser extension|(?:chrome|firefox|edge|safari) (?:extension|add-on)|'
                              r'web client|wordpress plugin|plugin for wordpress|npm package|'
                              r'(?:python|node\.js|php|ruby|go|rust|java) (?:package|library|module)|'
                              r'android app(?:lication)?|ios app(?:lication)?)\b', re.I)


def _first_sentence(desc):
    m = re.match(r'(.+?\.)(?:\s|$)', desc or '')
    return m.group(1) if m else ''


_DESC_ALSO_DESKTOP = re.compile(r'\b(?:desktop|mac ?os|os ?x|macintosh|for mac|electron)\b', re.I)


def other_kind_only(desc):
    """True when a CVE's first sentence says it is about a browser extension,
    web client, library or phone app ("Authenticator is a browser extension"),
    and names no desktop or Mac app beside it."""
    first = _first_sentence(desc)
    return bool(_DESC_OTHER_KIND.search(first)) and not _DESC_ALSO_DESKTOP.search(first)


def other_os_only(desc):
    """True when a CVE's first sentence ties it to another operating system:
    "... in Google Chrome on Windows prior to 156 ...".

    Only a complete first sentence counts: descriptions are cut at
    cve_fetcher.DESC_MAX_CHARS, and a cut list could have gone on to name macOS.
    """
    first = _first_sentence(desc)
    return bool(_DESC_OTHER_OS.search(first)) and not _DESC_ALSO_MAC.search(first)


def _nums(version):
    return [int(n) for n in re.findall(r'\d+', version or '')]


def _version_text(v):
    # Real version texts are short; the fix-pack search in parse_ranges is quadratic
    # on a long run of version characters.
    return (v.get('v') or '').strip()[:200]


def parse_range(v):
    """One vendor version entry as a range dict, or None when not comparable.

    Keys: lo, lo_incl, hi, hi_incl (None = unbounded), prefix (a "140.*"
    upper bound), same_major (see below), status.
    """
    ver = _version_text(v)
    r = {'lo': None, 'lo_incl': True, 'hi': None, 'hi_incl': False, 'prefix': None,
         'same_major': False, 'status': v.get('status') or 'affected'}
    top = v.get('lt') if v.get('lt') is not None else v.get('le')
    if top is not None:
        top = re.sub(r'^[<>]=?\s*', '', str(top).strip())  # "le": "<= 1.1.4"
        r['hi_incl'] = v.get('lt') is None
        if ver.lower() not in _OPEN_LOW:
            if not _VERSIONISH.match(ver):
                return None
            r['lo'] = ver
        if top == '*':
            pass
        elif top.endswith('.*') and _VERSIONISH.match(top[:-2]):
            r['prefix'] = top[:-2]
        elif _VERSIONISH.match(top):
            r['hi'] = top
        else:
            return None  # Microsoft 365 Apps gives a URL as the upper bound
        if r['lo'] and r['hi'] and compare_versions(r['lo'], r['hi']) == 0:
            # Start equals end. Read literally that is an empty range or one
            # version, but the vendors who write it mean "up to this one":
            # Chrome repeats the fixed version (exclusive), Node.js gives the
            # last affected version of each release line (inclusive).
            r['lo'] = None
            r['same_major'] = r['hi_incl']
        return r
    before = _BEFORE.search(ver)
    if before:
        r['hi'] = before.group(1)
        return r
    earlier = _AND_EARLIER.search(ver)
    if earlier:
        r['hi'], r['hi_incl'] = earlier.group(1), True
        return r
    span = _SPAN.match(ver)
    if span:
        r['lo'], r['hi'], r['hi_incl'] = span.group(1), span.group(2), True
        return r
    line = _LINE.match(ver)
    if line:
        r['prefix'] = line.group(1)
        return r
    comparators = _COMPARATOR.findall(ver)
    if comparators:
        for op, num in comparators:  # GitHub advisories: ">= 2.0.0, < 2.4.1"
            if op in ('>', '>='):
                r['lo'], r['lo_incl'] = num, op == '>='
            elif op in ('<', '<='):
                r['hi'], r['hi_incl'] = num, op == '<='
            else:
                r['lo'] = r['hi'] = num
                r['lo_incl'] = r['hi_incl'] = True
        return r
    if ver.lower() in _EVERYTHING:
        return r
    if ver.lower() not in _OPEN_LOW and _VERSIONISH.match(ver):
        r['lo'] = r['hi'] = ver
        r['hi_incl'] = True
        return r
    return None


def parse_ranges(v):
    """Like parse_range, as a list: "<4.4.18, <5.2.9, <6.0.7" is one fix per line."""
    text = _version_text(v)
    comps = _COMPARATOR.findall(text)
    uppers = [(op, num) for op, num in comps if op in ('<', '<=')]
    # "<12.0.2 FP6" names a fix pack the bound would lose, so it is not split.
    if v.get('lt') is None and v.get('le') is None and len(uppers) > 1 and len(uppers) == len(comps) \
            and not re.search(r'\d[0-9A-Za-z.\-+_]*\s+[A-Za-z]', text):
        lowest = min((num for _op, num in uppers), key=_nums)
        out = []
        for op, num in uppers:
            r = {'lo': None, 'lo_incl': True, 'hi': num, 'hi_incl': op == '<=', 'same_major': False,
                 'prefix': None if num == lowest else str(_nums(num)[0]),
                 'status': v.get('status') or 'affected'}
            out.append(r)
        return out
    r = parse_range(v)
    return [r] if r else []


def _exact(entry_version):
    """The single version an entry names (no range, or start equal to an inclusive end), else ''."""
    ver = (entry_version.get('v') or '').strip()
    if entry_version.get('lt') is not None or ver.lower() in _OPEN_LOW or not _VERSIONISH.match(ver):
        return ''
    le = entry_version.get('le')
    if le is not None and compare_versions(str(le), ver) != 0:
        return ''
    return ver


def _in_range(version, r):
    if r['lo'] is not None:
        c = compare_versions(version, r['lo'])
        if c < 0 or (c == 0 and not r['lo_incl']):
            return False
    if r['hi'] is not None:
        c = compare_versions(version, r['hi'])
        if c > 0 or (c == 0 and not r['hi_incl']):
            return False
    if r['prefix'] is not None:
        want = _nums(r['prefix'])
        if _nums(version)[:len(want)] != want:
            return False
    if r['same_major'] and _nums(version)[:1] != _nums(r['hi'])[:1]:
        return False
    return True


_NOT_LISTED = 'all versions not listed as fixed'


def affected_status(version, entry):
    """Decide one vendor "affected" entry for an installed version.

    Returns (status, detail): status is 'affected', 'unaffected' or 'unknown';
    detail has 'range' (text), 'fixed' (version or ''), 'fix_exact' and
    'inferred' (True when a vendor dialect had to be interpreted).
    """
    # An entry naming exactly this version is the vendor's direct answer, and
    # outranks a broader range in another entry ("0 to 3.0.1 affected" beside
    # "3.0.0 unaffected").
    for v in entry.get('versions') or []:
        if _exact(v) and compare_versions(version, _exact(v)) == 0:
            status = v.get('status') or 'affected'
            if status != 'affected':
                return status, None
            r = parse_range(v)
            if r:
                return status, _detail(r)
    ranges = [r for v in entry.get('versions') or [] for r in parse_ranges(v)]
    hits = [r for r in ranges if _in_range(version, r)]
    if hits:
        # The narrowest range is the vendor's most specific statement: an
        # affected "9.11.3-S1 to 9.16.50-S1" inside an unaffected "9.0.0 to
        # 9.20.10". Ranges that start at the same place: unaffected wins.
        start = max(_nums(h['lo']) if h['lo'] else [-1] for h in hits)
        top = [h for h in hits if (_nums(h['lo']) if h['lo'] else [-1]) == start]
        r = next((h for h in top if h['status'] == 'unaffected'), top[0])
        return r['status'], _detail(r)
    default = entry.get('default') or 'unknown'
    affected = [r for r in ranges if r['status'] == 'affected']
    if default == 'affected' and affected and \
            all(r['hi'] is not None and not r['hi_incl'] and compare_versions(version, r['hi']) >= 0
                for r in affected):
        # "< 8.30.1 affected" beside a default of affected: the range names
        # where the flaw stops, and the description says "prior to 8.30.1".
        # "Through X" and single versions keep the guess: no fix was named.
        return 'unknown', None
    if default == 'affected' and (ranges or not entry.get('versions')):
        # Versions were listed and this one is not among them: affected only
        # by the record's default, so it is a guess.
        return 'affected', {'range': _NOT_LISTED, 'fixed': '',
                            'fix_exact': False, 'inferred': bool(ranges)}
    if default == 'unknown' and ranges and all(r['status'] == 'unaffected' for r in ranges):
        # Mozilla's dialect: only the fixed lines are listed ("153.0.3 and up",
        # "140.9 within 140.*"). Anything older than the newest fix and not
        # inside a fixed line is affected.
        fixes = sorted((r['lo'] for r in ranges if r['lo']),
                       key=lambda lo: _nums(lo))
        if fixes and compare_versions(version, fixes[-1]) < 0:
            same_line = [lo for lo in fixes if _nums(lo)[:1] == _nums(version)[:1]
                         and compare_versions(version, lo) < 0]
            fixed = same_line[0] if same_line else fixes[-1]
            return 'affected', {'range': '< ' + fixed, 'fixed': fixed,
                                'fix_exact': True, 'inferred': True}
    return (default if default in ('affected', 'unaffected') else 'unknown'), None


def _detail(r):
    bits = []
    if r['lo'] is not None and r['lo'] != r['hi']:
        bits.append(('>= ' if r['lo_incl'] else '> ') + r['lo'])
    if r['hi'] is not None:
        if r['lo'] == r['hi']:
            bits.append('= ' + r['hi'])
        else:
            bits.append(('<= ' if r['hi_incl'] else '< ') + r['hi'])
    if r['prefix'] is not None:
        bits.append(r['prefix'] + '.*')
    exact = r['hi'] is not None and not r['hi_incl']
    fixed = r['hi'] if exact else ('after ' + r['hi'] if r['hi'] is not None else '')
    return {'range': ', '.join(bits) or 'all versions', 'fixed': fixed,
            'fix_exact': exact, 'inferred': r['same_major']}


# Vendor platform lists: here "unix" is another OS. In descriptions
# (_DESC_ALSO_MAC) it counts as covering macOS.
_PLATFORM_OTHER_OS = re.compile(r'windows|linux|android|\bios\b|ipados|iphone|watchos|tvos|visionos|unix|'
                                r'solaris|chrome ?os|harmonyos|freebsd', re.I)
_PLATFORM_MAC = re.compile(r'mac ?os|os ?x|darwin|\bmac\b|apple silicon', re.I)


def _platform_ok(platforms):
    """False when a vendor entry is explicitly for other platforms only."""
    if not platforms:
        return True
    return any(_PLATFORM_MAC.search(str(p)) or not _PLATFORM_OTHER_OS.search(str(p)) for p in platforms)


# -------------------------------------------------------------------- macOS --
_MAC_TARGET_SW = {'macos', 'mac_os_x', 'mac_os', 'macosx', 'os_x', 'osx', 'apple_macos', 'mac'}


def os_target(os_info):
    """Describe this macOS install as a match target."""
    keys = {'apple:macos', 'apple:macosx', 'apple:osx'}
    if os_info.get('marketing_name'):
        # Apple's own records name the release: "macOS Sequoia".
        keys.add('apple:macos' + norm(os_info['marketing_name']))
    return {
        'kind': 'os', 'name': 'macOS', 'version': str(os_info.get('version') or ''),
        'shown_version': str(os_info.get('version') or ''), 'keys': keys, 'vendor_names': keys,
        'confidence': 'mapped', 'entry': None, 'esr_of': '', 'item': {},
    }


def _bounds(m):
    b = {}
    for short, name in (('si', 'start_incl'), ('se', 'start_excl'),
                        ('ei', 'end_incl'), ('ee', 'end_excl')):
        if m.get(short):
            b[name] = m[short]
    return b


def _os_criterion(cpe, m, osd):
    """How an operating-system criterion relates to this macOS.

    Returns False, 'bounded' (this version is inside a stated range or is the
    named version) or 'open' (macOS is named with no version on record).
    """
    if cpe['vendor'] != 'apple' or not osd:
        return False
    if name_key(cpe['vendor'], cpe['product']) not in osd['keys']:
        return False
    bounds = _bounds(m)
    if bounds:
        return 'bounded' if version_in_range(osd['version'], **bounds) else False
    if cpe['version'] == '*':
        return 'open'
    if cpe['version'] == '-':
        return False
    if cpe['update'] not in ('*', '-', ''):
        # "10.14.6 with Security Update 2019-002": the update level installed
        # is not known here, so this cannot be confirmed.
        return False
    return 'bounded' if compare_versions(osd['version'], cpe['version']) == 0 else False


# ----------------------------------------------------------------- matcher ---
def _criterion_text(cpe, m):
    lo = ('>= ' + m['si']) if m.get('si') else ('> ' + m['se']) if m.get('se') else ''
    hi = ('< ' + m['ee']) if m.get('ee') else ('<= ' + m['ei']) if m.get('ei') else ''
    if lo or hi:
        return ', '.join(x for x in (lo, hi) if x)
    if cpe['version'] in ('*', '-'):
        return 'all versions'
    update = cpe['update'] if cpe['update'] not in ('*', '-') else ''
    return '= ' + cpe['version'] + (' ' + update if update else '')


_DATE_BOUND = re.compile(r'^(19|20)\d\d-\d\d-\d\d')


def _scheme_differs(installed, other):
    """True when two versions are clearly from different numbering schemes
    (26.213 against 2024.11050). Only used for name matches."""
    a, b = _nums(installed)[:1], _nums(other)[:1]
    if not a or not b or 0 in (a[0], b[0]):
        return False
    return max(a[0], b[0]) >= 50 * min(a[0], b[0])


class Matcher:
    def __init__(self, store):
        self.store = store

    def run(self, inventory):
        """Match everything. Returns {'findings', 'coverage', 'superseded',
        'unversioned', 'other_os'}."""
        os_info = inventory.get('os') or {}
        osd = os_target(os_info) if os_info.get('version') else None
        dates = [u.get('installed_on') for u in inventory.get('updates') or []
                 if isinstance(u, dict) and u.get('installed_on')]
        self.newest_update = max(dates) if dates else ''
        self.osd = osd
        self.unbounded_cutoff = (datetime.now() - timedelta(days=UNBOUNDED_MAX_AGE_DAYS)
                                 ).strftime('%Y-%m-%d')

        targets, coverage = [], []
        for item in inventory.get('software') or []:
            if not isinstance(item, dict):
                continue
            # A hand-written --inventory file can hold 120 where 120.0 was meant.
            item = dict(item, **{k: str(item[k]) for k in ('name', 'version', 'publisher')
                                 if item.get(k) is not None and not isinstance(item[k], str)})
            target, row = self._app_target(item)
            coverage.append(row)
            if target:
                target['row'] = row
                targets.append(target)
        # Installed products by key, for criteria that name a second product
        # ("plugin X when used with application Y").
        self.installed = {}
        for t in targets:
            for key in t['keys']:
                self.installed.setdefault(key, []).append(t)

        findings, superseded = [], 0
        if osd and osd['version']:
            row = {'name': osd['name'], 'version': osd['shown_version'], 'publisher': 'Apple',
                   'status': 'checked', 'records': 0, 'affected': 0, 'unversioned': 0, 'note': ''}
            coverage.insert(0, row)
            osd['row'] = row
            found, superseded = self._match_target(osd)
            findings.extend(found)
        for t in targets:
            found, _ = self._match_target(t)
            findings.extend(found)
        return {'findings': findings, 'coverage': coverage, 'superseded': superseded,
                'unversioned': sum(r['unversioned'] for r in coverage),
                'other_os': sum(r.get('other_os', 0) for r in coverage)}

    # ------------------------------------------------------------ targets ----
    def _app_target(self, item):
        row = {'name': item.get('name') or '', 'version': item.get('version') or '',
               'publisher': item.get('publisher') or '', 'status': 'no-data',
               'records': 0, 'affected': 0, 'unversioned': 0, 'note': ''}
        if _WEB_APP.search(item.get('path') or ''):
            row.update(status='not-comparable', note='Browser web-app shortcut, not a program.')
            return None, row
        entry = find_entry(item)
        if entry and entry['skip']:
            row.update(status='not-comparable', note=entry['skip'])
            return None, row
        version = (entry['version'](item) if entry and entry['version']
                   else item.get('version') or '').strip()
        if entry:
            keys = {every_product_key(v) if p == '*' else name_key(v, fill(p, version))
                    for v, p in entry['names']}
        else:
            keys = guess_keys(item)
        if not re.match(r'v?\d', version):
            if entry:
                row.update(status='no-version', note='Installed version is not recorded.')
            return None, row
        target = {'kind': 'app', 'name': row['name'], 'version': version,
                  'shown_version': version, 'keys': keys, 'entry': entry,
                  'confidence': 'mapped' if entry else 'name',
                  'esr_of': entry['esr_of'] if entry else '', 'item': item}
        if target['esr_of']:
            target['keys'] = keys | {target['esr_of']}
        return target, row

    def _match_target(self, target):
        row = target['row']
        cves = self.store.candidates(target['keys'])
        row['records'] = len(cves)
        if target['kind'] == 'app':
            row['status'] = ('checked' if target['entry'] else
                             'name-matched' if cves else 'no-data')
        findings, superseded = [], 0
        for cve in cves:
            if other_os_only(cve.get('desc')):
                row['other_os'] = row.get('other_os', 0) + 1
                continue
            if target['confidence'] == 'name' and (target['item'].get('source') or 'app') in ('app', 'mas') \
                    and other_kind_only(cve.get('desc')):
                continue
            hit = (self._eval_configs(cve, target) if cve.get('configs')
                   else self._eval_affected(cve, target))
            if not hit:
                continue
            if hit.get('open'):
                # macOS is named with no fixed version on record. macOS updates
                # carry every earlier fix, so one installed after the CVE was
                # published contains its fix. When the newest update on record is
                # older than the CVE it counts as open. With no update history at
                # all it is dropped too: nothing shows the Mac is behind, and
                # every open-ended macOS record would otherwise be reported.
                if not self.newest_update or self.newest_update >= (cve.get('published') or ''):
                    superseded += 1
                    continue
                hit['inferred'] = True
            if hit.get('unbounded'):
                # "All versions" with no fixed version on record. For a recent
                # CVE that can be true; for an old one it nearly always means
                # the record was never given version data.
                if (cve.get('published') or '') < self.unbounded_cutoff:
                    row['unversioned'] += 1
                    continue
                hit['inferred'] = True
            findings.append(self._finding(cve, target, hit))
        row['affected'] = len(findings)
        return findings, superseded

    # ----------------------------------------------------- NVD criteria ------
    def _criterion(self, m, target):
        """(truth, hit) for one CPE criterion. hit is set when the criterion
        is about the target itself and the target's version is inside it."""
        cpe = parse_cpe(m['cpe'])
        if not cpe:
            return False, None
        if cpe['part'] == 'o':
            if not m.get('vuln', True) and target['kind'] != 'os':
                # "Runs on macOS": a platform condition, whatever version it names.
                key = name_key(cpe['vendor'], cpe['product'])
                return key.startswith(('apple:macos', 'apple:osx')), None
            kind = _os_criterion(cpe, m, self.osd)
            if not kind:
                return False, None
            if target['kind'] == 'os':
                return True, {'m': m, 'cpe': cpe, 'open': kind == 'open'}
            return True, None
        if cpe['part'] != 'a':
            return False, None  # hardware cannot be checked from here
        tsw = cpe['target_sw']
        if tsw not in ('*', '-') and tsw not in _MAC_TARGET_SW and not tsw.startswith('mac'):
            return False, None  # the Windows, Android, iOS or npm-package namesake
        key = name_key(cpe['vendor'], cpe['product'])
        if target['kind'] == 'app' and key_in(key, target['keys']):
            esr = cpe['sw_edition'] == 'esr'
            if esr != (key == target['esr_of']) and (esr or target['esr_of']):
                return False, None
            ok = self._version_matches(cpe, m, target)
            unbounded = cpe['version'] == '*' and not _bounds(m)
            return ok, ({'m': m, 'cpe': cpe, 'open': False, 'unbounded': unbounded} if ok else None)
        for other in self.installed.get(key, ()):
            if other is not target and self._version_matches(cpe, m, other):
                return True, None
        return False, None

    @staticmethod
    def _version_matches(cpe, m, target):
        version = target['version']
        bounds = _bounds(m)
        if any(_DATE_BOUND.match(b) for b in bounds.values()):
            return False  # "fixed on 2020-06-15": not comparable with a version
        if target['confidence'] == 'name':
            if any(_scheme_differs(version, b) for k, b in bounds.items() if k.startswith('end')):
                return False
        if bounds:
            return version_in_range(version, **bounds)
        v = cpe['version']
        if v == '*':
            # "any version, update rc2" names one pre-release, not every version.
            return cpe['update'] in ('*', '-', '')
        if v == '-':
            return False  # "no version recorded": cannot be confirmed either way
        if cpe['update'] not in ('*', '-'):
            v = v + '.' + cpe['update']
        return compare_versions(version, v) == 0

    def _eval_configs(self, cve, target):
        best = None
        for conf in cve['configs']:
            hits, node_results = [], []
            for node in conf['nodes']:
                results = []
                for m in node['match']:
                    ok, hit = self._criterion(m, target)
                    results.append(ok)
                    if hit and m.get('vuln', True):
                        hits.append(hit)
                node_ok = all(results) if node.get('op') == 'AND' else any(results)
                node_results.append(not node_ok if node.get('neg') else node_ok)
            truth = all(node_results) if conf.get('op') == 'AND' else any(node_results)
            if conf.get('neg'):
                truth = not truth
            if not truth or not hits:
                continue
            # Prefer the criterion that names a fixed version.
            hits.sort(key=lambda h: (h['open'], bool(h.get('unbounded')), not h['m'].get('ee'),
                                     not h['m'].get('ei')))
            best_hit = hits[0]
            crit = best_hit['m']
            found = {'range': _criterion_text(best_hit['cpe'], crit),
                     'fixed': crit.get('ee') or ('after ' + crit['ei'] if crit.get('ei') else ''),
                     'fix_exact': bool(crit.get('ee')), 'open': best_hit['open'],
                     'unbounded': bool(best_hit.get('unbounded')), 'inferred': False, 'basis': 'NVD'}
            if best is None or (best['open'] and not found['open']) or \
                    (best['unbounded'] and not found['unbounded']) or \
                    (found['fix_exact'] and not best['fix_exact']):
                best = found
        return best

    # ---------------------------------------------------- vendor ranges ------
    def _eval_affected(self, cve, target):
        names = target['vendor_names'] if target['kind'] == 'os' else target['keys']
        best = None
        cleared = False
        for entry in cve.get('affected') or []:
            key = name_key(entry['vendor'], entry['product'])
            if not key_in(key, names):
                continue
            # Vendor records do not mark ESR, so plain Firefox ranges would
            # flag a current ESR build; its own product name is checked instead.
            if target['kind'] == 'app' and target.get('esr_of') and key == target['esr_of']:
                continue
            if not _platform_ok(entry.get('platforms')):
                continue
            status, detail = affected_status(target['version'], entry)
            if status == 'unaffected':
                cleared = True
            if status != 'affected' or not detail:
                continue
            if target['confidence'] == 'name' and _scheme_differs(
                    target['version'], detail['fixed'].replace('after ', '')):
                continue
            detail = dict(detail, open=False, basis='vendor',
                          unbounded=not detail['fixed'] and (
                              detail['range'] == 'all versions' or not entry.get('versions')))
            if best is None or (best['range'] == _NOT_LISTED and detail['range'] != _NOT_LISTED) or \
                    (detail['fix_exact'] and not best['fix_exact'] and detail['range'] != _NOT_LISTED):
                best = detail
        # Enrichment entries often say "default affected" next to a few exact
        # versions; when another entry for the product clears this version,
        # that guess loses.
        if best and cleared and best['range'] == _NOT_LISTED:
            return None
        return best

    # ----------------------------------------------------------- finding -----
    def _finding(self, cve, target, hit):
        cvss = cve.get('cvss') or {}
        kev = cve.get('kev') or {}
        if target['confidence'] == 'name':
            confidence = 'name'
        elif hit.get('inferred'):
            confidence = 'likely'
        else:
            confidence = 'confirmed'
        refs = cve.get('refs') or []
        entry = target['entry']
        return {
            'cve_id': cve['id'],
            'published': cve.get('published') or '',
            'severity': cvss.get('severity') or 'Unknown',
            'cvss_score': cvss.get('score'),
            'cvss_vector': cvss.get('vector') or '',
            'kev': bool(kev),
            'kev_added': kev.get('added') or '',
            'kev_due': kev.get('due') or '',
            'component': target['kind'],
            'product': target['name'],
            'installed_version': target['shown_version'],
            'vulnerable_range': hit['range'],
            'fixed_in': hit['fixed'],
            'fix_exact': hit['fix_exact'],
            'confidence': confidence,
            'basis': hit['basis'],
            'source': target['item'].get('source') or ('os' if target['kind'] == 'os' else ''),
            'brew': target['item'].get('brew') or '',
            'cask': target['item'].get('cask') or '',
            'path': target['item'].get('path') or '',
            'update_hint': fill(entry['update'], target['version']) if entry else '',
            'line_depth': entry['line'] if entry else 1,
            'description': cve.get('desc') or '',
            'advisory': refs[0][0] if refs else '',
            'nvd_url': NVD_CVE_URL + cve['id'],
        }
