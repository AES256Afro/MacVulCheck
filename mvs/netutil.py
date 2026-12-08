"""Minimal HTTP client (stdlib only)."""
import http.client
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zlib

from . import __version__, macutil

UA = 'MacVulCheck/' + __version__


class HttpError(OSError):
    """An HTTP error status. `message` carries the server's own explanation.
    An OSError, so callers that handle network trouble handle this too."""

    def __init__(self, code, message=''):
        OSError.__init__(self, 'HTTP %s%s' % (code, (': ' + message) if message else ''))
        self.code = code
        self.message = message


_CONTEXT = None


def ssl_context():
    """Certificate checks that work with every Python on a Mac. Python from
    python.org has no CA bundle until its "Install Certificates" script is
    run; macOS keeps one at /etc/ssl/cert.pem, which system updates refresh."""
    global _CONTEXT
    if _CONTEXT is None:
        paths = ssl.get_default_verify_paths()
        have = any(p and os.path.exists(p) for p in (paths.cafile, paths.capath, os.environ.get('SSL_CERT_FILE')))
        if not have and os.path.isfile('/etc/ssl/cert.pem'):
            _CONTEXT = ssl.create_default_context(cafile='/etc/ssl/cert.pem')
        else:
            _CONTEXT = ssl.create_default_context()
    return _CONTEXT


# urllib copies every header onto a redirected request, the API key headers included.
_PRIVATE_HEADERS = {'authorization', 'proxy-authorization', 'x-apikey', 'x-api-key', 'cookie'}


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Follows redirects, but never from https to http, and keeps key headers
    away from any other host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        if old.scheme == 'https' and new.scheme != 'https':
            raise urllib.error.HTTPError(newurl, code, 'refused a redirect from https to %s' % new.scheme,
                                         headers, fp)
        newreq = urllib.request.HTTPRedirectHandler.redirect_request(self, req, fp, code, msg, headers, newurl)
        if newreq is not None and (old.hostname, old.port) != (new.hostname, new.port):
            for name in list(newreq.headers):
                if name.lower() in _PRIVATE_HEADERS:
                    del newreq.headers[name]
        return newreq


_OPENER = None
# These answers (OSV records, VirusTotal reports, NVD .meta files) are KB; the CVE
# feeds themselves go to disk through http_download.
MAX_BODY = 32 << 20


def _open(url, params, headers, timeout, data=None):
    global _OPENER
    if params:
        url = url + '?' + urllib.parse.urlencode(params)
    h = {'User-Agent': UA}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h)
    if _OPENER is None:
        _OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl_context()), SafeRedirect)
    try:
        return _cut_short_as_oserror(_OPENER.open, req, timeout=timeout)
    except urllib.error.HTTPError as e:
        # NVD explains a rejected request in a "message" response header.
        raise HttpError(e.code, e.headers.get('message') or e.reason or '') from e


# A connection dropped in the status line, the headers or the body raises these
# rather than OSError, and every caller handles network trouble as OSError.
_CUT_SHORT = (http.client.HTTPException, EOFError)


def _cut_short_as_oserror(call, *args, **kwargs):
    try:
        return call(*args, **kwargs)
    except _CUT_SHORT as e:
        raise OSError('the connection closed before the whole answer arrived (%s)'
                      % e.__class__.__name__) from e


def _body(r, url):
    """The whole answer, unpacked, at most MAX_BODY bytes."""
    host = urllib.parse.urlsplit(url).hostname
    body = _cut_short_as_oserror(r.read, MAX_BODY + 1)
    if len(body) > MAX_BODY:
        raise OSError('the answer from %s is larger than %d MB' % (host, MAX_BODY >> 20))
    length = r.headers.get('Content-Length') or ''
    # read(n) returns what came when the connection closes early; read() would raise.
    if length.isdigit() and len(body) < int(length):
        raise OSError('the connection closed before the whole answer arrived')
    if (r.headers.get('Content-Encoding') or '').lower() == 'gzip':
        unpack = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            body = unpack.decompress(body, MAX_BODY + 1)
        except zlib.error as e:
            raise OSError('the answer from %s is damaged (%s)' % (host, e)) from e
        if len(body) > MAX_BODY:
            raise OSError('the answer from %s is larger than %d MB' % (host, MAX_BODY >> 20))
        if not unpack.eof:
            raise OSError('the connection closed before the whole answer arrived')
    return body


def http_get_bytes(url, params=None, headers=None, timeout=60):
    h = {'Accept-Encoding': 'gzip'}
    if headers:
        h.update(headers)
    with _open(url, params, h, timeout) as r:
        return _body(r, url)


def http_get_json(url, params=None, headers=None, timeout=60):
    h = {'Accept': 'application/json'}
    if headers:
        h.update(headers)
    return json.loads(http_get_bytes(url, params, h, timeout).decode('utf-8'))


def http_post_json(url, body, timeout=60):
    """POST body as JSON and return the JSON answer."""
    data = json.dumps(body).encode('utf-8')
    with _open(url, None, {'Content-Type': 'application/json', 'Accept': 'application/json'},
               timeout, data) as r:
        return json.loads(_body(r, url).decode('utf-8'))


def http_get_text(url, params=None, headers=None, timeout=60):
    return http_get_bytes(url, params, headers, timeout).decode('utf-8', 'replace')


def http_download(url, dest, timeout=120, progress=None):
    """Stream a URL to a file. `progress(done_bytes, total_bytes)` is optional."""
    with _open(url, None, None, timeout) as r, macutil.new_file(dest, binary=True) as f:
        total = int(r.headers.get('Content-Length') or 0)
        done = 0
        while True:
            try:
                chunk = r.read(1 << 18)
            except _CUT_SHORT as e:
                raise OSError('the download stopped before the end (%s)' % e.__class__.__name__) from e
            if not chunk:
                break
            f.write(chunk)
            done += len(chunk)
            if progress:
                progress(done, total)
    return dest
