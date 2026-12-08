"""Optional help from a language model.

Two jobs:
  * map a program the product map does not know to the names its CVE records
    are filed under, so later checks can match it by version
  * explain a finding in plain words

Three kinds of provider:
  local      LM Studio or Ollama on this Mac (OpenAI-style API, no key)
  openai     a hosted OpenAI-style API (OpenAI, OpenRouter, Groq, ...), with a key
  anthropic  Claude, through the official anthropic package

The model never decides a version or a command. A CVE name it picks is kept
only if it is one of the names offered to it from the local CVE database, and
nothing is saved until the person approves it in the window. Homebrew update
commands come from the inventory (what brew reports as installed), never from
the model.
"""
import json
import os
import platform
import re
import time
import urllib.error
import urllib.request
from datetime import datetime

from . import macutil, netutil
from .cve_fetcher import norm
from .matcher import COMPANY_WORDS, clean_name

LOCAL_SERVERS = (('LM Studio', 'http://127.0.0.1:1234'), ('Ollama', 'http://127.0.0.1:11434'))
PROVIDERS = ('local', 'openai', 'anthropic')
DEFAULT_CLAUDE_MODEL = 'claude-opus-5-5'
SETTINGS_FILE = 'ai_settings.json'
NO_CLAUDE_CREDENTIALS = ('No Claude credentials: paste an API key, set ANTHROPIC_API_KEY, '
                         'or run "ant auth login".')

# Words too common in CVE product names to narrow a search.
_SEARCH_STOP = COMPANY_WORDS | {
    'apple', 'macos', 'mac', 'osx', 'update', 'updater', 'tools', 'tool', 'driver', 'drivers', 'runtime',
    'service', 'services', 'client', 'server', 'manager', 'setup', 'installer', 'helper', 'plugin',
    'edition', 'launcher', 'components', 'package', 'version', 'free', 'portable'}
# Claude models that accept output_config.effort, and those that take the
# server-side refusal fallback.
_EFFORT_MODELS = re.compile(r'^claude-(fable|mythos|opus-5|opus-4-[678]|sonnet-5|sonnet-4-6|haiku-5)')
_FALLBACK_MODELS = {'claude-fable-5-2', 'claude-fable-5-1', 'claude-opus-5-5', 'claude-opus-5',
                    'claude-sonnet-5-5'}


# An answer is a few KB; a server that keeps sending is cut off here.
MAX_ANSWER = 4 << 20


# What a dropped or garbled connection raises: urllib gives OSError, http.client its own.
_NET_ERRORS = (OSError,) + netutil.CUT_SHORT


class ModelError(Exception):
    """A model request failed; the message is meant for the person."""


def _strip_thinking(text):
    # Reasoning models served by LM Studio and Ollama put their reasoning in
    # <think> tags inside the answer. str.find, as a regex over an answer of
    # repeated open tags takes quadratic time.
    text, out, pos = text or '', [], 0
    while True:
        start = text.find('<think>', pos)
        if start < 0:
            out.append(text[pos:])
            break
        end = text.find('</think>', start)
        out.append(text[pos:start])
        if end < 0:
            break  # the model ran out of room while still reasoning: there is no answer
        pos = end + len('</think>')
    text = ''.join(out)
    if '</think>' in text:
        text = text.split('</think>', 1)[1]
    return text.strip()


def extract_json(text):
    """The first JSON object in a model's answer (fenced or bare)."""
    text = _strip_thinking(text)
    start = text.find('{')
    if start < 0:
        raise ModelError('The model did not answer with JSON. Try again or pick another model.')
    decoder = json.JSONDecoder()
    while start >= 0:
        try:
            value, _end = decoder.raw_decode(text, start)
        except ValueError:
            value = None
        if isinstance(value, dict):
            return value
        start = text.find('{', start + 1)
    raise ModelError('The model answered with broken JSON. Try again or pick another model.')


def _computer_name():
    ok, out, _err = macutil.run(['scutil', '--get', 'ComputerName'], timeout=5)
    return out.strip() if ok else ''


# Command lines in malware findings can carry credentials (curl -H "Authorization: ...",
# --password=..., token=... in a URL, user:pass@host). Each pattern keeps group 1 and
# masks the rest. No two unbounded repeats sit next to each other, so the time stays
# linear on long whitespace runs.
# A closing quote may be missing: details are cut at 300 characters.
_VALUE = r'(?:"[^"\n]{1,200}"?|\'[^\'\n]{1,200}\'?|[^\s"\'&;]{4,})'
# After a colon only a quoted value or one with a digit: CVE text says "token: validation".
_COLON_VALUE = r'(?:"[^"\n]{1,200}"?|\'[^\'\n]{1,200}\'?|(?=[^\s"\'&;]{0,200}\d)[^\s"\'&;]{4,})'
_KEY_WORDS = r'(?:api[_-]?key|access[_-]?key|token|secret|password|passwd|pwd|signature|credential)'
_SECRETS = [re.compile(p) for p in (
    r'(?i)((?:proxy-)?authorization:[ \t]*(?:bearer|basic|token|digest)[ \t]+)' + _VALUE,
    # Without a scheme word: CVE text says "Missing authorization: attackers".
    r'(?i)((?:proxy-)?authorization:[ \t]*)' + _COLON_VALUE,
    # Only name=value pairs: CVE text says "the Set-Cookie: header".
    r'(?i)((?:set-)?cookie:[ \t]*)(?=[^\s=;"\']{1,100}=)[^\n"\']+',
    r'(?i)(\b\w{0,40}' + _KEY_WORDS + r'\w{0,40}["\']?[ \t]*=[ \t]*)' + _VALUE,
    # (?!:) because C++ names have "Tokenizer::parseError".
    r'(?i)(\b\w{0,40}' + _KEY_WORDS + r'["\']?[ \t]*:(?!:)[ \t]*)' + _COLON_VALUE,
    # aws_secret_access_key VALUE: only a key-like value, as CVE text says "the secret_key parameter".
    r'(?i)(\b[a-z0-9]{1,40}(?:_[a-z0-9]{1,40}){0,6}_(?:key|token|secret|password)[ \t]+)'
    r'(?=[^\s]{0,200}\d)[A-Za-z0-9/+=_-]{16,}',
    # Any option named for a secret: --auth-token, --client-secret, --passphrase, --authtoken (ngrok).
    # The word must stand alone in the option name, so --passive and --keychain stay.
    # A bare --key or -key names a file or key ID (openssl -key server.key, gpg --recv-key),
    # as does any --*-file option. A path (two slashes, or ~/ or ./ first), a word like
    # "option" or a setting word (--password-store basic, --auth none) is not a secret;
    # one leading / is, as base64 keys start with it.
    r'(?i)((?:^|\s)--?(?![a-z0-9_-]{0,60}[-_]file(?:[ \t]|=))(?:(?:[a-z0-9-]{0,30}[-_])?(?:api[_-]?key|authtoken'
    r'|token|secret|pass(?:word|phrase)?|passwd|pwd|pw|pin|credentials?|auth|oauth2-bearer)|[a-z0-9-]{0,30}[-_]key)(?:[-_][a-z0-9-]{0,30})?'
    r'(?:[ \t]+|=))(?!(?:~|\.\.?)/|/[^\s/]+/|(?:options?|arguments?|parameters?|flags?|allows?|basic|none|keychain'
    r'|gnome-libsecret|kwallet\d*|auto|true|false|yes|no)(?![^\s"\'&;]))' + _VALUE,
    r'(?i)(\b(?:\w{0,40}_)?pass[ \t]*=[ \t]*)' + _VALUE,
    # STRIPE_KEY=, GITHUB_AUTH=, ?key= and ?jwt= in a URL, pw= in form data. Bare key= only in a URL.
    r'(?i)(\b\w{1,40}_(?:key|auth|jwt|pw|pin)["\']?[ \t]*=[ \t]*)' + _VALUE,
    r'(?i)([?&](?:key|auth|jwt|token|access_token|api_?key|pw|password|secret|sig)=)[^&\s"\']+',
    r'(?i)(\bpw[ \t]*=[ \t]*)' + _VALUE,
    # Authorization has its own rule above, which keeps the scheme word.
    # Quoted, the header value runs to the quote; unquoted, it is one word, so CVE text
    # that names a header keeps the rest of its sentence.
    r'(?i)((?:^|\s)-H[ \t]*["\'](?!(?:proxy-)?authorization:)[\w-]{0,40}(?:auth|token|key|secret)[\w-]{0,40}:[ \t]*)'
    r'[^\s"\'][^"\'\n]*',
    r'(?i)((?:^|\s)-H[ \t]*(?!(?:proxy-)?authorization:)[\w-]{0,40}(?:auth|token|key|secret)[\w-]{0,40}:[ \t]*)'
    r'(?=[^\s"\']{0,200}\d)[^\s"\']+',
    r'(\bngrok\b[^|;\n]{0,40}?\bauthtoken[ \t]+)\S+',
    r'(\bsecurity\s+add-\w+-password\b[^|;\n]{0,300}?\s-w[ \t]*)\S+',
    r'(\bmongo\w{0,20}\b[^|;\n]{0,200}?\s(?:-p|--password)[ \t=]+)\S+',
    r'(\bzip\b[^|;\n]{0,200}?\s-P[ \t]*)\S+',
    r'(\b7z[a-z]?\b[^|;\n]{0,200}?\s-p)\S+',
    r'(\bopenssl\b[^|;\n]{0,200}?\s-(?:k|pass(?:in|out)?)[ \t]+)\S+',
    r'((?:^|\s)-U[ \t]*[^\s%]{1,200}%)\S+',
    r'(\blftp\b[^|;\n]{0,200}?\s-u[ \t]*[^\s,]{1,200},)\S+',
    r'(\bcurl\b[^|;\n]{0,200}?\s(?:-E|--cert)[ \t=]*[^\s:]{1,200}:)\S+',
    r'(\bdocker\b[^|;\n]{0,200}?\slogin\b[^|;\n]{0,200}?\s-p[ \t]+)\S+',
    r'(\bvault\s+login\s+(?:-\S+\s+){0,10})\S+',
    r'(hooks\.slack\.com/services/)\S+',
    # //user:pass@host with or without a scheme (mount_smbfs //user:pw@nas/share).
    r'((?:://|(?:^|[\s"\'=])//)[^/\s:@]{1,200}:)[^@\s/]{1,200}(?=@)',
    r'((?:^|\s)(?:-b|--cookie)[ \t=]*["\']?)(?=[^\s=;"\']{1,100}=)[^\s"\']+',
    r'((?:^|\s)(?:-u|--user|--proxy-user)[ \t=]*[^\s:]{0,200}:)\S+',
    r'(\bmysql\w{0,20}\b[^|;\n]{0,200}?\s-p)\S+',
    r'(\bsshpass\b[^|;\n]{0,200}?\s-p[ \t]*)\S+',
    r'(\bredis-cli\b[^|;\n]{0,200}?\s-a[ \t]+)\S+',
    r'(-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----)[^-]{0,10000}(?:-----END [A-Z ]{0,40}PRIVATE KEY-----)?',
    r'()\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[abposr]-[A-Za-z0-9-]{10,}'
    r'|glpat-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}|hvs\.[A-Za-z0-9_-]{20,})',
)]
# Another account's folder names that person.
_OTHER_HOME = re.compile(r'(?i)/Users/(?!Shared(?:/|\b))[^/\s"\']+')


def redact(text):
    """Leave the user folder, the computer name and anything shaped like a credential
    out of text sent away."""
    text = text or ''
    for pattern in _SECRETS:
        text = pattern.sub(lambda m: m.group(1) + '[removed]', text)
    home = os.path.expanduser('~')
    if home and len(home) > 3:
        text = re.sub(re.escape(home), '~', text, flags=re.I)
    text = _OTHER_HOME.sub('/Users/someone', text)
    for node in {platform.node(), platform.node().split('.')[0], _computer_name()}:
        if node and len(node) > 2:
            # Lookarounds, not \b: "Chris MacBook Pro (2)" ends in punctuation.
            text = re.sub(r'(?<!\w)%s(?!\w)' % re.escape(node), 'this Mac', text, flags=re.I)
    return text


# ------------------------------------------------------------------ clients --
class OpenAIStyleClient:
    """LM Studio, Ollama and hosted APIs that speak OpenAI's chat format."""

    def __init__(self, base_url, model='', api_key='', timeout=300):
        base = (base_url or '').strip().rstrip('/')
        if base.endswith('/v1'):
            base = base[:-3]
        if not re.match(r'^https?://', base):
            raise ModelError('The address must start with http:// or https://.')
        self.base, self.model, self.api_key, self.timeout = base, (model or '').strip(), api_key, timeout
        self.progress = None  # called with a short text while an answer streams in
        local = re.match(r'^https?://(127\.0\.0\.1|localhost|\[::1\])(:|/|$)', base)
        if api_key and not local and not base.lower().startswith('https://'):
            raise ModelError('An API key is sent only over https://, or to a server on this Mac.')
        # A system proxy must not catch requests meant for this Mac.
        self._open = urllib.request.build_opener(urllib.request.ProxyHandler({}) if local else
                                                 urllib.request.ProxyHandler(), netutil.SafeRedirect).open

    @property
    def label(self):
        return '%s at %s' % (self.model or 'no model', self.base)

    def _send(self, path, body=None, timeout=None):
        headers = {'Content-Type': 'application/json'}
        if self.api_key:
            headers['Authorization'] = 'Bearer ' + self.api_key
        data = json.dumps(body).encode('utf-8') if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, headers=headers,
                                     method='POST' if data is not None else 'GET')
        try:
            return self._open(req, timeout=timeout or self.timeout)
        except urllib.error.HTTPError as e:
            try:
                detail = e.read()[:400].decode('utf-8', 'replace')
            finally:
                e.close()
            if e.code in (401, 403):
                raise ModelError('%s refused the request (HTTP %d): check the API key.' % (self.base, e.code)) from e
            raise ModelError('%s answered HTTP %d: %s' % (self.base, e.code, detail)) from e
        except _NET_ERRORS as e:
            raise ModelError('Could not reach %s (%s). Is the server running?'
                             % (self.base, getattr(e, 'reason', e))) from e

    def _call(self, path, body=None, timeout=None):
        try:
            with self._send(path, body, timeout) as r:
                return json.loads(self._read_all(r).decode('utf-8'))
        except _NET_ERRORS as e:
            raise ModelError('%s stopped answering (%s).' % (self.base, e)) from e
        except ValueError:
            raise ModelError('%s did not answer with JSON.' % self.base) from None

    def _chat(self, body):
        """The answer text of a chat request sent with "stream": true."""
        # Streamed, because a local model can think for minutes before the
        # first word of its answer; the socket timeout then only has to cover
        # the gap between two tokens.
        with self._send('/v1/chat/completions', body) as r:
            try:
                if 'text/event-stream' not in (r.headers.get('Content-Type') or ''):
                    data = json.loads(self._read_all(r).decode('utf-8'))  # a server that ignores "stream"
                    return data['choices'][0]['message'].get('content') or ''
                return self._read_stream(r)
            except _NET_ERRORS as e:
                raise ModelError('%s stopped answering (%s).' % (self.base, e)) from e
            except (ValueError, KeyError, IndexError, TypeError, AttributeError):
                raise ModelError('Unexpected answer from %s.' % self.base) from None

    def _read_all(self, response):
        body = response.read(MAX_ANSWER + 1)
        if len(body) > MAX_ANSWER:
            raise self._too_long()
        return body

    def _too_long(self):
        return ModelError('%s sent more than %d MB.' % (self.base, MAX_ANSWER >> 20))

    def _read_stream(self, response):
        """The joined answer text of a server-sent-events chat response."""
        parts, thinking, last, size, read = [], 0, 0.0, 0, 0
        while True:
            # The answer cap counts only answer text; a server sending one endless line,
            # or endless lines that are not answer text, is cut off here.
            raw = response.readline(MAX_ANSWER + 1)
            if not raw:
                break
            read += len(raw)
            if len(raw) > MAX_ANSWER or read > 4 * MAX_ANSWER:
                raise self._too_long()
            line = raw.decode('utf-8', 'replace').strip()
            if not line.startswith('data:'):
                continue
            line = line[5:].strip()
            if line == '[DONE]':
                break
            try:
                chunk = json.loads(line)
            except ValueError:
                continue
            if chunk.get('error'):
                err = chunk['error']
                raise ModelError('%s: %s' % (self.base, err.get('message') if isinstance(err, dict) else err))
            for choice in chunk.get('choices') or []:
                delta = choice.get('delta') or {}
                if delta.get('content'):
                    parts.append(delta['content'])
                    size += len(delta['content'])  # characters here, bytes in _read_all
                    if size > MAX_ANSWER:
                        raise self._too_long()
                elif delta.get('reasoning_content') or delta.get('reasoning'):
                    thinking += 1
            if self.progress and time.time() - last >= 1:
                last = time.time()
                self.progress('writing the answer, %d tokens' % len(parts) if parts
                              else 'reasoning, %d tokens' % thinking)
        return ''.join(parts)

    def models(self):
        data = self._call('/v1/models', timeout=10)
        # LM Studio lists its embedding models too; they cannot answer.
        return sorted({m.get('id') for m in data.get('data') or []
                       if m.get('id') and 'embed' not in m['id'].lower()})

    def ask(self, system, user, max_tokens=8000):
        if not self.model:
            raise ModelError('Choose a model first.')
        body = {'model': self.model, 'stream': True, 'temperature': 0.1, 'max_tokens': max_tokens,
                'messages': [{'role': 'system', 'content': system}, {'role': 'user', 'content': user}]}
        try:
            text = self._chat(body)
        except ModelError as e:
            # Newer OpenAI models take max_completion_tokens and no temperature.
            if 'max_tokens' not in str(e) and 'temperature' not in str(e):
                raise
            body.pop('temperature')
            body['max_completion_tokens'] = body.pop('max_tokens')
            text = self._chat(body)
        text = _strip_thinking(text)
        if not text:
            raise ModelError('The model returned an empty answer. A reasoning model may have run out of '
                             'room; try again or pick another model.')
        return text


class AnthropicClient:
    """Claude through the official SDK. With no key given, the SDK finds its own
    credentials: ANTHROPIC_API_KEY, or a profile from "ant auth login"."""

    def __init__(self, model='', api_key='', timeout=300):
        try:
            import anthropic
        except ImportError:
            raise ModelError('The Claude option needs the anthropic package: pip install anthropic') from None
        self._sdk = anthropic
        self.model = (model or DEFAULT_CLAUDE_MODEL).strip()
        self.progress = None
        try:
            self.client = (anthropic.Anthropic(api_key=api_key, timeout=timeout) if api_key
                           else anthropic.Anthropic(timeout=timeout))
        except anthropic.AnthropicError as e:
            raise self._translate(e) from e

    @property
    def label(self):
        return '%s (Anthropic)' % self.model

    def _translate(self, e):
        a = self._sdk
        if isinstance(e, a.AuthenticationError):
            return ModelError('The Claude API rejected the key.')
        if isinstance(e, a.PermissionDeniedError):
            return ModelError('This key may not use %s.' % self.model)
        if isinstance(e, a.NotFoundError):
            return ModelError('Model %s was not found.' % self.model)
        if isinstance(e, a.RateLimitError):
            return ModelError('Rate limited by the Claude API. Try again in a minute.')
        if isinstance(e, a.BadRequestError):
            return ModelError('The Claude API refused the request: %s' % e.message)
        if isinstance(e, a.APIStatusError):
            return ModelError('Claude API error %s: %s' % (e.status_code, e.message))
        if isinstance(e, a.APIConnectionError):
            return ModelError('Could not reach the Claude API. Check the network.')
        if isinstance(e, getattr(a, 'CredentialsError', ())):
            return ModelError(NO_CLAUDE_CREDENTIALS)
        return ModelError(str(e) or e.__class__.__name__)

    def _call(self, fn):
        try:
            return fn()
        except self._sdk.AnthropicError as e:
            raise self._translate(e) from e
        except TypeError as e:
            # With no key, token or profile the SDK raises a plain TypeError
            # when it builds the request, not one of its own errors.
            if 'authentication' not in str(e):
                raise
            raise ModelError(NO_CLAUDE_CREDENTIALS) from e

    def models(self):
        return self._call(lambda: [m.id for m in self.client.models.list()])

    def ask(self, system, user, max_tokens=16000):
        beta, kw = claude_request(self.model, system, user, max_tokens)
        api = self.client.beta.messages if beta else self.client.messages
        response = self._call(lambda: api.create(**kw))
        if response.stop_reason == 'refusal':
            details = getattr(response, 'stop_details', None)
            raise ModelError('Claude declined this request (%s).'
                             % (getattr(details, 'category', None) or 'no reason given'))
        text = ''.join(b.text for b in response.content if b.type == 'text').strip()
        if not text:
            raise ModelError('Claude returned no text (stop reason: %s).' % response.stop_reason)
        return text


def claude_request(model, system, user, max_tokens=16000):
    """(use the beta endpoint, keyword arguments) for one Claude request."""
    kw = {'model': model, 'max_tokens': max_tokens, 'system': system,
          'messages': [{'role': 'user', 'content': user}]}
    if _EFFORT_MODELS.match(model):
        kw['output_config'] = {'effort': 'medium'}
    if model in _FALLBACK_MODELS:
        # A security tool's text can trip a safety classifier; the fallback
        # re-runs a declined request on another model inside the same call.
        kw['betas'] = ['server-side-fallback-2026-07-01']
        kw['fallbacks'] = 'default'
        return True, kw
    return False, kw


def make_client(provider, url='', model='', api_key=''):
    if provider == 'anthropic':
        return AnthropicClient(model, api_key)
    if provider == 'openai':
        if not api_key:
            raise ModelError('A hosted API needs its API key.')
        return OpenAIStyleClient(url, model, api_key)
    return OpenAIStyleClient(url or LOCAL_SERVERS[0][1], model)


def find_local_servers():
    """[(name, url, models)] for the local servers that answer."""
    found = []
    for name, url in LOCAL_SERVERS:
        try:
            found.append((name, url, OpenAIStyleClient(url, timeout=3).models()))
        except ModelError:
            continue
    return found


# ------------------------------------------------------------- key storage --
KEYCHAIN_SERVICE = 'MacVulCheck'


def protect_key(key, account='api-key'):
    """Store the key in the login keychain; the settings file keeps only a
    reference to it. Returns that reference."""
    # find-generic-password prints anything outside printable ASCII as hex, so
    # such a key would come back changed; real API keys are plain ASCII.
    if not key or not all(' ' <= c <= '~' for c in key):
        raise OSError('An API key is plain letters, digits and punctuation; this one is not.')
    # Sent on stdin through security's own command mode, so ps never shows the key.
    command = 'add-generic-password -U -s %s -a %s -w %s\n' % tuple(
        '"%s"' % v.replace('\\', '\\\\').replace('"', '\\"') for v in (KEYCHAIN_SERVICE, account, key))
    ok, _out, err = macutil.run(['security', '-i'], timeout=20, input_bytes=command.encode('ascii'))
    if not ok:
        raise OSError('The keychain did not store the key: %s' % (err.strip().splitlines() or ['unknown error'])[-1])
    return 'keychain:' + account


def unprotect_key(ref):
    if not str(ref).startswith('keychain:'):
        raise OSError('Unknown key reference.')
    ok, out, err = macutil.run(['security', 'find-generic-password', '-s', KEYCHAIN_SERVICE,
                                '-a', ref.split(':', 1)[1], '-w'], timeout=20)
    if not ok:
        raise OSError('The keychain did not return the key: %s' % (err.strip() or 'not found'))
    return out.rstrip('\n')


def forget_key(account='api-key'):
    macutil.run(['security', 'delete-generic-password', '-s', KEYCHAIN_SERVICE, '-a', account], timeout=20)


def load_settings(data_dir):
    settings = macutil.load_json_dict(os.path.join(data_dir, SETTINGS_FILE))
    if settings.get('provider') not in PROVIDERS:
        settings['provider'] = 'local'
    for p in PROVIDERS:
        if not isinstance(settings.get(p), dict):
            settings[p] = {}
    return settings


def save_settings(data_dir, settings):
    os.makedirs(data_dir, exist_ok=True)
    with macutil.new_file(os.path.join(data_dir, SETTINGS_FILE), encoding='utf-8') as f:
        json.dump(settings, f, indent=1)


# ------------------------------------------------------- product mapping ----
def search_words(item):
    """Words to look for among the CVE database's product names."""
    name = clean_name(item.get('name')).lower()
    words = re.findall(r'[a-z0-9]+', name)
    pub = re.findall(r'[a-z0-9]+', (item.get('publisher') or '').lower())
    out = []
    joined = norm(name)
    if len(joined) >= 4:
        out.append(joined)
    for w in words + pub:
        if len(w) >= 4 and not w.isdigit() and w not in _SEARCH_STOP and w not in out:
            out.append(w)
    return out[:6]


def candidate_names(store, item, per_word=25, limit=60):
    """{vendor:product key: record count} the model may choose from."""
    # Words come most specific first (the whole name, then its words, then the
    # publisher's), so names that match the program itself are kept when a
    # common word like "mail" brings in many others.
    found = {}
    for w in search_words(item):
        for key, n in sorted(store.search_keys([w], per_word).items(), key=lambda kv: -kv[1]):
            if len(found) >= limit:
                return found
            if len(key) <= 80:  # a few records carry a whole sentence as the product name
                found.setdefault(key, n)
    return found


MAP_SYSTEM = ('You match macOS programs to the names their CVE records are filed under. '
              'Reply with one JSON object and nothing else.')


def map_prompt(item, candidates):
    lines = ['Program: %s' % item.get('name'), 'Publisher: %s' % (item.get('publisher') or 'unknown'),
             'Installed version: %s' % (item.get('version') or 'unknown'), '',
             'The local CVE database files records under these vendor:product names '
             '(record count in brackets):']
    lines += ['- %s (%d)' % (k, n) for k, n in candidates.items()]
    lines += ['',
              'Answer with:',
              '"names": the names from the list that are this exact program. Not a plugin for it, not '
              'another product of the same vendor, not an unrelated product with a similar name. Copy '
              'them exactly as listed. Use [] when none fits.',
              '"reason": one short sentence.',
              '{"names": [], "reason": ""}']
    return redact('\n'.join(lines))


def suggest_mapping(client, store, item):
    """Ask the model, then keep only what checks out. Returns a suggestion
    dict for the window; 'entry' is what would be saved, or None."""
    candidates = candidate_names(store, item)
    result = {'program': item.get('name') or '', 'version': item.get('version') or '',
              'publisher': item.get('publisher') or '', 'candidates': len(candidates),
              'names': [], 'rejected_names': [], 'reason': '', 'model': client.label, 'entry': None}
    if not candidates:
        result['reason'] = 'The CVE database has no product names that share a word with this program.'
        return result
    answer = extract_json(client.ask(MAP_SYSTEM, map_prompt(item, candidates)))
    picked = answer.get('names') or []
    if isinstance(picked, str):
        picked = [picked]
    for name in picked:
        key = str(name).strip().lower()
        (result['names'] if key in candidates else result['rejected_names']).append(key)
    result['names'] = sorted(set(result['names']))
    result['reason'] = str(answer.get('reason') or '')[:300]
    if result['names']:
        base = clean_name(result['program']).lower() or result['program'].lower()
        result['entry'] = {
            'match': '^' + re.escape(base) + r'(?![a-z0-9])',
            'names': [k.split(':', 1) for k in result['names']],
            'update': '', 'line': 1,
            'program': result['program'],
            'source': 'suggested by %s, approved %s' % (client.label, datetime.now().strftime('%Y-%m-%d')),
        }
    return result


# ------------------------------------------------------------ explanations --
EXPLAIN_SYSTEM = ('You explain findings from a macOS security check to the owner of the Mac, who is not a '
                  'security specialist. Use only the facts given. Do not invent version numbers, CVE details '
                  'or commands. Plain text, no headings or tables, under 180 words.')


def explain_plan_prompt(entry, findings):
    by_id = {f.get('cve_id'): f for f in findings or []}
    lines = ['Program: %s, installed version %s' % (entry.get('product'), entry.get('installed_version')),
             'Update to: %s' % (entry.get('target_version') or 'the current release'),
             'Open CVEs: %d, worst severity %s, %d exploited in real attacks (CISA list)' % (
                 entry.get('cve_count') or 0, entry.get('worst_severity'), entry.get('kev_count') or 0),
             'Fix the check suggests: %s' % (entry.get('command') or '; '.join(entry.get('steps') or [])), '',
             'The most serious CVEs:']
    for cve_id in (entry.get('cves') or [])[:8]:
        f = by_id.get(cve_id) or {}
        lines.append('- %s, %s%s: %s' % (cve_id, f.get('severity') or 'unknown severity',
                                         ', exploited' if f.get('kev') else '',
                                         (f.get('description') or '')[:300]))
    lines += ['', 'What is the risk, how urgent is it, and what should I do?']
    return redact('\n'.join(lines))


def explain_finding_prompt(finding, detail, how):
    return redact('Finding: %s\nDetail: %s\nWhat the check suggests: %s\n\n'
                  'What does this mean, how worried should I be, and what should I do?'
                  % (finding, detail or 'none', how or 'none'))
