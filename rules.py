from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar, copy_context
from dataclasses import dataclass
import json
import re
import secrets
import time
from urllib.parse import urlsplit


MASK = '[SECURE-FILL-MASKED]'
_CANARY: ContextVar[str | None] = ContextVar('hermes_secure_fill_canary', default=None)
ENV_KEY = re.compile(r'SECURE_FILL_[A-Z0-9_]+')
OPERATIONS = ('check', 'fill', 'clear')
RESULTS = frozenset({'target_ok', 'filled', 'cleared', 'wrong_site', 'field_unavailable',
                     'field_occupied', 'expired', 'mask_unavailable', 'write_unconfirmed', 'not_owned'})
KEYS = {'id', 'enabled', 'revoked', 'expires_at', 'origin', 'path', 'query', 'field_id', 'form_id', 'env_key'}


def schema(name):
    return {'name': name, 'description': 'Check, fill or clear one owner-configured HTTPS field. '
            'Pass a rule ID or a unique field ID, never a value. Does not submit the form.',
            'parameters': {'type': 'object', 'properties': {
                'operation': {'type': 'string', 'enum': list(OPERATIONS)},
                'rule_id': {'type': 'string'}, 'field': {'type': 'string'}},
                'required': ['operation'], 'additionalProperties': False}}


@dataclass(frozen=True)
class Rule:
    id: str
    enabled: bool
    revoked: bool
    expires_at: int | None
    origin: str
    path: str
    query: str | None
    field_id: str
    form_id: str | None
    env_key: str

    @classmethod
    def parse(cls, item):
        if not isinstance(item, dict) or not item.keys() <= KEYS:
            raise ValueError
        r = cls(item['id'], item['enabled'], item.get('revoked', False), item.get('expires_at'),
                item['origin'], item['path'], item.get('query'), item['field_id'], item.get('form_id'), item['env_key'])
        if (type(r.enabled) is not bool or type(r.revoked) is not bool or
                (r.expires_at is not None and (type(r.expires_at) is not int or not 0 < r.expires_at <= 253402300799))):
            raise ValueError
        if not all(isinstance(s, str) and s and len(s) <= 2048 and all(ord(c) >= 32 and ord(c) != 127 for c in s)
                   for s in (r.id, r.origin, r.path, r.field_id, r.env_key)):
            raise ValueError
        if r.form_id is not None and (not isinstance(r.form_id, str) or not r.form_id or len(r.form_id) > 2048 or
                                      any(ord(c) < 32 or ord(c) == 127 for c in r.form_id)):
            raise ValueError
        if r.query is not None and (not isinstance(r.query, str) or
                                    (r.query != '' and not re.fullmatch(r'\?[!-~]+', r.query)) or '#' in r.query):
            raise ValueError
        origin = urlsplit(r.origin)
        host = origin.hostname
        if (not r.origin.startswith('https://') or not host or origin.username is not None or
                origin.password is not None or origin.path or origin.query or origin.fragment or
                re.search(r'[^a-z0-9.\-:\[\]]', origin.netloc) or origin.port in (0, 443) or
                r.origin != 'https://' + origin.netloc or
                not r.path.startswith('/') or re.search(r'[?#\\\s]', r.path) or not ENV_KEY.fullmatch(r.env_key)):
            raise ValueError
        return r

    def live(self, operation='fill'):
        if not self.enabled:
            return 'unauthorized'
        if operation == 'clear':
            return None
        if self.revoked:
            return 'revoked'
        if self.expires_at is not None and self.expires_at <= time.time():
            return 'expired'
        return None


def status(code):
    return json.dumps({'status': code})


def secret(key):
    from agent.secret_scope import get_secret
    return get_secret(key)


def secret_present(key):
    try:
        return bool(secret(key))
    except RuntimeError:
        return False


def page_expression(rule, operation, value=None):
    scope = json.dumps([rule.origin, rule.path, rule.query, rule.field_id, rule.form_id,
                        None if operation == 'clear' else rule.expires_at, rule.id])
    head = f'(() => {{ const [origin,path,query,field,form,expires,rule] = {scope};' + '''
    if (location.protocol !== 'https:' || location.origin !== origin || location.pathname !== path ||
        (query !== null && location.search !== query)) return 'wrong_site';
    if (expires !== null && Date.now() / 1000 >= expires) return 'expired';
    const unique = id => document.querySelectorAll('[id="' + CSS.escape(id) + '"]');
    const fields = unique(field), el = fields[0];
    if (fields.length !== 1 || !(el instanceof HTMLInputElement) || el.type !== 'text' ||
        el.matches(':disabled') || el.readOnly || !el.isConnected || !el.getClientRects().length ||
        !el.checkVisibility({opacityProperty:true, visibilityProperty:true, contentVisibilityAuto:true}))
        return 'field_unavailable';
    if (form !== null) {
        const forms = unique(form);
        if (forms.length !== 1 || !(forms[0] instanceof HTMLFormElement) || el.form !== forms[0]) return 'field_unavailable';
    }
    '''
    if operation == 'check':
        return head + "return 'target_ok'; })()"
    state = '''
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    const css = '-webkit-text-security';
    const owned = globalThis.__hermesSecureFillStyles ??= new WeakMap();
    const prior = owned.get(el);
    const notify = () => {
        el.dispatchEvent(new Event('input', {bubbles:true}));
        el.dispatchEvent(new Event('change', {bubbles:true}));
    };
    const restore = old => {
        if (old.style) el.style.setProperty(css, old.style, old.priority);
        else el.style.removeProperty(css);
        owned.delete(el);
    };
    '''
    if operation == 'clear':
        return head + state + '''
            if (!prior || prior.rule !== rule) return 'not_owned';
            setter.call(el, '');
            notify();
            if (!el.isConnected || el.value !== '') return 'write_unconfirmed';
            restore(prior);
            return 'cleared';
        })()'''
    return head + state + f'const value = {json.dumps(value)};' + '''
        if (el.value !== '' && (!prior || prior.rule !== rule)) return 'field_occupied';
        if (el.maxLength >= 0 && value.length > el.maxLength) return 'field_unavailable';
        const base = prior || {style:el.style.getPropertyValue(css), priority:el.style.getPropertyPriority(css)};
        const next = {rule, style:base.style, priority:base.priority};
        el.style.setProperty(css, 'disc', 'important');
        if (getComputedStyle(el).getPropertyValue(css) !== 'disc') {
            if (!prior) restore(base);
            return 'mask_unavailable';
        }
        owned.set(el, next);
        setter.call(el, value);
        if (el.value !== value) return 'write_unconfirmed';
        notify();
        if (!el.isConnected || el.value !== value || getComputedStyle(el).getPropertyValue(css) !== 'disc')
            return 'write_unconfirmed';
        return 'filled';
    })()'''


@contextmanager
def attached_page(registry, task, cap):
    from tools.browser_supervisor_capture import CapturedCDPInvalid

    supervisor = registry.get(task)
    target = getattr(supervisor, '_driven_target_id', None)
    if not target or not cap.is_valid():
        raise CapturedCDPInvalid('No current Browser target')

    def current():
        if registry.get(task) is not supervisor or getattr(supervisor, '_driven_target_id', None) != target:
            raise CapturedCDPInvalid('Browser target changed')

    sid = cap.call('Target.attachToTarget', {'targetId': target, 'flatten': True}, timeout=5,
                   before_send=current)['result']['sessionId']
    try:
        yield sid, current
    finally:
        try:
            cap.call('Target.detachFromTarget', {'sessionId': sid}, timeout=2)
        except (RuntimeError, TimeoutError):
            pass


class Fill:
    def __init__(self, ctx):
        self.ctx = ctx
        self.hook = None
        self.callback = self.transform

    def rules(self):
        try:
            items = self.ctx.get_config('rules', [])
            if not isinstance(items, list):
                return None
            rules = tuple(Rule.parse(item) for item in items)
            return rules if len({r.id for r in rules}) == len(rules) else None
        except (KeyError, TypeError, ValueError):
            return None

    def hook_is_first(self):
        if getattr(self.hook, 'active', False) is not True:
            return False
        manager = getattr(self.ctx, '_manager', None)
        iter_cb = getattr(manager, 'iter_hook_callbacks', None)
        if not callable(iter_cb):
            return False
        callbacks = tuple(iter_cb('transform_tool_result'))
        return bool(callbacks) and callbacks[0] is self.callback

    def hook_effective(self):
        if not self.hook_is_first():
            return False
        manager = getattr(self.ctx, '_manager', None)
        invoke = getattr(manager, 'invoke_hook', None)
        if not callable(invoke):
            return False
        canary = f'__hsf_canary_{secrets.token_hex(12)}__'
        probe = json.dumps({'probe': canary})
        token = _CANARY.set(canary)
        try:
            if not self.hook_is_first():
                return False
            results = invoke('transform_tool_result', tool_name='browser_exec', args={}, result=probe,
                             tool_call_id=f'hsf_probe_{secrets.token_hex(8)}', status='ok', duration_ms=0)
        except Exception:
            return False
        finally:
            _CANARY.reset(token)
        selected = next((r for r in results if isinstance(r, str)), probe)
        return self.hook_is_first() and selected == json.dumps({'probe': MASK})

    def transform(self, *, result, tool_name=None, **_):
        if not isinstance(result, str):
            return None
        canary = _CANARY.get()
        if canary is not None:
            values = {canary}
        else:
            values = set()
            for key in {r.env_key for r in self.rules() or () if r.enabled}:
                try:
                    v = secret(key)
                except RuntimeError:
                    continue
                if isinstance(v, str) and len(v) >= 4:
                    values.add(v)
        if not values:
            return None
        candidates = values | {json.dumps(v, ensure_ascii=ascii)[1:-1] for v in values for ascii in (True, False)}
        pattern = re.compile('|'.join(re.escape(v) for v in sorted(candidates, key=lambda v: (-len(v), v))))
        output = pattern.sub(MASK, result)
        return output if output != result else None

    def handle(self, args, task_id=None, **_):
        if (not isinstance(args, dict) or set(args) not in ({'operation', 'rule_id'}, {'operation', 'field'}) or
                args['operation'] not in OPERATIONS):
            return status('invalid_request')
        key = 'rule_id' if 'rule_id' in args else 'field'
        if not isinstance(args[key], str) or not args[key]:
            return status('invalid_request')
        rules = self.rules()
        if rules is None:
            return status('invalid_rules')
        hits = [r for r in rules if (r.id if key == 'rule_id' else r.field_id) == args[key]]
        if len(hits) != 1:
            return status('ambiguous_rule' if hits else 'unauthorized')
        rule = hits[0]
        op = args['operation']
        if denied := rule.live(op):
            return status(denied)
        if not isinstance(task_id, str) or not task_id:
            return status('browser_unavailable')
        try:
            return status(self.run(task_id, rule, op))
        except Exception:
            return status('write_unconfirmed')

    def run(self, task, rule, operation):
        from tools.browser_supervisor import SUPERVISOR_REGISTRY
        from tools.browser_supervisor_capture import CapturedCDPInvalid

        try:
            cap = SUPERVISOR_REGISTRY.capture(task, timeout=5)
            transport = urlsplit(cap.cdp_url)
            if transport.scheme != 'ws' or transport.hostname not in ('127.0.0.1', 'localhost', '::1'):
                return 'local_browser_required'
            with attached_page(SUPERVISOR_REGISTRY, task, cap) as (sid, current):
                return self.run_on_page(cap, sid, current, rule, operation)
        except (CapturedCDPInvalid, TimeoutError, KeyError):
            return 'browser_unavailable'

    def run_on_page(self, cap, sid, current, rule, operation):
        from tools.browser_supervisor_capture import CapturedCDPInvalid

        frame = cap.call('Page.getFrameTree', session_id=sid, timeout=5,
                         before_send=current)['result']['frameTree']['frame']['id']
        world = cap.call('Page.createIsolatedWorld', {'frameId': frame, 'worldName': 'Hermes Secure Fill'},
                         session_id=sid, timeout=5, before_send=current)['result']['executionContextId']

        def same_target(other):
            return (other.id, other.enabled, other.origin, other.path, other.query, other.field_id, other.form_id) == (
                rule.id, True, rule.origin, rule.path, rule.query, rule.field_id, rule.form_id)

        def guard(op='check'):
            current()
            live_rules = self.rules() or ()
            if op == 'clear':
                if not any(same_target(r) for r in live_rules):
                    raise PermissionError
                return
            if rule.live(op) or rule not in live_rules:
                raise PermissionError
            if op == 'fill' and not self.hook_is_first():
                raise LookupError

        def evaluate(op, value=None):
            ctx = copy_context()
            try:
                reply = cap.call('Runtime.evaluate', {'expression': page_expression(rule, op, value),
                                 'returnByValue': True, 'contextId': world, 'timeout': 2000},
                                 session_id=sid, timeout=5, before_send=lambda: ctx.run(guard, op))
            except PermissionError:
                return rule.live(op) or 'unauthorized'
            except LookupError:
                return 'text_hook_unavailable'
            except CapturedCDPInvalid:
                return 'browser_unavailable'
            result = reply.get('result', {})
            code = result.get('result', {}).get('value') if not result.get('exceptionDetails') else None
            return code if isinstance(code, str) and code in RESULTS else 'write_unconfirmed'

        if operation == 'clear':
            return evaluate('clear')
        target = evaluate('check')
        if target != 'target_ok':
            return target
        if not self.hook_effective():
            return 'text_hook_unavailable'
        if operation == 'check':
            return 'ready' if secret_present(rule.env_key) else 'missing_secret'
        try:
            guard()
        except PermissionError:
            return rule.live() or 'unauthorized'
        try:
            value = secret(rule.env_key)
        except RuntimeError:
            return 'secret_unavailable'
        if not value:
            return 'missing_secret'
        if len(value) < 4 or '\r' in value or '\n' in value:
            return 'unmaskable_secret'
        if not self.hook_effective():
            return 'text_hook_unavailable'
        return evaluate('fill', value)
