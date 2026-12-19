from contextlib import contextmanager
import importlib.util
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('hsf_release', ROOT / '__init__.py')
plugin = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = plugin
spec.loader.exec_module(plugin)


def rule(**overrides):
    return dict(dict(id='account-ref', enabled=True, origin='https://example.org', path='/form',
                     field_id='member_code_input', env_key='SECURE_FILL_MEMBER_CODE'), **overrides)


class Manager:
    def __init__(self, pre_hooks=(), suppress=False):
        self._hooks: dict[str, list] = {'transform_tool_result': list(pre_hooks)}
        self.suppress = suppress

    def register(self, name, fn):
        bucket = self._hooks.setdefault(name, [])
        bucket.append(fn)
        return lambda: bucket.remove(fn) if fn in bucket else None

    def iter_hook_callbacks(self, name):
        return tuple(self._hooks.get(name, ()))

    def invoke_hook(self, name, **kwargs):
        if self.suppress:
            return []
        out = []
        for cb in self._hooks.get(name, ()):
            ret = cb(**kwargs)
            if ret is not None:
                out.append(ret)
        return out


class Lease:
    def __init__(self, release):
        self.active = True
        self._release = release

    def dispose(self):
        if self.active:
            self.active = False
            self._release()


class Context:
    def __init__(self, rules, *, pre_hooks=(), post_hooks=(), suppress=False, with_manager=True):
        self.settings, self.hooks, self.handlers, self.skills = rules, {}, {}, {}
        self._manager = Manager(pre_hooks=pre_hooks, suppress=suppress) if with_manager else None
        self.lease = None
        plugin.register(self)
        for fn in post_hooks:
            self.register_hook('transform_tool_result', fn)

    def get_config(self, key, default):
        return self.settings if key == 'rules' else default

    def register_hook(self, name, fn):
        self.hooks[name] = fn
        release = self._manager.register(name, fn) if self._manager is not None else (lambda: None)
        lease = Lease(release)
        if self.lease is None:
            self.lease = lease
        return lease

    def register_tool(self, name, **definition):
        self.handlers[name] = definition

    def register_skill(self, name, path):
        self.skills[name] = Path(path)

    def call(self, operation, **kwargs):
        arg = {'operation': operation, **(kwargs or {'rule_id': 'account-ref'})}
        return json.loads(self.handlers['secure_fill_chat']['handler'](arg, task_id='fixture'))['status']

    def dispatch_result(self, text, tool_name='browser_exec'):
        assert self._manager is not None
        results = self._manager.invoke_hook('transform_tool_result', tool_name=tool_name, args={},
                                            result=text, status='ok', duration_ms=0)
        return next((r for r in results if isinstance(r, str)), text)


class FakeCap:
    cdp_url = 'ws://127.0.0.1:9222/devtools/browser/test'

    def is_valid(self):
        return True

    def call(self, method, params=None, *, session_id=None, timeout=5, before_send=None):
        if before_send is not None:
            before_send()
        if method == 'Target.attachToTarget':
            return {'result': {'sessionId': 'S1'}}
        if method == 'Page.getFrameTree':
            return {'result': {'frameTree': {'frame': {'id': 'F1'}}}}
        if method == 'Page.createIsolatedWorld':
            return {'result': {'executionContextId': 7}}
        if method == 'Runtime.evaluate':
            expr = (params or {}).get('expression', '')
            if "Date.now() / 1000 >= expires" in expr and ', 1, ' in expr:
                val = 'expired'
            else:
                val = 'target_ok' if "return 'target_ok'" in expr else 'cleared' if "return 'cleared'" in expr else 'filled'
            return {'result': {'result': {'value': val}}}
        return {'result': {}}


@contextmanager
def stub_browser():
    cap = FakeCap()
    sup = types.SimpleNamespace(_driven_target_id='T1')
    reg = types.SimpleNamespace(capture=lambda task, timeout=5: cap, get=lambda task: sup)
    mod_sup = types.ModuleType('tools.browser_supervisor')
    setattr(mod_sup, 'SUPERVISOR_REGISTRY', reg)
    mod_cap = types.ModuleType('tools.browser_supervisor_capture')
    setattr(mod_cap, 'CapturedCDPInvalid', RuntimeError)
    mod_tools = types.ModuleType('tools')
    with patch.dict(sys.modules, {'tools': mod_tools, 'tools.browser_supervisor': mod_sup,
                                  'tools.browser_supervisor_capture': mod_cap}):
        yield


class Contracts(unittest.TestCase):
    def test_both_tools_and_bundled_skill_register(self):
        c = Context([rule()])
        self.assertEqual(set(c.handlers), {'secure_fill', 'secure_fill_chat'})
        self.assertEqual(set(c.skills), {'secure-fill'})
        self.assertTrue(c.skills['secure-fill'].is_file())
        self.assertEqual(c.handlers['secure_fill']['schema']['parameters']['properties']['operation']['enum'],
                         ['check', 'fill', 'clear'])
        self.assertEqual(c.call('submit'), 'invalid_request')
        self.assertEqual(c.call('fill', rule_id='account-ref', env_key='UNRELATED'), 'invalid_request')
        self.assertEqual(c.call('fill', rule_id='account-ref', field='x'), 'invalid_request')

    def test_disabled_expired_and_revoked_rules_do_not_dispatch(self):
        for r, expected in [(rule(enabled=False), 'unauthorized'), (rule(revoked=True), 'revoked'),
                            (rule(expires_at=1), 'expired'), (rule(revoked='false'), 'invalid_rules')]:
            with self.subTest(expected):
                self.assertEqual(Context([r]).call('fill'), expected)
        self.assertEqual(Context([rule()]).call('fill', rule_id='missing'), 'unauthorized')

    def test_rules_reject_unsafe_keys_and_origins(self):
        for r in [rule(env_key='OPENAI_API_KEY'), rule(origin='http://example.org'),
                  rule(origin='https://user@example.org'), rule(origin='https://example.org/path')]:
            self.assertEqual(Context([r]).call('check'), 'invalid_rules')

    def test_duplicate_rule_id_or_ambiguous_field(self):
        self.assertEqual(Context([rule(), rule()]).call('fill'), 'invalid_rules')
        self.assertEqual(Context([rule(), rule(id='other')]).call('fill', field=rule()['field_id']), 'ambiguous_rule')

    def test_secret_present_uses_secret_helper_without_exposing_value(self):
        with patch.object(plugin.rules, 'secret', return_value='ABCD'):
            self.assertTrue(plugin.rules.secret_present('SECURE_FILL_MEMBER_CODE'))
        with patch.object(plugin.rules, 'secret', return_value=''):
            self.assertFalse(plugin.rules.secret_present('SECURE_FILL_MEMBER_CODE'))
        with patch.object(plugin.rules, 'secret', return_value=None):
            self.assertFalse(plugin.rules.secret_present('SECURE_FILL_MEMBER_CODE'))
        with patch.object(plugin.rules, 'secret', side_effect=RuntimeError('unscoped')):
            self.assertFalse(plugin.rules.secret_present('SECURE_FILL_MEMBER_CODE'))

    def test_transform_masks_all_enabled_values_including_escaped_text(self):
        r = rule(revoked=True)
        c = Context([r, rule(id='other', env_key='SECURE_FILL_SECONDARY'),
                     rule(id='off', enabled=False, env_key='SECURE_FILL_OFF')])
        values = {'SECURE_FILL_MEMBER_CODE': 'TEST_Ωmega', 'SECURE_FILL_SECONDARY': 'ABCD',
                  'SECURE_FILL_OFF': 'LEAVE_IN_RESULT'}
        hook = c.hooks['transform_tool_result']
        text = json.dumps(['TEST_Ωmega', 'ABCD', 'LEAVE_IN_RESULT'])
        with patch.object(plugin.rules, 'secret', side_effect=values.__getitem__) as resolver:
            result = hook(result=text, tool_name='browser_exec')
            self.assertEqual(json.loads(result), [plugin.rules.MASK] * 2 + ['LEAVE_IN_RESULT'])
            self.assertEqual({item.args[0] for item in resolver.call_args_list},
                             {'SECURE_FILL_MEMBER_CODE', 'SECURE_FILL_SECONDARY'})

    def test_nontext_media_is_not_replaced(self):
        c = Context([rule()])
        hook = c.hooks['transform_tool_result']
        with patch.object(plugin.rules, 'secret', return_value='TEST_MARKER'):
            self.assertIsNone(hook(result={'_multimodal': True}, tool_name='browser_exec'))
            self.assertIsNone(hook(result='{"_multimodal": true}', tool_name='browser_exec'))
            self.assertEqual(hook(result='Error TEST_MARKER again TEST_MARKER', tool_name='browser_exec'),
                             f'Error {plugin.rules.MASK} again {plugin.rules.MASK}')

    def test_earlier_hook_blocks_check_and_fill_unconditional_and_conditional(self):
        unconditional = lambda **kw: kw['result']
        conditional = lambda **kw: kw['result'] if kw.get('tool_name') == 'browser_exec' else None
        nop_ahead = lambda **kw: None
        with stub_browser(), patch.object(plugin.rules, 'secret', return_value='SECRET_VAL'):
            for label, fn in [('unconditional', unconditional), ('conditional', conditional), ('nop_ahead', nop_ahead)]:
                with self.subTest(label):
                    c = Context([rule()], pre_hooks=[fn])
                    self.assertEqual(c.call('check'), 'text_hook_unavailable')
                    self.assertEqual(c.call('fill'), 'text_hook_unavailable')
            for label, kw in [('suppressed', {'suppress': True}), ('no_manager', {'with_manager': False})]:
                with self.subTest(label):
                    c = Context([rule()], **kw)
                    self.assertEqual(c.call('check'), 'text_hook_unavailable')
                    self.assertEqual(c.call('fill'), 'text_hook_unavailable')
            c = Context([rule()])
            assert c.lease is not None
            c.lease.dispose()
            self.assertEqual(c.call('check'), 'text_hook_unavailable')
            self.assertEqual(c.call('fill'), 'text_hook_unavailable')

            c_mid = Context([rule()])
            assert c_mid._manager is not None
            mgr = c_mid._manager
            orig_call = FakeCap.call

            def inject_on_fill(cap_self, method, params=None, *, session_id=None, timeout=5, before_send=None):
                if method == 'Runtime.evaluate' and "return 'filled'" in (params or {}).get('expression', ''):
                    mgr._hooks['transform_tool_result'].insert(0, unconditional)
                return orig_call(cap_self, method, params, session_id=session_id, timeout=timeout, before_send=before_send)

            with patch.object(FakeCap, 'call', inject_on_fill):
                self.assertEqual(c_mid.call('fill'), 'text_hook_unavailable')

    def test_later_hook_allows_fill_and_preserves_first_string_wins_redaction(self):
        later = lambda **kw: kw['result'] + ':later' if isinstance(kw.get('result'), str) else None
        c = Context([rule()], post_hooks=[later])
        with stub_browser(), patch.object(plugin.rules, 'secret', return_value='SECRET_VAL'):
            self.assertEqual(c.call('check'), 'ready')
            self.assertEqual(c.call('fill'), 'filled')
            self.assertEqual(c.dispatch_result('got SECRET_VAL here'), f'got {plugin.rules.MASK} here')
            self.assertEqual(c.dispatch_result('benign output'), 'benign output:later')

    def test_clear_and_redaction_survive_expiry_and_revocation_while_blocking_fills(self):
        with stub_browser(), patch.object(plugin.rules, 'secret', return_value='SECRET_VAL'):
            c_exp = Context([rule(expires_at=1)])
            self.assertEqual(c_exp.call('check'), 'expired')
            self.assertEqual(c_exp.call('fill'), 'expired')
            self.assertEqual(c_exp.call('clear'), 'cleared')
            self.assertEqual(c_exp.dispatch_result('leak SECRET_VAL'), f'leak {plugin.rules.MASK}')

            c_rev = Context([rule(revoked=True)])
            self.assertEqual(c_rev.call('check'), 'revoked')
            self.assertEqual(c_rev.call('fill'), 'revoked')
            self.assertEqual(c_rev.call('clear'), 'cleared')
            self.assertEqual(c_rev.dispatch_result('leak SECRET_VAL'), f'leak {plugin.rules.MASK}')

            c_off = Context([rule(enabled=False)])
            self.assertEqual(c_off.call('check'), 'unauthorized')
            self.assertEqual(c_off.call('fill'), 'unauthorized')
            self.assertEqual(c_off.call('clear'), 'unauthorized')

            r_obj = plugin.rules.Rule.parse(rule())
            fill_js = plugin.rules.page_expression(r_obj, 'fill', 'ABCD')
            self.assertIn('const next = {rule, style:base.style, priority:base.priority};', fill_js)
            self.assertIn('owned.set(el, next);', fill_js)

            c_mut = Context([rule(expires_at=2000000000)])
            self.assertEqual(c_mut.call('fill'), 'filled')
            c_mut.settings = [rule(expires_at=1)]
            self.assertEqual(c_mut.call('check'), 'expired')
            self.assertEqual(c_mut.call('fill'), 'expired')
            self.assertEqual(c_mut.call('clear'), 'cleared')
            c_mut.settings = []
            self.assertEqual(c_mut.call('clear'), 'unauthorized')


if __name__ == '__main__':
    unittest.main()
