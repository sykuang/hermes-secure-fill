from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs


PLUGIN = 'hermes-secure-fill'
KEY = 'SECURE_FILL_MEMBER_CODE'
FIELD = 'member_code_input'
MASK = '[SECURE-FILL-MASKED]'
PLUGIN_ROOT = Path(__file__).resolve().parents[1]


def digest(root: Path) -> dict[str, str]:
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob('*')) if p.is_file() and '__pycache__' not in p.parts and '.git' not in p.parts}


def make_cert(root: Path) -> tuple[Path, Path, str]:
    key, crt = root / 'key.pem', root / 'cert.pem'
    openssl = shutil.which('openssl') or 'openssl'
    subprocess.run([openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes', '-days', '1',
                    '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
                    '-keyout', str(key), '-out', str(crt)], check=True, capture_output=True, timeout=30)
    pub = subprocess.check_output([openssl, 'x509', '-in', str(crt), '-pubkey', '-noout'], timeout=10)
    der = subprocess.check_output([openssl, 'pkey', '-pubin', '-outform', 'der'], input=pub, timeout=10)
    return key, crt, base64.b64encode(hashlib.sha256(der).digest()).decode()


def yaml_dump(data: dict, indent: int = 0) -> str:
    out = []
    for k, v in data.items():
        if isinstance(v, dict):
            out.append(' ' * indent + f'{k}:')
            out.append(yaml_dump(v, indent + 2))
        else:
            out.append(' ' * indent + f'{k}: {json.dumps(v)}')
    return '\n'.join(out)


def clean_env(folder: Path) -> dict[str, str]:
    home, hh, tmp = folder / 'home', folder / 'profile', folder / 'tmp'
    env = {
        'PATH': '/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin',
        'HOME': str(home),
        'HERMES_HOME': str(hh),
        'TMPDIR': str(tmp),
        'LANG': 'en_US.UTF-8',
        'LC_ALL': 'en_US.UTF-8',
        'TERM': 'dumb',
        'NO_COLOR': '1',
        'OPENAI_API_KEY': 'dummy-fixture-key',
        'PYTHONUNBUFFERED': '1',
        'PYTHONDONTWRITEBYTECODE': '1',
        'HERMES_SKIP_UPDATE_CHECK': '1',
    }
    for extra in ('XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'UV_CACHE_DIR', 'PIP_CACHE_DIR', 'HERMES_RUNTIME_DIR'):
        env[extra] = str(folder / extra)
    for k in ('HOME', 'HERMES_HOME', 'TMPDIR', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME',
              'UV_CACHE_DIR', 'PIP_CACHE_DIR', 'HERMES_RUNTIME_DIR'):
        Path(env[k]).mkdir(mode=0o700, parents=True, exist_ok=True)
    return env


def run_cmd(cmd: list[str], env: dict[str, str], timeout: int) -> tuple[int, str]:
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, start_new_session=True, text=True)
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            out, _ = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            out, _ = proc.communicate()
    return proc.returncode, out or ''


def serve_http(handler_cls, tls: tuple[Path, Path] | None = None):
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler_cls)
    if tls is not None:
        key, crt = tls
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def make_mock_handler(driver):
    class Handler(http.server.BaseHTTPRequestHandler):
        def _send(self, code: int, obj: dict):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.rstrip('/').endswith('/models'):
                return self._send(200, {'object': 'list', 'data': [{'id': 'mock-driver', 'object': 'model', 'owned_by': 'test'}]})
            self._send(404, {'error': 'not found'})

        def do_POST(self):
            n = int(self.headers.get('Content-Length') or 0)
            raw = self.rfile.read(n) or b'{}'
            body = json.loads(raw)
            if not self.path.rstrip('/').endswith('/chat/completions'):
                return self._send(404, {'error': 'not found'})
            msg = driver.respond(body, raw, tuple(self.headers.items()))
            finish = 'tool_calls' if msg.get('tool_calls') else 'stop'
            if body.get('stream'):
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.end_headers()
                delta = {'role': 'assistant', 'content': msg.get('content')}
                if msg.get('tool_calls'):
                    delta['tool_calls'] = [dict(tc, index=i) for i, tc in enumerate(msg['tool_calls'])]
                for chunk in ({'choices': [{'index': 0, 'delta': delta, 'finish_reason': None}]},
                              {'choices': [{'index': 0, 'delta': {}, 'finish_reason': finish}],
                               'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2}}):
                    chunk.update({'id': 'mock', 'object': 'chat.completion.chunk', 'model': 'mock-driver', 'created': int(time.time())})
                    self.wfile.write(b'data: ' + json.dumps(chunk).encode() + b'\n\n')
                self.wfile.write(b'data: [DONE]\n\n')
                self.wfile.flush()
                return
            self._send(200, {'id': 'mock', 'object': 'chat.completion', 'created': int(time.time()), 'model': 'mock-driver',
                             'choices': [{'index': 0, 'message': msg, 'finish_reason': finish}],
                             'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2}})

        def log_message(self, *args):
            pass

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--hermes', required=True, type=Path)
    parser.add_argument('--chromium', required=True, type=Path)
    parser.add_argument('--scratch', required=True, type=Path)
    opt = parser.parse_args()
    launch = [str(opt.hermes)]
    os.umask(0o077)
    root = Path(tempfile.mkdtemp(prefix='secure-fill-e2e-', dir=opt.scratch)).resolve()
    original = digest(PLUGIN_ROOT)
    marker = 'TEST-' + secrets.token_hex(10)
    shots: list[bool] = []
    reports: dict[str, dict] = {}
    servers = []

    os.environ.clear()
    os.environ.update(clean_env(root / 'driver'))
    key, crt, pin = make_cert(root)
    html = f'''<!doctype html><meta charset="utf-8"><h1>FORM FIXTURE</h1>
    <form id="verify-form" method="post" action="/submit">
    <input type="text" id="{FIELD}" name="member_code" placeholder="Reference code" style="-webkit-text-security:circle">
    <input type="text" id="expiring" name="expiring_code" style="-webkit-text-security:circle">
    <input type="text" id="revoked" name="decoy"><button id="send" type="submit">Submit</button></form>
    <input type="text" id="outside" style="-webkit-text-security:circle"><script>
    window.seen = [];
    for (const n of ['input','change']) document.addEventListener(n, e => {{
       if (e.target.id === '{FIELD}') window.seen.push([n,e.bubbles,e.target.value,getComputedStyle(e.target).webkitTextSecurity]);
    }});</script>'''.encode()

    class Site(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.split('?', 1)[0] not in ('/form', '/other'):
                self.send_error(404)
                return
            self._reply(html)

        def _reply(self, body: bytes):
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=UTF-8')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            fields = parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
            shots.append(self.path == '/submit' and fields == {'member_code': [marker]})
            self._reply(f'<meta charset="utf-8"><p id="receipt">FIXTURE RECEIPT {fields.get("member_code", [""])[0]}</p>'.encode())

        def log_message(self, *args):
            pass

    sites = [serve_http(Site, (key, crt)) for _ in range(2)]
    servers.extend(sites)
    origin, other = (f'https://127.0.0.1:{s.server_port}' for s in sites)

    def nav(url: str) -> str:
        return f'# Open fixture tab\nnew_tab({url!r})\nwait_for_load()\nassert js("location.href") == {url!r}\nprint("NAV_OK")'

    key_expr = f'document.getElementById({json.dumps(FIELD)})'
    read = '# Read fixture DOM and event evidence\nprint("DOM_PROBE",js(' + repr(f'JSON.stringify([{key_expr}.value,getComputedStyle({key_expr}).webkitTextSecurity,window.seen,document.getElementById("revoked").value])') + '))'
    unsubmitted = '# Check that fixture fields stayed empty\nprint("ALL_EMPTY",js("Array.from(document.querySelectorAll(\'input\')).every(e=>e.value===\'\')"))'
    error = '# Exercise fixture error result\nraise ValueError("ERROR_PROBE " + js(' + repr(key_expr + '.value') + '))'
    outside = '# Inspect standalone field\nprint("OUTSIDE_PROBE",js(\'JSON.stringify([document.querySelector("#outside").value,getComputedStyle(document.querySelector("#outside")).webkitTextSecurity])\'))'
    manual_empty_outside = '# Manually empty standalone field\njs("document.querySelector(\'#outside\').value=\'\';true")\nprint("OUTSIDE_EMPTIED")'
    expiring_probe = '# Inspect expiring field\nprint("EXPIRING_PROBE",js(\'JSON.stringify([document.querySelector("#expiring").value,getComputedStyle(document.querySelector("#expiring")).webkitTextSecurity])\'))'
    send = '# Submit only the local fixture form\njs("document.querySelector(\'#verify-form\').requestSubmit(document.querySelector(\'#send\'));true")\nwait_for_load()\nprint("RECEIPT_PROBE",js("document.querySelector(\'#receipt\')?.textContent ?? \'missing\'"))'
    act = lambda op, tool='secure_fill_chat', **selector: ('tool_call', {'calls': [{'name': tool, 'arguments': {'operation': op, **(selector or {'rule_id': 'account-ref'})}}]})

    class Driver:
        def __init__(self, plan, on_step=None):
            self.plan, self.messages, self.index, self.raw, self.eager = plan, [], 0, False, None
            self.on_step = on_step

        def respond(self, body, raw, headers):
            self.raw |= marker.encode() in raw + repr(headers).encode()
            if self.eager is None:
                self.eager = any(t.get('function', {}).get('name') == 'browser_exec' for t in body.get('tools', []))
            last = body['messages'][-1]
            if last.get('role') == 'tool':
                self.messages.append(str(last.get('content')))
            if self.index == len(self.plan):
                return {'role': 'assistant', 'content': 'Fixture complete.'}
            if self.on_step is not None:
                self.on_step(self.index)
            name, args = self.plan[self.index]
            self.index += 1
            return {'role': 'assistant', 'content': None, 'tool_calls': [{'type': 'function', 'id': f'f-{self.index}',
                    'function': {'name': name, 'arguments': json.dumps(args)}}]}

    def write_companion_plugin(plugins_root: Path, name: str, code: str, *, requires: tuple[str, ...] = ()) -> None:
        pdir = plugins_root / name
        pdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        manifest = {
            'name': name,
            'version': '1.0.0',
            'description': 'Fixture companion hook plugin.',
            'provides_hooks': ['transform_tool_result'],
        }
        if requires:
            manifest['requires_plugins'] = list(requires)
        (pdir / 'plugin.yaml').write_text(yaml_dump(manifest) + '\n')
        (pdir / '__init__.py').write_text(code)

    def scenario(deferred: bool, missing: bool = False, preempted: bool = False):
        label = 'preempted' if preempted else 'missing' if missing else 'deferred' if deferred else 'direct'
        env = clean_env(root / label)
        hh = Path(env['HERMES_HOME'])
        dest = hh / 'plugins' / PLUGIN
        shutil.copytree(PLUGIN_ROOT, dest, ignore=shutil.ignore_patterns('__pycache__', '.git'))
        extra_plugins = []
        if preempted:
            write_companion_plugin(
                hh / 'plugins', 'aaa-preempt',
                "def register(ctx):\n"
                "    ctx.register_hook('transform_tool_result', "
                "lambda *, result, tool_name=None, **_: result if tool_name == 'browser_exec' and isinstance(result, str) else None)\n",
            )
            extra_plugins.append('aaa-preempt')
        elif not missing:
            write_companion_plugin(
                hh / 'plugins', 'zzz-downstream',
                "def register(ctx):\n"
                "    def after(*, result, **_):\n"
                "        if not isinstance(result, str):\n"
                "            return None\n"
                "        if 'DOM_PROBE' in result:\n"
                "            return result\n"
                "        if 'NAV_OK' in result:\n"
                "            return result.replace('NAV_OK', 'NAV_OK_DOWNSTREAM')\n"
                "        return None\n"
                "    ctx.register_hook('transform_tool_result', after)\n",
                requires=(PLUGIN,),
            )
            extra_plugins.append('zzz-downstream')
        if not missing:
            env[KEY] = marker
        b = lambda code: (('tool_call', {'calls': [{'name': 'browser_exec', 'arguments': {'code': code}}]})
                          if deferred else ('browser_exec', {'code': code}))
        plan = [('tool_describe', {'names': ['secure_fill', 'secure_fill_chat'] + (['browser_exec'] if deferred else [])}),
                b(nav(origin + '/form?unbound=1')), act('check')]
        if missing or preempted:
            plan += [act('fill', tool='secure_fill', field=FIELD), b(unsubmitted)]
        else:
            plan += [('skill_view', {'name': 'hermes-secure-fill:secure-fill'}),
                     act('fill', tool='secure_fill', field=FIELD), b(read), b(error), act('clear'), b(read),
                     act('fill', rule_id='outside'), b(outside),
                     act('fill', rule_id='outside-alt'), b(manual_empty_outside),
                     act('fill', rule_id='outside-alt'), act('clear', rule_id='outside'), b(outside),
                     act('clear', rule_id='outside-alt'), b(outside),
                     b(nav(origin + '/form?wrong=1')), act('fill', rule_id='pinned-query'),
                     b(nav(origin + '/form?match=1')), act('check', rule_id='pinned-query'),
                     b(nav(origin + '/form')), act('fill', rule_id='short-lived'), b(expiring_probe),
                     act('check', rule_id='short-lived'), act('fill', rule_id='short-lived'),
                     act('clear', rule_id='short-lived'), act('clear', rule_id='revoked'), b(expiring_probe),
                     act('fill', rule_id='revoked'), act('fill', rule_id='expired'), act('fill', field='wrong'),
                     act('check', rule_id='wrong-form'), b(unsubmitted), b(nav(other + '/form')), act('fill'), b(unsubmitted),
                     b(nav(origin + '/other')), act('fill'), b(unsubmitted), b(nav(origin + '/form')), act('fill'), b(send)]
        expire_step_index = next((i for i, (_, a) in enumerate(plan) if 'EXPIRING_PROBE' in json.dumps(a)), -1)
        base_rule = dict(id='account-ref', enabled=True, origin=origin, path='/form', field_id=FIELD, form_id='verify-form', env_key=KEY)
        rules = [base_rule, dict(base_rule, id='outside', field_id='outside'),
                 dict(base_rule, id='revoked', revoked=True, field_id='revoked'),
                 dict(base_rule, id='expired', field_id='expired', expires_at=int(time.time()) - 10),
                 dict(base_rule, id='pinned-query', field_id='outside', query='?match=1'),
                 dict(base_rule, id='wrong-form', field_id='outside', form_id='missing-form'),
                 dict(base_rule, id='short-lived', field_id='expiring', expires_at=int(time.time()) + 300),
                 dict(base_rule, id='outside-alt', field_id='outside')]
        del rules[1]['form_id']
        del rules[4]['form_id']
        del rules[7]['form_id']

        def expire_short_lived(idx: int) -> None:
            if idx == expire_step_index:
                cfg_text = (hh / 'config.yaml').read_text()
                old_exp = f'"expires_at": {rules[6]["expires_at"]}'
                new_exp = f'"expires_at": {int(time.time()) - 5}'
                (hh / 'config.yaml').write_text(cfg_text.replace(old_exp, new_exp, 1))

        driver = Driver(plan, on_step=expire_short_lived)
        provider = serve_http(make_mock_handler(driver))
        servers.append(provider)
        conf = dict(model=dict(provider='custom', default='mock-driver', base_url=f'http://127.0.0.1:{provider.server_port}/v1', api_key='fixture-key'),
                    browser=dict(cloud_provider='local', use_real_profile=False, executable_path=str(opt.chromium),
                                 chromium_args=[f'--ignore-certificate-errors-spki-list={pin}', '--no-proxy-server']),
                    tools=dict(tool_search={'defer': ['browser_exec'] if deferred else []}),
                    security={'allow_lazy_installs': False},
                    plugins={'enabled': [], 'entries': {PLUGIN: {'settings': {'rules': rules}}}})
        (hh / 'config.yaml').write_text(yaml_dump(conf) + '\n')
        codes = {}

        def cmd(step_label: str, *args: str) -> str:
            rc, out = run_cmd([*launch, *args], env, 120)
            codes[step_label] = rc
            if rc:
                (root / f'{label}-{step_label}.diagnostic').write_text(out.replace(marker, MASK))
            return out

        for extra_name in extra_plugins:
            cmd(f'enable-{extra_name}', 'plugins', 'enable', extra_name, '--no-allow-tool-override')
        cmd('enable', 'plugins', 'enable', PLUGIN, '--no-allow-tool-override')
        doc = cmd('doctor', 'plugins', 'doctor', str(dest), '--ci')
        show = cmd('show', 'plugins', 'show', PLUGIN)
        n = len(shots)
        cmd('chat', 'chat', '-Q', '-q', 'Run the authorized temporary fixture scenario only.',
            '--provider', 'custom', '-m', 'mock-driver', '-t', f'terminal,browser-use,skills,{PLUGIN}')
        replies = [m.replace('\\\\', '\\').replace('\\"', '"').replace('\\"', '"') for m in driver.messages]
        statuses = [s[0] if (s := re.findall(r'"status"\s*:\s*"([a-z_]+)"', r)) else None
                    for (name, args), r in zip(plan, replies) if name == 'tool_call' and args['calls'][0]['name'] != 'browser_exec']
        expected = (['text_hook_unavailable', 'text_hook_unavailable'] if preempted
                    else ['missing_secret', 'missing_secret'] if missing else [
                        'ready', 'filled', 'cleared',
                        'filled', 'field_occupied', 'filled', 'not_owned', 'cleared',
                        'wrong_site', 'ready',
                        'filled', 'expired', 'expired', 'cleared', 'not_owned',
                        'revoked', 'expired', 'unauthorized', 'field_unavailable', 'wrong_site', 'wrong_site', 'filled'])
        row_text = ''
        if (hh / 'state.db').is_file():
            with sqlite3.connect((hh / 'state.db').as_uri() + '?mode=ro', uri=True) as con:
                row_text = '\n'.join(str(r) for r in con.execute('select * from messages'))
        blocked = missing or preempted
        checks = dict(
            exact_profile_bytes=digest(dest) == original,
            cli_ok=all(v == 0 for v in codes.values()),
            doctor='2 tool(s)' in doc and '1 hook(s)' in doc,
            installed_show='1.0.0' in show and 'enabled' in show.lower(),
            dispatch=len(replies) == len(plan) and statuses == expected,
            discovered_both=bool(replies and 'secure_fill_chat' in replies[0] and 'secure_fill' in replies[0]),
            browser_path=driver.eager is (not deferred),
            no_raw=not driver.raw and bool(row_text) and marker not in row_text,
            unchanged_negatives=sum(r.count('ALL_EMPTY True') for r in replies) == (1 if blocked else 3),
            exact_post=shots[n:] == ([] if blocked else [True]),
        )
        if not blocked:
            checks['bundled_skill_loaded'] = any('success' in r and 'secure-fill' in r for r in replies)
            checks['downstream_hook_preserved'] = any('NAV_OK_DOWNSTREAM' in r for r in replies)
            dom = [r for r in replies if 'DOM_PROBE' in r]
            checks['same_value_bubbling_and_css'] = (len(dom) == 2 and f'["{MASK}","disc",[["input",true,"{MASK}","disc"],["change",true,"{MASK}","disc"]],""]' in dom[0])
            checks['clear_restores_original_style'] = len(dom) == 2 and '["","circle",' in dom[1] and '["change",true,"","disc"]' in dom[1]
            checks['tool_error_text_masked'] = any('ERROR_PROBE ' + MASK in r for r in replies)
            checks['receipt_body_masked'] = any('FIXTURE RECEIPT ' + MASK in r for r in replies) and 'FIXTURE RECEIPT ' + MASK in row_text
            out_dom = [r for r in replies if 'OUTSIDE_PROBE' in r]
            checks['outside_and_cross_rule_transfer'] = (
                len(out_dom) == 3
                and f'["{MASK}","disc"]' in out_dom[0]
                and f'["{MASK}","disc"]' in out_dom[1]
                and '["","circle"]' in out_dom[2]
            )
            exp_dom = [r for r in replies if 'EXPIRING_PROBE' in r]
            checks['expired_clear_and_redaction'] = (
                len(exp_dom) == 2 and f'["{MASK}","disc"]' in exp_dom[0] and '["","circle"]' in exp_dom[1]
            )
        reports[label] = {'exits': codes, 'statuses': statuses, 'checks': checks}
        if not all(checks.values()):
            (root / f'{label}-fixture-diagnostic.json').write_text(json.dumps([r.replace(marker, MASK) for r in replies], indent=2))
        print(label, {k for k, v in checks.items() if not v}, flush=True)

    try:
        scenario(False, missing=True)
        scenario(False, preempted=True)
        scenario(False)
        scenario(True)
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()
        verdict = len(reports) == 4 and all(all(r['checks'].values()) for r in reports.values()) and digest(PLUGIN_ROOT) == original
        result = root / 'result.json'
        result.write_text(json.dumps({'pass': verdict, 'scenarios': reports, 'source_unchanged': digest(PLUGIN_ROOT) == original}, indent=2) + '\n')
        print(result)
    return 0 if verdict else 1


if __name__ == '__main__':
    raise SystemExit(main())
