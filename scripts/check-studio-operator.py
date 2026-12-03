#!/usr/bin/env python3
"""Operator safety checks with local disposable Studio and TLS listeners."""
import io
import json
import os
import pwd
import re
import shutil
from pathlib import Path
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from urllib.parse import urlsplit
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
STUDIO = [sys.executable, '-B', str(ROOT / 'ui/krate_ui.py'), '--workspace', str(ROOT / 'kraft')]
PROBE = [sys.executable, '-B', str(ROOT / 'sso/check-public-origin.py')]


class StudioFixture:
    def __init__(self, runtime: Path, command: list, child_options: dict,
                 operator_uid: int, environment: dict):
        self.runtime = runtime
        self.command = command
        self.child_options = child_options
        self.operator_uid = operator_uid
        self.environment = environment


@contextmanager
def operator_fixture():
    root = os.geteuid() == 0
    with tempfile.TemporaryDirectory(dir='/tmp' if root else None) as path:
        directory = Path(path)
        runtime = directory / 'runtime'
        runtime.mkdir(mode=0o700)
        command = STUDIO
        child_options = {}
        operator_uid = os.geteuid()
        if root:
            operator = pwd.getpwnam('nobody')
            if not operator.pw_uid or not operator.pw_gid:
                raise RuntimeError('Studio fixture requires an unprivileged nobody account')
            operator_uid = operator.pw_uid
            # Root checkouts may be inaccessible to the operator. Stage only
            # the production entrypoint and workspace sentinel in this fixture.
            directory.chmod(0o755)
            workspace = directory / 'kraft'
            workspace.mkdir()
            workspace.chmod(0o755)
            (workspace / 'krate').touch()
            ui = directory / 'krate_ui.py'
            shutil.copyfile(ROOT / 'ui/krate_ui.py', ui)
            ui.chmod(0o644)
            os.chown(runtime, operator.pw_uid, operator.pw_gid)
            command = [sys.executable, '-B', str(ui), '--workspace', str(workspace)]
            child_options = dict(user=operator.pw_uid, group=operator.pw_gid, extra_groups=[], cwd=directory)
        environment = dict(os.environ, RUNTIME_DIRECTORY=str(runtime), HOME=str(runtime), KRATE_UI_HOST='127.0.0.1')
        yield StudioFixture(runtime, command, child_options, operator_uid, environment)


class StudioOperatorChecks(unittest.TestCase):
    def test_managed_studio_rotates_token_without_logging_it(self):
        with operator_fixture() as fixture:
            env = dict(fixture.environment, KRATE_UI_BOOTSTRAP_TOKEN='do-not-reuse')
            command = [*fixture.command, '--managed', '--host', '127.0.0.1', '--port', '0']

            def launch():
                url_file = fixture.runtime / 'access-url'
                previous = url_file.read_text() if url_file.exists() else ''
                process = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                           text=True, **fixture.child_options)
                try:
                    deadline = time.monotonic() + 15
                    while time.monotonic() < deadline:
                        if process.poll() is not None:
                            self.fail(process.communicate()[1])
                        if url_file.exists() and url_file.read_text() != previous:
                            break
                        time.sleep(0.03)
                    else:
                        self.fail('Studio did not publish a fresh access URL')
                    self.assertEqual(stat.S_IMODE(url_file.stat().st_mode), 0o600)
                    self.assertEqual(url_file.stat().st_uid, fixture.operator_uid)
                    url = url_file.read_text().strip()
                    self.assertRegex(url, r'^http://127\.0\.0\.1:[1-9][0-9]*/\?token=.{32,}$')
                    self.assertNotIn('do-not-reuse', url)
                    parsed = urlsplit(url)
                    conn = HTTPConnection('127.0.0.1', parsed.port, timeout=3)
                    try:
                        for token, status in [('do-not-reuse', 403), (parsed.query.split('=', 1)[1], 200)]:
                            conn.request('POST', '/api/v1/auth/exchange', json.dumps({'token': token}),
                                         {'Content-Type': 'application/json'})
                            response = conn.getresponse()
                            self.assertEqual(response.status, status)
                            response.read()
                    finally:
                        conn.close()
                finally:
                    if process.poll() is None:
                        process.terminate()
                    out, err = process.communicate(timeout=5)
                self.assertIn('Access URL file:', out)
                self.assertNotIn(url.split('token=', 1)[1], out + err)
                return url

            first = launch()
            second = launch()
            self.assertNotEqual(first.split('token=')[1], second.split('token=')[1])

    def test_managed_studio_refuses_insecure_runtime_directory(self):
        with operator_fixture() as fixture:
            fixture.runtime.chmod(0o755)
            result = subprocess.run([*fixture.command, '--managed'], env=fixture.environment, capture_output=True,
                                    text=True, timeout=10, **fixture.child_options)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('operator-owned and private', result.stderr)

    @unittest.skipUnless(os.geteuid() == 0, 'requires an actual root process')
    def test_managed_studio_refuses_root(self):
        with operator_fixture() as fixture:
            result = subprocess.run([*STUDIO, '--managed', '--host', '127.0.0.1'],
                                    env=fixture.environment, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('must run as a non-root operator', result.stderr)
            self.assertFalse((fixture.runtime / 'access-url').exists())

    def test_managed_studio_refuses_secret_and_remote_bind(self):
        with operator_fixture() as fixture:
            for args, expected in [
                (['--host', '0.0.0.0'], 'loopback'),
                (['--token', 'disallowed'], 'token'),
            ]:
                result = subprocess.run([*fixture.command, '--managed', *args], env=fixture.environment,
                                        capture_output=True, text=True, timeout=10, **fixture.child_options)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr.lower())
                self.assertNotIn('disallowed', result.stderr)


class CertificatePairChecks(unittest.TestCase):
    def test_incomplete_pair_refuses_without_overwriting_surviving_material(self):
        for variant in ('kraft', 'epc'):
            source = (ROOT / variant / 'krate').read_text()
            functions = []
            for name in ('san_entry', 'ensure_public_cert_readable', 'cmd_gen_cert', 'ensure_cert'):
                match = re.search(r'^' + name + r'\(\) \{.*?^\}', source, re.MULTILINE | re.DOTALL)
                if match is None:
                    self.fail(f'{variant}: cannot extract {name}')
                functions.append(match.group())
            driver = r"""
set -euo pipefail
CERTS_DIR=$1; CERT_CRT="$1/server.crt"; CERT_KEY="$1/server.key"
get_fqdn() { echo localhost; }
public_url_host() { echo localhost; }
hostname() { echo 127.0.0.1; }
info() { :; }
ok() { :; }
warn() { :; }
die() { printf '%s\n' "$*" >&2; exit 1; }
""" + '\n'.join(functions) + '\nensure_cert\n'
            for surviving, missing in [('server.crt', 'server.key'), ('server.key', 'server.crt')]:
                with self.subTest(variant=variant, surviving=surviving), tempfile.TemporaryDirectory() as directory:
                    base = Path(directory)
                    file = base / surviving
                    original = b'existing operator-owned TLS material\n'
                    file.write_bytes(original)
                    file.chmod(0o600)
                    result = subprocess.run(['bash', '-s', '--', directory], input=driver, capture_output=True,
                                            text=True, timeout=12)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('incomplete', result.stderr.lower())
                    self.assertEqual(file.read_bytes(), original)
                    self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
                    self.assertFalse((base / missing).exists())


class OriginChecks(unittest.TestCase):
    def test_trusted_and_matching_issuer_required_without_following_redirects(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            cert, key = base / 'ca.pem', base / 'key.pem'
            subprocess.run(
                ['openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes',
                 '-days', '2', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                 '-keyout', str(key), '-out', str(cert)],
                check=True, stderr=subprocess.DEVNULL,
            )

            class DiscoveryServer(HTTPServer):
                result: int
                issuer: str

            class Fixture(BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    return

                # noinspection PyPep8Naming
                def do_GET(self):
                    if (self.path != '/identity/realms/krate/.well-known/openid-configuration'
                            or self.headers['Host'] != f'localhost:{server.server_port}'):
                        self.send_error(404)
                        return
                    self.send_response(server.result)
                    if server.result == 302:
                        self.send_header('Location', 'https://example.invalid/')
                    self.end_headers()
                    self.wfile.write(json.dumps({'issuer': server.issuer}).encode())

            server = DiscoveryServer(('127.0.0.1', 0), Fixture)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            origin = f'https://localhost:{server.server_port}'
            server.result, server.issuer = 200, origin + '/identity/realms/krate'
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:

                def probe(host='localhost', trusted=True):
                    workspace = base / '.env'
                    workspace.write_text(f'KEYCLOAK_PUBLIC_URL=https://{host}:{server.server_port}/identity\n')
                    command = [*PROBE, '--workspace', directory]
                    if trusted:
                        command += ['--ca-file', str(cert)]
                    return subprocess.run(command, capture_output=True, text=True, timeout=10)

                good = probe()
                self.assertEqual(good.returncode, 0, good.stderr)
                self.assertIn(origin, good.stdout)
                self.assertNotEqual(probe(trusted=False).returncode, 0)
                self.assertNotEqual(probe(host='127.0.0.1').returncode, 0)
                server.issuer = 'https://localhost/identity/realms/krate'
                self.assertIn('issuer', probe().stderr.lower())
                server.result = 302
                self.assertIn('302', probe().stderr)

                # A trusted certificate with only a DNS common name is not browser-valid.
                subprocess.run(
                    ['openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes',
                     '-days', '2', '-subj', '/CN=localhost', '-keyout', str(key), '-out', str(cert)],
                    check=True, stderr=subprocess.DEVNULL,
                )
                context.load_cert_chain(cert, key)
                server.result, server.issuer = 200, origin + '/identity/realms/krate'
                cn_only = probe()
                self.assertNotEqual(cn_only.returncode, 0)
                self.assertIn('TLS certificate verification', cn_only.stderr)
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=5)


class ActivationTrustChecks(unittest.TestCase):
    def test_public_chain_and_self_signed_bootstrap_on_legacy_ssl(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)

            def openssl(*args):
                subprocess.run(['openssl', *args], cwd=base, check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            openssl('req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                    '-subj', '/CN=Krate fixture root', '-addext', 'basicConstraints=critical,CA:TRUE',
                    '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash',
                    '-keyout', 'root.key', '-out', 'root.pem')
            for name, signer, extensions in (
                ('intermediate', 'root', 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n'),
                ('leaf', 'intermediate', 'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost\n'),
            ):
                (base / 'ext').write_text(extensions + 'authorityKeyIdentifier=keyid:always\nsubjectKeyIdentifier=hash\n')
                openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', f'/CN={name}',
                        '-keyout', f'{name}.key', '-out', f'{name}.csr')
                openssl('x509', '-req', '-days', '2', '-in', f'{name}.csr', '-CA', f'{signer}.pem',
                        '-CAkey', f'{signer}.key', '-CAcreateserial', '-extfile', 'ext', '-out', f'{name}.pem')
            bundle = base / 'bundle.pem'
            bundle.write_bytes((base / 'leaf.pem').read_bytes() + (base / 'intermediate.pem').read_bytes())
            openssl('req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-keyout', 'fixture.key', '-out', 'fixture.pem')
            client = """
import runpy, socket, ssl, sys
from pathlib import Path
partial_chain = getattr(ssl, 'VERIFY_X509_PARTIAL_CHAIN', 0)
if partial_chain:
    del ssl.VERIFY_X509_PARTIAL_CHAIN
def load_test_os_roots(context, purpose=ssl.Purpose.SERVER_AUTH):
    context.load_verify_locations(cafile=sys.argv[5])
ssl.SSLContext.load_default_certs = load_test_os_roots
probe = runpy.run_path(sys.argv[1])
context = probe['trust_context'](Path(sys.argv[2]))
context.verify_flags &= ~partial_chain
with socket.create_connection(('127.0.0.1', int(sys.argv[3])), 5) as tcp:
    with context.wrap_socket(tcp, server_hostname=sys.argv[4]) as https:
        https.sendall(b'GET / HTTP/1.0\\r\\n\\r\\n')
        while https.recv(4096):
            pass
"""
            class Ready(BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    return

                # noinspection PyPep8Naming
                def do_GET(self):
                    self.send_response(200)
                    self.end_headers()

            for pem, key in [(bundle, 'leaf.key'), (base / 'fixture.pem', 'fixture.key')]:
                with self.subTest(pem=pem.name), HTTPServer(('127.0.0.1', 0), Ready) as server:
                    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    tls.minimum_version = ssl.TLSVersion.TLSv1_2
                    tls.load_cert_chain(pem, base / key)
                    server.socket = tls.wrap_socket(server.socket, server_side=True)
                    worker = threading.Thread(target=server.serve_forever, daemon=True)
                    worker.start()
                    try:
                        command = [sys.executable, '-B', '-c', client, str(ROOT / 'sso/probe.py'),
                                   str(pem), str(server.server_port)]
                        root = str(base / 'root.pem')
                        good = subprocess.run([*command, 'localhost', root], capture_output=True,
                                              text=True, timeout=10)
                        self.assertEqual(good.returncode, 0, good.stderr)
                        wrong = subprocess.run([*command, 'wrong.invalid', root], capture_output=True,
                                               text=True, timeout=10)
                        self.assertNotEqual(wrong.returncode, 0)
                        self.assertIn('hostname mismatch', wrong.stderr.lower())
                    finally:
                        server.shutdown()
                        worker.join(timeout=5)


class StudioControlPlaneHardeningChecks(unittest.TestCase):
    @staticmethod
    def _load_krate_ui():
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        import ui.krate_ui as krate_ui_mod
        return krate_ui_mod

    def test_u8a_sg_docker_wrapping_for_config_client_and_lag(self):
        from unittest.mock import patch

        krate_ui = self._load_krate_ui()
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / 'kraft'
            ws.mkdir()
            krate_bin = ws / 'krate'
            krate_bin.write_text('#!/bin/sh\nexit 0\n')
            krate_bin.chmod(0o755)
            (ws / '.env').write_text('KAFKA_UI_USER=admin\n')

            mgr = krate_ui.WorkspaceManager(str(ws))
            col = krate_ui.StructuredDataCollector(mgr)
            ctx = mgr.get_context()

            # 1. run_config_operation wraps with sg docker when not direct_ok and sg_needed
            with patch.object(krate_ui, 'check_docker_socket_permission', return_value=(False, True)), \
                    patch.object(krate_ui.subprocess, 'run') as mock_run:
                mock_run.return_value = subprocess.CompletedProcess(
                    ['sg'], 0, stdout=json.dumps({'state': 'planned'}), stderr=''
                )
                rc, out = col.run_config_operation('plan', {'target': '.env'}, context=ctx)
                self.assertEqual(rc, 0)
                self.assertEqual(out.get('state'), 'planned')
                called_cmd = mock_run.call_args[0][0]
                self.assertEqual(called_cmd[:3], ['sg', 'docker', '-c'])
                self.assertIn('config plan --stdin --json', called_cmd[3])

            # 2. run_kafka_client_cli wraps with sg docker when not direct_ok and sg_needed
            with patch.object(krate_ui, 'check_docker_socket_permission', return_value=(False, True)), \
                    patch.object(krate_ui.subprocess, 'run') as mock_run:
                mock_run.return_value = subprocess.CompletedProcess(['sg'], 0, stdout='{}', stderr='')
                col.run_kafka_client_cli('status', ['--state', '/tmp/s.json'], context=ctx)
                called_cmd = mock_run.call_args[0][0]
                self.assertEqual(called_cmd[:3], ['sg', 'docker', '-c'])
                self.assertIn('kafka client status --state /tmp/s.json', called_cmd[3])

            # 3. get_lag wraps both docker ps and docker exec with sg docker and passes KAFKA_LOG4J_OPTS= & JAVA_TOOL_OPTIONS= (DEBT-C4)
            with patch.object(col, 'get_config', return_value={'env': {}}), \
                    patch.object(krate_ui, 'check_docker_socket_permission', return_value=(False, True)), \
                    patch.object(krate_ui.subprocess, 'run') as mock_run:
                mock_run.side_effect = [
                    subprocess.CompletedProcess(['sg'], 0, stdout='krate-broker-92\tkrate-kraft\tkafka-92\n', stderr=''),
                    subprocess.CompletedProcess(
                        ['sg'], 0,
                        stdout='GROUP TOPIC PARTITION CURRENT-OFFSET LOG-END-OFFSET LAG\ng1 t1 0 10 10 0\n',
                        stderr='',
                    ),
                ]
                lag = col.get_lag(context=ctx)
                self.assertEqual(len(lag.get('groups', [])), 1)
                self.assertEqual(mock_run.call_count, 2)
                ps_cmd = mock_run.call_args_list[0][0][0]
                exec_cmd = mock_run.call_args_list[1][0][0]
                self.assertEqual(ps_cmd[:3], ['sg', 'docker', '-c'])
                self.assertEqual(exec_cmd[:3], ['sg', 'docker', '-c'])
                self.assertIn('KAFKA_LOG4J_OPTS=', exec_cmd[3])
                self.assertIn('JAVA_TOOL_OPTIONS=', exec_cmd[3])

    def test_u8a_and_u8b_config_and_preset_endpoints_enforce_mutation_lock_and_delegate_auth(self):
        from unittest.mock import patch
        import http.cookies

        krate_ui = self._load_krate_ui()
        saved = {k: getattr(krate_ui.KrateUIHandler, k, None) for k in (
            'session_store', 'workspace_mgr', 'job_supervisor', 'data_collector', 'bootstrap_token', 'static_dir'
        )}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp) / 'kraft'
                ws.mkdir()
                apply_payload = ws / 'config-apply.json'
                auth_log = ws / 'auth-calls.log'
                krate_bin = ws / 'krate'
                krate_bin.write_text(
                    '#!/usr/bin/env bash\n'
                    'set -euo pipefail\n'
                    'if [[ "${1:-}" == "config" ]]; then\n'
                    f'  if [[ "${{2:-}}" == "apply" ]]; then cat > "{apply_payload}"; else cat >/dev/null || true; fi\n'
                    '  printf \'{"schema_version":1,"state":"succeeded","new_revision":"rev-1"}\\n\'\n'
                    '  exit 0\n'
                    'fi\n'
                    'if [[ "${1:-}" == "auth" ]]; then\n'
                    f'  printf "%s\\n" "$*" >> "{auth_log}"\n'
                    '  exit 99\n'
                    'fi\n'
                    'exit 0\n'
                )
                krate_bin.chmod(0o755)
                (ws / '.env').write_text('KAFKA_UI_USER=admin\n')

                token = 'test-token-' + 'a' * 32
                srv = krate_ui.KrateStudioServer(host='127.0.0.1', port=0, workspace_path=str(ws), bootstrap_token=token)
                srv.httpd = ThreadingHTTPServer(('127.0.0.1', 0), krate_ui.KrateUIHandler)
                port = srv.httpd.server_address[1]
                worker = threading.Thread(target=srv.httpd.serve_forever, daemon=True)
                worker.start()

                def post_req(req_path, req_body, req_headers):
                    c = HTTPConnection('127.0.0.1', port, timeout=15)
                    try:
                        c.request('POST', req_path, json.dumps(req_body), req_headers)
                        resp_obj = c.getresponse()
                        raw_bytes = resp_obj.read()
                        return resp_obj.status, dict(resp_obj.getheaders()), raw_bytes
                    finally:
                        c.close()

                try:
                    st_boot, boot_hdrs, boot_body = post_req(
                        '/api/v1/auth/bootstrap',
                        {'token': token},
                        {'Content-Type': 'application/json'},
                    )
                    self.assertEqual(st_boot, 200)
                    csrf = json.loads(boot_body)['csrf_token']
                    cookie = http.cookies.SimpleCookie()
                    cookie.load(boot_hdrs.get('Set-Cookie', ''))
                    sid = cookie[krate_ui.SESSION_COOKIE_NAME].value
                    headers = {
                        'Content-Type': 'application/json',
                        'Cookie': f'{krate_ui.SESSION_COOKIE_NAME}={sid}',
                        krate_ui.CSRF_HEADER_NAME: csrf,
                    }

                    with patch.object(krate_ui, 'check_docker_socket_permission', return_value=(True, False)):
                        # Active mutation blocks config/apply, config/draft, config/recover, and presets/apply with 409,
                        # while read-only config/plan still succeeds (200).
                        with patch.object(srv.workspace_mgr, 'has_active_mutation', return_value=(True, 'job-123')):
                            for path, body in (
                                ('/api/v1/config/apply', {'key': 'KAFKA_UI_FQDN', 'value': 'a.test'}),
                                ('/api/v1/config/draft', {'key': 'KAFKA_UI_FQDN', 'value': 'a.test'}),
                                ('/api/v1/config/recover', {}),
                                ('/api/v1/presets/apply', {'preset_id': 'standalone'}),
                            ):
                                r_st, _, _ = post_req(path, body, headers)
                                self.assertEqual(r_st, 409, f'{path} must return 409 during active mutation')

                            r_plan_st, _, _ = post_req('/api/v1/config/plan', {'key': 'KAFKA_UI_FQDN', 'value': 'a.test'}, headers)
                            self.assertEqual(r_plan_st, 200)

                        # The Studio handler delegates one pure request to config apply;
                        # the CLI lock owns .env and auth artifact publication.
                        r_pf_st, _, _ = post_req(
                            '/api/v1/presets/apply',
                            {
                                'preset_id': 'ping_federate',
                                'overrides': {
                                    'fqdn': 'krate.example.test',
                                    'KAFKA_UI_HTTPS_PORT': '8443',
                                    'KAFKA_UI_HTTP_PORT': '8080',
                                    'idp_issuer': 'https://ping.example.test',
                                    'idp_client_id': 'custom-client',
                                    'KEYCLOAK_ADMIN_GROUP': 'ADMINS_PF',
                                    'KEYCLOAK_VIEWER_GROUP': 'VIEWERS_PF',
                                    'mfa_not_asserted': True,
                                },
                            },
                            headers,
                        )
                        self.assertEqual(r_pf_st, 200)
                    self.assertTrue(apply_payload.is_file())
                    request_doc = json.loads(apply_payload.read_text())
                    self.assertEqual(request_doc['auth_preset']['mode'], 'ping_federate')
                    site_doc = request_doc['auth_preset']['site']
                    self.assertEqual(site_doc['issuer'], 'https://ping.example.test')
                    self.assertEqual(site_doc['public_url'], 'https://krate.example.test:8443')
                    self.assertEqual(site_doc['client_id'], 'custom-client')
                    self.assertEqual(site_doc['admin_group'], 'ADMINS_PF')
                    self.assertEqual(site_doc['viewer_group'], 'VIEWERS_PF')
                    self.assertNotIn('clusters', site_doc)
                    self.assertIs(site_doc['mfa_not_asserted'], True)
                    self.assertEqual(site_doc['authorization_url'], 'https://ping.example.test/as/authorization.oauth2')
                    self.assertEqual(site_doc['token_url'], 'https://ping.example.test/as/token.oauth2')
                    self.assertEqual(site_doc['userinfo_url'], 'https://ping.example.test/idp/userinfo.openid')
                    self.assertEqual(site_doc['jwks_url'], 'https://ping.example.test/pf/JWKS')
                    self.assertEqual((ws / '.env').read_text(), 'KAFKA_UI_USER=admin\n')
                    self.assertFalse(auth_log.exists())
                    self.assertFalse((ws / 'auth' / 'ui' / 'runtime.yml').exists())
                    self.assertEqual(list(ws.glob('.krate-preset-site-*.json')), [])
                finally:
                    srv.httpd.shutdown()
                    srv.httpd.server_close()
                    worker.join(timeout=5)
        finally:
            for k, v in saved.items():
                setattr(krate_ui.KrateUIHandler, k, v)

    def test_u8b_discovery_enforces_tls_verification_and_loads_workspace_truststore(self):
        krate_ui = self._load_krate_ui()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws = base / 'kraft'
            trust_dir = ws / 'auth' / 'keycloak' / 'truststores'
            trust_dir.mkdir(parents=True)
            (ws / 'krate').write_text('#!/bin/sh\nexit 0\n')
            (ws / 'krate').chmod(0o755)
            cert, key = base / 'idp.crt', base / 'idp.key'
            subprocess.run(
                ['openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes',
                 '-days', '2', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                 '-keyout', str(key), '-out', str(cert)],
                check=True, stderr=subprocess.DEVNULL,
            )

            mgr = krate_ui.WorkspaceManager(str(ws))
            ctx = mgr.get_context()
            untrusted_ctx = krate_ui.KrateUIHandler._build_discovery_ssl_context(ctx)
            self.assertEqual(untrusted_ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(untrusted_ctx.check_hostname)

            class IdpHandler(BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    return

                # noinspection PyPep8Naming
                def do_GET(self):
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({'issuer': f'https://localhost:{server.server_port}'}).encode())

            server = HTTPServer(('127.0.0.1', 0), IdpHandler)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            tls.load_cert_chain(cert, key)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                disc_url = f'https://localhost:{server.server_port}/.well-known/openid-configuration'
                with self.assertRaises(Exception):
                    urllib.request.urlopen(disc_url, context=untrusted_ctx, timeout=5)

                nested_trust_dir = trust_dir / 'enterprise' / 'roots'
                nested_trust_dir.mkdir(parents=True)
                nested_cert = nested_trust_dir / 'enterprise-ca.pem'
                shutil.copyfile(cert, nested_cert)
                trusted_ctx = krate_ui.KrateUIHandler._build_discovery_ssl_context(ctx)
                with urllib.request.urlopen(disc_url, context=trusted_ctx, timeout=5) as resp:
                    body = json.loads(resp.read().decode('utf-8'))
                self.assertEqual(body['issuer'], f'https://localhost:{server.server_port}')

                nested_cert.unlink()
                p12 = nested_trust_dir / 'enterprise-ca.p12'
                subprocess.run(
                    ['openssl', 'pkcs12', '-export', '-in', str(cert), '-inkey', str(key),
                     '-out', str(p12), '-passout', 'pass:'],
                    check=True, stderr=subprocess.DEVNULL,
                )
                p12_ctx = krate_ui.KrateUIHandler._build_discovery_ssl_context(ctx)
                with urllib.request.urlopen(disc_url, context=p12_ctx, timeout=5) as resp:
                    body = json.loads(resp.read().decode('utf-8'))
                self.assertEqual(body['issuer'], f'https://localhost:{server.server_port}')
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=5)

    def test_u8c_remote_ssh_rejects_option_injection_and_passes_double_dash(self):
        from unittest.mock import patch

        krate_ui = self._load_krate_ui()
        for bad_host in ('', '   ', '-oProxyCommand=id', '--help', 'host with spaces', 'host;id', 'host\nname'):
            with self.assertRaises(ValueError):
                krate_ui.validate_ssh_host(bad_host)
            with self.assertRaises(ValueError):
                krate_ui.RemoteSSHBootstrapper.verify_host(bad_host, 22)

        for bad_user in ('', '-oProxyCommand=id', '--user', 'user name', 'user;id', 'u' * 65):
            with self.assertRaises(ValueError):
                krate_ui.validate_ssh_user(bad_user)

        for bad_port in (0, -1, 65536, 'bad', True):
            with self.assertRaises(ValueError):
                krate_ui.validate_ssh_port(bad_port)

        with patch.object(krate_ui.subprocess, 'run') as mock_run:
            mock_run.side_effect = [
                subprocess.CompletedProcess(['ssh-keyscan'], 0, stdout='192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI\n', stderr=''),
                subprocess.CompletedProcess(['ssh-keygen'], 0, stdout='256 SHA256:abc 192.0.2.10 (ED25519)\n', stderr=''),
            ]
            res = krate_ui.RemoteSSHBootstrapper.verify_host('192.0.2.10', 2222)
            self.assertTrue(res['ok'])
            keyscan_cmd = mock_run.call_args_list[0][0][0]
            self.assertEqual(keyscan_cmd, ['ssh-keyscan', '-p', '2222', '--', '192.0.2.10'])

        sup = krate_ui.JobSupervisor()
        with self.assertRaises(ValueError):
            krate_ui.RemoteSSHBootstrapper.connect_and_bootstrap(
                sup, '-oProxyCommand=id', 22, 'root', None, None, 'key', True
            )
        with self.assertRaises(ValueError):
            krate_ui.RemoteSSHBootstrapper.connect_and_bootstrap(
                sup, '192.0.2.10', 22, '-oProxyCommand=id', None, None, 'key', True
            )

        with patch.object(krate_ui.subprocess, 'Popen') as mock_popen:
            class FakeProc:
                def __init__(self):
                    self.stdout = io.StringIO('')
                    self.stderr = io.StringIO('')

                @staticmethod
                def wait():
                    return 0

            mock_popen.return_value = FakeProc()
            job = krate_ui.RemoteSSHBootstrapper.connect_and_bootstrap(
                sup, '192.0.2.10', 2222, 'krateop', None, None, '192.0.2.10 ssh-ed25519 AAAA', True, 'krate status'
            )
            self.assertTrue(job._done_event.wait(5))
            ssh_cmd = mock_popen.call_args[0][0]
            self.assertEqual(ssh_cmd[-3:], ['--', 'krateop@192.0.2.10', 'krate status'])

    def test_debt_c1_c2_c3_and_s1_5_s1_6_doctor_and_frontend_contracts(self):
        from unittest.mock import patch

        krate_ui = self._load_krate_ui()
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / 'kraft'
            certs_dir = ws / 'certs'
            certs_dir.mkdir(parents=True)
            (ws / 'krate').write_text('#!/bin/sh\nexit 0\n')
            (ws / 'krate').chmod(0o755)
            (ws / 'docker-compose.yml').write_text('services: {}\n')
            (ws / '.env').write_text('KAFKA_IMAGE=apache/kafka:3.9.1@sha256:' + 'a' * 64 + '\n')

            # DEBT-C3: corrupt/expired server.crt reports status="error"
            (certs_dir / 'server.crt').write_text('not a valid certificate\n')
            (certs_dir / 'server.key').write_text('not a valid key\n')

            mgr = krate_ui.WorkspaceManager(str(ws))
            col = krate_ui.StructuredDataCollector(mgr)

            with patch.object(krate_ui, 'check_docker_socket_permission', return_value=(True, False)):
                doc_bad = col.get_doctor()
            checks_bad = {c['name']: c for c in doc_bad['checks']}
            self.assertEqual(checks_bad['TLS Certificate']['status'], 'error')
            self.assertIn('Offline Images', checks_bad)

            # Valid certificate reports status="ok", and matching docker image inspect reports Offline Images status="ok" (DEBT-C2)
            subprocess.run(
                ['openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes',
                 '-days', '2', '-subj', '/CN=localhost', '-keyout', str(certs_dir / 'server.key'),
                 '-out', str(certs_dir / 'server.crt')],
                check=True, stderr=subprocess.DEVNULL,
            )
            real_run = subprocess.run

            def fake_run(cmd, *args, **kwargs):
                if isinstance(cmd, list) and cmd[:3] == ['docker', 'image', 'inspect']:
                    return subprocess.CompletedProcess(cmd, 0, stdout='sha256:' + 'b' * 64 + '\n', stderr='')
                return real_run(cmd, *args, **kwargs)

            with patch.object(krate_ui, 'check_docker_socket_permission', return_value=(True, False)), \
                    patch.object(krate_ui.subprocess, 'run', side_effect=fake_run):
                doc_ok = col.get_doctor()
            checks_ok = {c['name']: c for c in doc_ok['checks']}
            self.assertEqual(checks_ok['TLS Certificate']['status'], 'ok')
            self.assertEqual(checks_ok['Offline Images']['status'], 'ok')

        # Frontend & HTML contract checks (DEBT-C1, U-8b, S1-5, S1-6)
        app_js = (ROOT / 'ui/static/app.js').read_text(encoding='utf-8')
        index_html = (ROOT / 'ui/static/index.html').read_text(encoding='utf-8')

        self.assertIn('c.name === "EPC Data Mount" || c.name === "EPC Data Directory"', app_js)
        for wizard_field in ('KAFKA_UI_HTTPS_PORT', 'KAFKA_UI_HTTP_PORT', 'idp_issuer', 'idp_client_id'):
            self.assertIn(f'overrides.{wizard_field}', app_js)
        self.assertIn('!name.includes("kafka-security")', app_js)
        for mon_svc in ('"kafka-security"', '"loki-gateway"', '"log-discovery"', '"fluent-bit"',
                        '"monitoring-init"', '"idp-wait"', '"victorialogs"', '"perses-migrate"',
                        '"perses-seed"', '"perses-gateway"', '"oauth2-proxy"'):
            self.assertIn(mon_svc, app_js)
        for cred_link in ('cred-link-kafbat', 'cred-link-grafana', 'cred-link-perses'):
            self.assertIn(f'getElementById("{cred_link}")', app_js)
        self.assertIn('updateSsoPipelineStages(', app_js)
        self.assertIn('updateSsoPipelineStages(finishedSucceeded ? "succeeded" : "failed", ssoStageOutcomes)', app_js)
        self.assertIn('"pipeline-stage skipped"', app_js)
        self.assertIn('overrides.idp_admin_group = adminGroup', app_js)
        self.assertIn('overrides.idp_viewer_group = viewerGroup', app_js)
        self.assertIn('overrides.idp_truststore = idpTruststore', app_js)
        self.assertIn('id="wizard-select-idp-truststore"', index_html)
        for secret_opt in ('KEYCLOAK_KAFBAT_KAFKA_CLIENT_SECRET', 'PING_KEYCLOAK_CLIENT_SECRET'):
            self.assertIn(f'<option value="{secret_opt}">{secret_opt}</option>', index_html)

        import importlib.util
        ops_spec = importlib.util.spec_from_file_location('krate_sso_operations', ROOT / 'sso/operations.py')
        self.assertIsNotNone(ops_spec)
        ops_mod = importlib.util.module_from_spec(ops_spec)
        ops_spec.loader.exec_module(ops_mod)

        kraft_custom_svcs = [
            s['service'] for s in ops_mod.affected_services_for_key(
                key='KAFKA_ADVERTISED_HOST',
                target='.env',
                cluster_project='legacy-epc',
                monitor_project='krate-kraft-monitoring',
                effective_env={},
                effective_mon_env={},
                edition='kraft',
            )
        ]
        self.assertEqual(kraft_custom_svcs, ['kafka-92', 'kafka-93', 'kafka-94', 'kafka-95'])

        epc_custom_svcs = [
            s['service'] for s in ops_mod.affected_services_for_key(
                key='KAFKA_ADVERTISED_HOST',
                target='.env',
                cluster_project='custom-cluster',
                monitor_project='krate-epc-monitoring',
                effective_env={},
                effective_mon_env={},
                edition='epc',
            )
        ]
        self.assertEqual(epc_custom_svcs, ['kafka-92', 'kafka-93'])

        perses_local_stages = ops_mod.compute_auth_transition_stages({
            'state': 'succeeded',
            'mode': 'local',
            'target': 'perses',
            'grafana_prep_action': 'not_applicable',
            'targets': {'perses': {'status': 'succeeded', 'verified': True}},
        })
        self.assertEqual(perses_local_stages, {
            '1': 'skipped',
            '2': 'skipped',
            '3': 'skipped',
            '4': 'succeeded',
            '5': 'skipped',
        })


if __name__ == '__main__':
    unittest.main()
