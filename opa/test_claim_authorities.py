#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Exercise KMS and OPA authorities with signed Auth Verifier tokens.

Requires Docker, curl, jq, target/debug/cosmian_kms, and
authentication/target/debug/auth_verifier. Build the KMS without `insecure`;
the test rejects a modified signature before exercising the authority gates.
"""

from __future__ import annotations

import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from contextlib import ExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OPA_IMAGE = (
    'openpolicyagent/opa:1.22.0-static-debug@'
    'sha256:b5dde1457f91dd775a72b7865e6b3d0deb537ddf474726dc356ecb01f970ac4d'
)


def available_port() -> int:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def request(
    url: str,
    context: ssl.SSLContext | None = None,
    data: bytes | None = None,
    token: str | None = None,
    method: str | None = None,
) -> tuple[int, bytes]:
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=context, timeout=3) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def wait_ready(
    url: str, process: subprocess.Popen, context: ssl.SSLContext | None = None
) -> None:
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"server exited before readiness: {url}")
        try:
            if request(url, context)[0] == 200:
                return
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.2)
    raise RuntimeError(f"server not ready: {url}")


def tls_context(ca: Path) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=str(ca))
    # The existing test CA lacks keyUsage; chain and hostname checks remain enabled.
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return context


def stop_process(process: subprocess.Popen) -> None:
    process.terminate()
    process.wait(timeout=15)


def fixture_with_values(path: Path, replacements: list[tuple[str, str]]) -> str:
    config = path.read_text()
    for old, new in replacements:
        if old not in config:
            raise RuntimeError(f"fixture value is missing: {old}")
        config = config.replace(old, new)
    return config


def provision(url: str, ca: Path) -> dict[str, str]:
    env = os.environ.copy()
    for name in (
        'REALM_A',
        'REALM_B',
        'PASSWORD',
        'ADMIN_PASSWORD',
        'LD_LIBRARY_PATH',
        'LD_PRELOAD',
        'OPENSSL_CONF',
        'OPENSSL_MODULES',
    ):
        env.pop(name, None)
    env.update({'AUTH_URL': url, 'CA_CERT': str(ca), 'REPO_ROOT': str(ROOT)})
    result = subprocess.run(
        ['bash', str(ROOT / 'test_data/configs/auth_verifier/provision_opa_users.sh')],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    tokens = {}
    for line in result.stdout.splitlines():
        match = re.fullmatch(
            r"export (KMS_TEST_OPA_[A-Z_]+_JWT)='([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)'",
            line,
        )
        if not match:
            raise RuntimeError('unexpected verifier provisioning output')
        tokens[match.group(1)] = match.group(2)
    return tokens


def start_auth(work: Path, stack: ExitStack) -> tuple[str, dict[str, str]]:
    av_port = available_port()
    url = f"https://127.0.0.1:{av_port}"
    ca = ROOT / 'authentication/server/src/tests/certificates/ec/auth.ca.pem'
    config = fixture_with_values(
        ROOT / 'test_data/configs/auth_verifier/kms_opa_rbac.toml',
        [
            ('host_port = 8443', f"host_port = {av_port}"),
            ('sqlite:///tmp/kms_opa_rbac_auth.db', f"sqlite://{work}/auth.db"),
        ],
    )
    path = work / 'auth.toml'
    path.write_text(config)
    process = subprocess.Popen(
        [
            os.environ.get(
                'KMS_F053_AUTH_VERIFIER_BIN',
                str(ROOT / 'authentication/target/debug/auth_verifier'),
            ),
            str(path),
        ],
        cwd=ROOT / 'authentication',
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    stack.callback(stop_process, process)
    wait_ready(url + '/.well-known/jwks.json', process, tls_context(ca))
    return url, provision(url, ca)


def stop_opa(name: str, process: subprocess.Popen) -> None:
    subprocess.run(
        ['docker', 'stop', name],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    process.wait(timeout=15)


def start_opa(data_file: Path, stack: ExitStack) -> str:
    name = 'kms-f053-' + uuid.uuid4().hex[:12]
    process = subprocess.Popen(
        [
            'docker',
            'run',
            '--rm',
            '--name',
            name,
            '--user',
            f"{os.getuid()}:{os.getgid()}",
            '-p',
            '127.0.0.1::8181',
            '-v',
            f"{ROOT / 'test_data/opa/kms.rego'}:/policy.rego:ro",
            '-v',
            f"{data_file}:/data.json:ro",
            OPA_IMAGE,
            'run',
            '--server',
            '--addr=0.0.0.0:8181',
            '/policy.rego',
            '/data.json',
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    stack.callback(stop_opa, name, process)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        result = subprocess.run(
            ['docker', 'port', name, '8181/tcp'],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode == 0 and result.stdout.strip():
            url = 'http://' + result.stdout.strip()
            try:
                if request(url + '/health')[0] == 200:
                    return url
            except (OSError, urllib.error.URLError):
                pass
        time.sleep(0.1)
    raise RuntimeError('OPA not ready')


def start_kms(
    work: Path, stack: ExitStack, av_url: str, opa_url: str, mode: str = 'enforcing'
) -> tuple[str, ssl.SSLContext]:
    kms_port = available_port()
    config = fixture_with_values(
        ROOT / 'test_data/configs/server/rbac/opa.toml',
        [
            ('https://localhost:9998', f"https://localhost:{kms_port}"),
            ('hostname = "0.0.0.0"', 'hostname = "127.0.0.1"'),
            ('port     = 9998', f"port     = {kms_port}"),
            ('https://localhost:8443', av_url),
            ('http://localhost:8181', opa_url),
            ('opa_mode = "enforcing"', f'opa_mode = "{mode}"'),
            (
                'auth_verifier_accept_invalid_certs = true',
                'auth_verifier_accept_invalid_certs = false',
            ),
            ('/tmp/kms-opa-rbac-workspace', str(work / 'workspace')),
            ('/tmp/kms-opa-rbac', str(work / 'db')),
            ('server/kmserver.acme.com.crt', 'server/keycloak.localhost.crt'),
            ('server/kmserver.acme.com.key', 'server/keycloak.localhost.key'),
        ],
    )
    path = work / 'kms.toml'
    path.write_text(config)
    env = os.environ.copy()
    env['SSL_CERT_FILE'] = str(
        ROOT / 'authentication/server/src/tests/certificates/ec/auth.ca.pem'
    )
    env['NO_PROXY'] = env['no_proxy'] = 'localhost,127.0.0.1'
    process = subprocess.Popen(
        [
            os.environ.get(
                'KMS_RBAC_PHASE2_BIN', str(ROOT / 'target/debug/cosmian_kms')
            ),
            '-c',
            str(path),
        ],
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    stack.callback(stop_process, process)
    context = tls_context(ROOT / 'test_data/certificates/client_server/ca/ca.crt')
    url = f"https://localhost:{kms_port}"
    wait_ready(url + '/health', process, context)
    return url, context


def reject_invalid_signature(
    kms_url: str, context: ssl.SSLContext, token: str, create: bytes
) -> None:
    header, claims, signature = token.split('.')
    invalid_signature = ('A' if signature[0] != 'A' else 'B') + signature[1:]
    invalid_token = f"{header}.{claims}.{invalid_signature}"
    status, _ = request(kms_url + '/kmip/2_1', context, create, invalid_token)
    if status != 401:
        raise AssertionError(f"invalid signature accepted: HTTP {status}")
    print('invalid signature rejected: OK')


def run_exact_test(binary: str, env: dict[str, str], name: str) -> None:
    qualified_test = f"vector_runner::tests::{name}"
    listed = subprocess.run(
        [binary, '--exact', qualified_test, '--ignored', '--list'],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if f"{qualified_test}: test" not in listed.stdout.splitlines():
        raise RuntimeError(f"registered OPA test not found: {name}")
    subprocess.run(
        [binary, '--exact', qualified_test, '--ignored'],
        env=env,
        check=True,
        timeout=60,
    )


def run_vector(kms_url: str, tokens: dict[str, str], vector: str) -> None:
    binary = os.environ.get('KMS_F053_VECTOR_TEST_BINARY')
    if not binary:
        return
    env = os.environ.copy()
    env.update(
        {
            'KMS_F053_URL': kms_url,
            'KMS_F053_OFFICER': tokens['KMS_TEST_OPA_OFFICER_JWT'],
            'KMS_F053_UNKNOWN': tokens['KMS_TEST_OPA_UNKNOWN_ROLE_JWT'],
            'KMS_F053_DEFAULT_TOKEN': tokens['KMS_TEST_OPA_OFFICER_JWT'],
        }
    )
    run_exact_test(binary, env, f"test_vec_claim_authority_{vector}")


def run_legacy_vector(
    kms_url: str,
    tokens: dict[str, str],
    vector: str,
    default_identity: str,
    auth_kind: str | None = None,
    test_name: str | None = None,
) -> None:
    binary = os.environ.get('KMS_F053_VECTOR_TEST_BINARY')
    if not binary:
        return
    env = os.environ.copy()
    env.update(tokens)
    env.update(
        {
            'KMS_F053_URL': kms_url,
            'KMS_F053_VECTOR_NAME': vector,
            'KMS_F053_DEFAULT_TOKEN': tokens[default_identity],
        }
    )
    if auth_kind:
        env['KMS_F053_AUTH_KIND'] = auth_kind
        env['KMS_F053_MODE'] = (
            'exclusive' if vector.startswith('mode_exclusive_') else 'enforcing'
        )
    selected_test = test_name or (
        f"test_vec_opa_{vector}" if auth_kind else 'test_vec_external_opa'
    )
    print(f"Running {vector} with {default_identity}", flush=True)
    run_exact_test(binary, env, selected_test)


def exercise_gates(
    kms_url: str,
    context: ssl.SSLContext,
    opa_url: str,
    tokens: dict[str, str],
    data: dict,
) -> None:
    create = (
        ROOT / 'test_data/vectors/opa/mode_exclusive_allowed/step1_create.json'
    ).read_bytes()
    reject_invalid_signature(
        kms_url, context, tokens['KMS_TEST_OPA_OFFICER_JWT'], create
    )
    for description, key, expected, marker in [
        (
            'both authorities allow',
            'KMS_TEST_OPA_OFFICER_JWT',
            200,
            b'UniqueIdentifier',
        ),
        (
            'KMS rejects an unmapped role',
            'KMS_TEST_OPA_UNKNOWN_ROLE_JWT',
            401,
            b'Authorization claims are not permitted',
        ),
        (
            'KMS rejects an unmapped domain',
            'KMS_TEST_OPA_OTHER_DOMAIN_JWT',
            401,
            b'Authorization claims are not permitted',
        ),
    ]:
        status, body = request(kms_url + '/kmip/2_1', context, create, tokens[key])
        if status != expected or marker not in body:
            raise AssertionError(f"{description}: unexpected HTTP {status}")
        print(f"{description}: OK")
    run_vector(kms_url, tokens, 'kms')
    for vector in (
        'mode_enforcing_allowed',
        'mode_enforcing_denied',
        'mode_enforcing_empty_roles_denied',
        'mode_enforcing_unknown_role_denied',
        'mode_enforcing_auditor_create_denied',
        'mode_enforcing_co_get_attributes_allowed',
    ):
        run_legacy_vector(kms_url, tokens, vector, 'KMS_TEST_OPA_OFFICER_JWT')
    reject_at_opa(
        kms_url, context, opa_url, tokens['KMS_TEST_OPA_OFFICER_JWT'], data, create
    )
    run_vector(kms_url, tokens, 'opa')


def reject_at_opa(
    kms_url: str,
    context: ssl.SSLContext,
    opa_url: str,
    token: str,
    data: dict,
    create: bytes,
) -> None:
    authority = data['kms_claim_authorities'][0]
    authority['domain_roles'] = [
        grant
        for grant in authority['domain_roles']
        if not (grant['role'] == 'CryptoOfficer' and grant['domain'] == 'kms-opa-test')
    ]
    status, _ = request(
        opa_url + '/v1/data/kms_claim_authorities',
        data=json.dumps(data['kms_claim_authorities']).encode(),
        method='PUT',
    )
    if status != 204:
        raise AssertionError(f"OPA data update failed: HTTP {status}")
    status, body = request(kms_url + '/kmip/2_1', context, create, token)
    if status != 401 or b'Access denied' not in body:
        raise AssertionError(f"OPA independent rejection failed: HTTP {status}")
    print('OPA independently rejects a KMS-allowed role: OK')


def run() -> None:
    with tempfile.TemporaryDirectory(
        prefix='kms-f053-'
    ) as directory, ExitStack() as stack:
        work = Path(directory)
        av_url, tokens = start_auth(work, stack)
        data = json.loads(
            (ROOT / 'test_data/configs/server/rbac/opa_authorities.json').read_text()
        )
        data['kms_claim_authorities'][0]['source'] = f"auth-verifier:{av_url}"
        path = work / 'authorities.json'
        path.write_text(json.dumps(data))
        opa_url = start_opa(path, stack)
        kms_url, context = start_kms(work, stack, av_url, opa_url)
        exclusive_work = work / 'exclusive'
        exclusive_work.mkdir()
        exclusive_url, _ = start_kms(
            exclusive_work, stack, av_url, opa_url, 'exclusive'
        )
        for identity in ('KMS_TEST_OPA_OFFICER_JWT', 'KMS_TEST_OPA_SUPER_ADMIN_JWT'):
            run_legacy_vector(exclusive_url, tokens, 'mode_exclusive_allowed', identity)
        for vector in (
            'mode_exclusive_denied',
            'mode_exclusive_user_role_denied',
            'mode_exclusive_auditor_destroy_denied',
            'mode_exclusive_auditor_get_attributes_allowed',
        ):
            run_legacy_vector(exclusive_url, tokens, vector, 'KMS_TEST_OPA_OFFICER_JWT')
        for url, vector, identity, test_name in (
            (
                exclusive_url,
                'mode_exclusive_allowed',
                'KMS_TEST_OPA_OFFICER_JWT',
                'test_vec_opa_mode_exclusive_auth_verifier_officer_allowed',
            ),
            (
                kms_url,
                'mode_enforcing_allowed',
                'KMS_TEST_OPA_OFFICER_JWT',
                'test_vec_opa_mode_enforcing_auth_verifier_officer_allowed',
            ),
            (
                exclusive_url,
                'mode_exclusive_allowed',
                'KMS_TEST_OPA_SUPER_ADMIN_JWT',
                'test_vec_opa_mode_exclusive_auth_verifier_super_admin_allowed',
            ),
            (
                exclusive_url,
                'mode_exclusive_user_role_denied',
                'KMS_TEST_OPA_OFFICER_JWT',
                'test_vec_opa_mode_exclusive_auth_verifier_user_role_denied',
            ),
            (
                exclusive_url,
                'mode_exclusive_auditor_destroy_denied',
                'KMS_TEST_OPA_OFFICER_JWT',
                'test_vec_opa_mode_exclusive_auth_verifier_auditor_destroy_denied',
            ),
        ):
            run_legacy_vector(url, tokens, vector, identity, 'auth-verifier', test_name)
        exercise_gates(kms_url, context, opa_url, tokens, data)


if __name__ == '__main__':
    try:
        run()
    except Exception as error:
        sys.exit(f"ERROR: {error}")
