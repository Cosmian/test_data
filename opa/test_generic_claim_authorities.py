#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Exercise source-bound OPA claims with signed generic JWTs.

Requires Docker, OpenSSL, and a KMS binary built without the `insecure` feature.
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from test_claim_authorities import (
    ROOT,
    available_port,
    fixture_with_values,
    reject_invalid_signature,
    request,
    start_opa,
    stop_process,
    tls_context,
    wait_ready,
)

CA = ROOT / 'test_data/certificates/client_server/ca/ca.crt'
CERT = ROOT / 'test_data/certificates/client_server/server/keycloak.localhost.crt'
TLS_KEY = ROOT / 'test_data/certificates/client_server/server/keycloak.localhost.key'
SIGNING_KEY = ROOT / 'test_data/certificates/openssl/prime256v1-revoked.key'


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def jwks() -> bytes:
    public_key = subprocess.run(
        ['openssl', 'pkey', '-in', str(SIGNING_KEY), '-pubout', '-outform', 'DER'],
        capture_output=True,
        check=True,
    ).stdout
    point = public_key[-65:]
    if len(point) != 65 or point[0] != 4:
        raise ValueError('expected an uncompressed P-256 public key')
    return json.dumps(
        {
            'keys': [
                {
                    'kty': 'EC',
                    'crv': 'P-256',
                    'alg': 'ES256',
                    'use': 'sig',
                    'kid': 'test-key',
                    'x': b64(point[1:33]),
                    'y': b64(point[33:]),
                }
            ]
        }
    ).encode()


def raw_ecdsa_signature(der: bytes) -> bytes:
    if len(der) < 8 or der[0] != 0x30 or der[1] != len(der) - 2:
        raise ValueError('invalid ECDSA signature sequence')
    pos = 2
    values = []
    for _ in range(2):
        if pos + 2 > len(der) or der[pos] != 0x02:
            raise ValueError('invalid ECDSA signature integer')
        length = der[pos + 1]
        pos += 2
        value = der[pos : pos + length]
        if len(value) != length or not value:
            raise ValueError('truncated ECDSA signature')
        values.append(int.from_bytes(value, 'big').to_bytes(32, 'big'))
        pos += length
    if pos != len(der):
        raise ValueError('trailing ECDSA signature data')
    return b''.join(values)


def token(
    issuer: str | None, role: str | None, domain: str | None, subject: str = 'test-user'
) -> str:
    header = b64(json.dumps({'alg': 'ES256', 'kid': 'test-key'}).encode())
    claim_set = {
        'sub': subject,
        'email': 'test-user@acme.com',
        'aud': ['cosmian-kms'],
        'exp': int(time.time()) + 600,
        'roles': [role] if role else [],
    }
    if issuer is not None:
        claim_set['iss'] = issuer
    if domain is not None:
        claim_set['as_rid'] = domain
    claims = b64(json.dumps(claim_set).encode())
    signed = f"{header}.{claims}".encode()
    signature = subprocess.run(
        ['openssl', 'dgst', '-sha256', '-sign', str(SIGNING_KEY)],
        input=signed,
        capture_output=True,
        check=True,
    ).stdout
    return f"{header}.{claims}.{b64(raw_ecdsa_signature(signature))}"


def start_jwks(stack: ExitStack) -> str:
    key_set = jwks()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(key_set)

        def log_message(self, _format: str, *_args: object) -> None:
            pass

    server = HTTPServer(('127.0.0.1', 0), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(CERT, TLS_KEY)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    stack.callback(thread.join)
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    return f"https://localhost:{server.server_port}/issuer"


def start_generic_kms(work: Path, stack: ExitStack, issuer: str, opa_url: str) -> str:
    port = available_port()
    config = fixture_with_values(
        ROOT / 'test_data/configs/server/rbac/jwt_svid_opa.toml',
        [
            ('https://keycloak.localhost:8443/realms/kms', issuer),
            ('https://localhost:19997', f"https://localhost:{port}"),
            ('hostname = "0.0.0.0"', 'hostname = "127.0.0.1"'),
            ('port     = 19997', f"port     = {port}"),
            ('http://opa:8181', opa_url),
            ('/var/lib/cosmian-kms/sqlite-data', str(work / 'db')),
            ('/var/lib/cosmian-kms/workspace', str(work / 'workspace')),
        ],
    )
    path = work / 'generic-kms.toml'
    path.write_text(config)
    env = os.environ.copy()
    env['SSL_CERT_FILE'] = str(CA)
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
    url = f"https://localhost:{port}"
    wait_ready(url + '/health', process, tls_context(CA))
    return url


def exercise(issuer: str, kms_url: str) -> None:
    create = (
        ROOT / 'test_data/vectors/opa/mode_exclusive_allowed/step1_create.json'
    ).read_bytes()
    context = tls_context(CA)
    reject_invalid_signature(
        kms_url, context, token(issuer, 'CryptoOfficer', 'acme.com'), create
    )
    for description, jwt, expected, marker in [
        (
            'mapped issuer allowed',
            token(issuer, 'CryptoOfficer', 'acme.com'),
            200,
            b'UniqueIdentifier',
        ),
        (
            'unmapped role rejected by KMS',
            token(issuer, 'DomainAdmin', 'globex.com'),
            401,
            b'Authorization claims are not permitted',
        ),
        (
            'unmapped SPIFFE subject rejected by KMS',
            token(issuer, 'CryptoOfficer', 'acme.com', 'spiffe://example.org/other'),
            401,
            b'Authorization claims are not permitted',
        ),
        (
            'unmapped grant rejected by OPA',
            token(issuer, 'CryptoOfficer', 'globex.com'),
            401,
            b'Access denied',
        ),
        (
            'wrong issuer rejected',
            token('https://other.invalid', 'CryptoOfficer', 'acme.com'),
            401,
            b'',
        ),
    ]:
        status, body = request(kms_url + '/kmip/2_1', context, create, jwt)
        if status != expected or marker not in body:
            raise AssertionError(f"{description}: unexpected HTTP {status}")
        print(f"{description}: OK")
    exercise_svid_identity(issuer, kms_url, context, create)


def exercise_svid_identity(
    issuer: str, kms_url: str, context: ssl.SSLContext, create: bytes
) -> None:
    victim = token(issuer, 'CryptoOfficer', 'acme.com')
    status, body = request(kms_url + '/kmip/2_1', context, create, victim)
    if status != 200:
        raise AssertionError(f"victim key creation failed: HTTP {status}")
    fields = json.loads(body)['value']
    uid = next(field['value'] for field in fields if field['tag'] == 'UniqueIdentifier')
    get = json.loads(
        (
            ROOT / 'test_data/vectors/opa/mode_exclusive_allowed/step2_get.json'
        ).read_text()
    )
    get['value'][0]['value'] = uid
    get_request = json.dumps(get).encode()
    if request(kms_url + '/kmip/2_1', context, get_request, victim)[0] != 200:
        raise AssertionError('victim cannot retrieve its own key')
    workload = token(None, None, None, 'spiffe://example.org/workload')
    status, body = request(kms_url + '/kmip/2_1', context, get_request, workload)
    if status != 422 or b'Object_Not_Found' not in body:
        raise AssertionError(f"SVID inherited victim ownership: HTTP {status}")
    print('issuerless SVID cannot inherit email ownership: OK')
    swapped = token(None, None, None, 'spiffe://example.org/other')
    status, body = request(kms_url + '/kmip/2_1', context, get_request, swapped)
    if status != 401 or b'Authorization claims are not permitted' not in body:
        raise AssertionError(f"unmapped issuerless SVID accepted: HTTP {status}")
    print('issuerless SVID subject swap rejected: OK')


def run() -> None:
    with tempfile.TemporaryDirectory(
        prefix='kms-generic-'
    ) as directory, ExitStack() as stack:
        work = Path(directory)
        issuer = start_jwks(stack)
        data = json.loads(
            (ROOT / 'deploy/rbac_rego/claim-authorities.json').read_text()
        )
        authority = data['kms_claim_authorities'][0]
        authority['source'] = f"jwt:{issuer}"
        authority['domain_roles'] = [
            grant
            for grant in authority['domain_roles']
            if not (
                grant['role'] == 'CryptoOfficer' and grant['domain'] == 'globex.com'
            )
        ]
        data['kms_claim_authorities'].append(
            {
                'source': f"jwt:{issuer}",
                'spiffe_subject': 'spiffe://example.org/workload',
                'global_roles': [],
                'domain_roles': [],
            }
        )
        path = work / 'authorities.json'
        path.write_text(json.dumps(data))
        opa_url = start_opa(path, stack)
        exercise(issuer, start_generic_kms(work, stack, issuer, opa_url))


if __name__ == '__main__':
    try:
        run()
    except Exception as error:
        sys.exit(f"ERROR: {error}")
