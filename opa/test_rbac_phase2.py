#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Exercise legacy RBAC scenarios through a signature-verifying KMS and OPA."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from test_claim_authorities import (
    ROOT,
    available_port,
    fixture_with_values,
    reject_invalid_signature,
    request,
    run_legacy_vector,
    start_opa,
    stop_process,
    tls_context,
    wait_ready,
)
from test_generic_claim_authorities import (
    CA,
    SIGNING_KEY,
    b64,
    raw_ecdsa_signature,
    start_jwks,
)


def signed_token(issuer: str, user: str, role: str | None, domain: str) -> str:
    header = b64(json.dumps({'alg': 'ES256', 'kid': 'test-key'}).encode())
    claims = b64(
        json.dumps(
            {
                'iss': issuer,
                'sub': user,
                'email': user,
                'aud': ['cosmian-kms'],
                'exp': int(time.time()) + 600,
                'roles': [role] if role else [],
                'as_rid': domain,
            }
        ).encode()
    )
    message = f"{header}.{claims}".encode()
    signature = subprocess.run(
        ['openssl', 'dgst', '-sha256', '-sign', str(SIGNING_KEY)],
        input=message,
        capture_output=True,
        check=True,
    ).stdout
    return f"{header}.{claims}.{b64(raw_ecdsa_signature(signature))}"


def start_server(
    work: Path, stack: ExitStack, issuer: str, opa_url: str, mode: str = 'enforcing'
) -> str:
    port = available_port()
    fixture = ROOT / 'test_data/configs/server/rbac/opa_rbac_phase2.toml'
    config = fixture_with_values(
        fixture,
        [
            ('https://keycloak.localhost:8443/realms/kms', issuer),
            ('https://localhost:19996', f"https://localhost:{port}"),
            ('hostname = "0.0.0.0"', 'hostname = "127.0.0.1"'),
            ('port     = 19996', f"port     = {port}"),
            ('http://opa:8181', opa_url),
            ('opa_mode = "enforcing"', f'opa_mode = "{mode}"'),
            ('/var/lib/cosmian-kms/sqlite-data', str(work / 'db')),
            ('/var/lib/cosmian-kms/workspace', str(work / 'workspace')),
            ('tmp_path       = "target"', f'tmp_path       = "{work}"'),
        ],
    )
    path = work / 'kms.toml'
    path.write_text(config)
    env = os.environ.copy()
    env.update(
        {
            'SSL_CERT_FILE': str(CA),
            'NO_PROXY': 'localhost,127.0.0.1',
            'no_proxy': 'localhost,127.0.0.1',
        }
    )
    process = subprocess.Popen(
        [os.environ['KMS_RBAC_PHASE2_BIN'], '-c', str(path)],
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    stack.callback(stop_process, process)
    url = f"https://localhost:{port}"
    wait_ready(url + '/health', process, tls_context(CA))
    return url


def exercise_legacy_vectors(
    issuer: str, exclusive_url: str, enforcing_url: str
) -> None:
    identities = {
        'KMS_TEST_OPA_OFFICER_JWT': ('officer@acme.com', 'CryptoOfficer', 'acme.com'),
        'KMS_TEST_OPA_OTHER_DOMAIN_JWT': (
            'officer@other.com',
            'CryptoOfficer',
            'other.com',
        ),
        'KMS_TEST_OPA_DOMAIN_ADMIN_OTHER_JWT': (
            'admin@other.com',
            'DomainAdmin',
            'other.com',
        ),
        'KMS_TEST_OPA_AUDITOR_JWT': ('auditor@acme.com', 'Auditor', 'acme.com'),
        'KMS_TEST_OPA_USER_ROLE_JWT': ('user@acme.com', 'User', 'acme.com'),
        'KMS_TEST_OPA_SUPER_ADMIN_JWT': ('super@acme.com', 'SuperAdmin', 'acme.com'),
        'KMS_TEST_OPA_NO_ROLES_JWT': ('no-roles@acme.com', None, 'acme.com'),
        'KMS_TEST_OPA_UNKNOWN_ROLE_JWT': ('unknown@acme.com', 'Hacker', 'acme.com'),
    }
    tokens = {
        name: signed_token(issuer, user, role, domain)
        for name, (user, role, domain) in identities.items()
    }
    for vector in (
        'mode_exclusive_allowed',
        'mode_exclusive_denied',
        'mode_exclusive_user_role_denied',
        'mode_exclusive_wrong_domain',
        'mode_exclusive_locate_wrong_domain',
        'mode_exclusive_auditor_destroy_denied',
        'mode_exclusive_auditor_get_attributes_allowed',
        'mode_exclusive_domain_admin_wrong_domain',
        'mode_exclusive_other_domain_allowed',
        'mode_exclusive_auditor_wrong_domain',
        'mode_exclusive_user_wrong_domain',
        'mode_exclusive_super_admin_cross_domain',
    ):
        run_legacy_vector(
            exclusive_url, tokens, vector, 'KMS_TEST_OPA_OFFICER_JWT', 'jwt'
        )
    for vector in (
        'mode_enforcing_allowed',
        'mode_enforcing_denied',
        'mode_enforcing_wrong_domain',
        'mode_enforcing_co_get_attributes_allowed',
        'mode_enforcing_empty_roles_denied',
        'mode_enforcing_unknown_role_denied',
        'mode_enforcing_auditor_create_denied',
    ):
        run_legacy_vector(
            enforcing_url, tokens, vector, 'KMS_TEST_OPA_OFFICER_JWT', 'jwt'
        )


def message(operation: str, payload: list[dict]) -> bytes:
    return json.dumps(
        {
            'tag': 'RequestMessage',
            'type': 'Structure',
            'value': [
                {
                    'tag': 'RequestHeader',
                    'type': 'Structure',
                    'value': [
                        {
                            'tag': 'ProtocolVersion',
                            'type': 'Structure',
                            'value': [
                                {
                                    'tag': 'ProtocolVersionMajor',
                                    'type': 'Integer',
                                    'value': 2,
                                },
                                {
                                    'tag': 'ProtocolVersionMinor',
                                    'type': 'Integer',
                                    'value': 1,
                                },
                            ],
                        },
                        {'tag': 'BatchCount', 'type': 'Integer', 'value': 1},
                    ],
                },
                {
                    'tag': 'BatchItem',
                    'type': 'Structure',
                    'value': [
                        {'tag': 'Operation', 'type': 'Enumeration', 'value': operation},
                        {
                            'tag': 'RequestPayload',
                            'type': 'Structure',
                            'value': payload,
                        },
                    ],
                },
            ],
        }
    ).encode()


def values(node: object, tag: str) -> list:
    if isinstance(node, dict):
        found = [node.get('value')] if node.get('tag') == tag else []
        return found + values(node.get('value'), tag)
    if isinstance(node, list):
        return [value for child in node for value in values(child, tag)]
    return []


def exercise(issuer: str, url: str, opa_url: str, data: dict) -> None:
    context = tls_context(CA)
    create_vector = json.loads(
        (
            ROOT / 'test_data/vectors/opa/mode_exclusive_allowed/step1_create.json'
        ).read_text()
    )
    create = message('Create', create_vector['value'])
    tokens = {
        role: signed_token(issuer, f"{role or 'none'}@acme.com", role, 'acme.com')
        for role in (
            'SuperAdmin',
            'DomainAdmin',
            'CryptoOfficer',
            'Auditor',
            'User',
            None,
        )
    }
    other = signed_token(issuer, 'officer@other.com', 'CryptoOfficer', 'other.com')
    endpoint = url + '/kmip/2_1'
    status, _ = request(endpoint, context, create)
    if status != 401:
        raise AssertionError(f"missing JWT: expected HTTP 401, got {status}")
    print('missing JWT rejected by authentication: OK')
    reject_invalid_signature(url, context, tokens['CryptoOfficer'], create)
    untrusted = signed_token(issuer, 'untrusted@acme.com', 'Hacker', 'acme.com')
    status, body = request(endpoint, context, create, untrusted)
    if status != 401 or b'Authorization claims are not permitted' not in body:
        raise AssertionError(
            f"unmapped role: expected claim-authority rejection, got HTTP {status}"
        )
    print('unmapped role rejected by KMS claim authority: OK')

    def batch(description: str, jwt: str, body: bytes, expected: str) -> dict:
        status, response = request(endpoint, context, body, jwt)
        if status != 200:
            raise AssertionError(f"{description}: expected HTTP 200, got {status}")
        parsed = json.loads(response)
        actual = values(parsed, 'ResultStatus')
        if actual != [expected]:
            raise AssertionError(f"{description}: expected {expected}, got {actual}")
        print(f"{description}: OK")
        return parsed

    for role in ('SuperAdmin', 'DomainAdmin', 'CryptoOfficer'):
        batch(f"{role} can create", tokens[role], create, 'Success')
    for role in ('Auditor', 'User', None):
        response = batch(
            f"{role or 'No role'} denied create by OPA",
            tokens[role],
            create,
            'OperationFailed',
        )
        if values(response, 'ResultReason') != ['Permission_Denied']:
            raise AssertionError(f"{role}: expected Permission_Denied")
        if not any(
            'access-right' in text for text in values(response, 'ResultMessage')
        ):
            raise AssertionError(f"{role}: expected the Create authorization failure")
    batch('other-domain officer can create', other, create, 'Success')
    response = batch(
        'owner creates cross-domain test key',
        tokens['CryptoOfficer'],
        create,
        'Success',
    )
    identifiers = values(response, 'UniqueIdentifier')
    if len(identifiers) != 1 or not isinstance(identifiers[0], str):
        raise AssertionError('Create response lacks a unique identifier')
    uid = [{'tag': 'UniqueIdentifier', 'type': 'TextString', 'value': identifiers[0]}]
    denied = batch(
        'cross-domain officer denied destroy',
        other,
        message('Destroy', uid),
        'OperationFailed',
    )
    if values(denied, 'ResultReason') != ['Object_Not_Found']:
        raise AssertionError('cross-domain denial did not hide the object')
    batch(
        'owner can still get key',
        tokens['CryptoOfficer'],
        message('Get', uid),
        'Success',
    )
    grants = data['kms_claim_authorities'][0]['domain_roles']
    data['kms_claim_authorities'][0]['domain_roles'] = [
        grant
        for grant in grants
        if not (grant['role'] == 'CryptoOfficer' and grant['domain'] == 'acme.com')
    ]
    status, _ = request(
        opa_url + '/v1/data/kms_claim_authorities',
        data=json.dumps(data['kms_claim_authorities']).encode(),
        method='PUT',
    )
    if status != 204:
        raise AssertionError(f"OPA authority update failed: HTTP {status}")
    response = batch(
        'OPA independently rejects a KMS-authorized officer',
        tokens['CryptoOfficer'],
        create,
        'OperationFailed',
    )
    if values(response, 'ResultReason') != ['Permission_Denied']:
        raise AssertionError('independent OPA denial was not Permission_Denied')


def run() -> None:
    target = ROOT / 'target'
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix='opa-rbac-phase2-', dir=target
    ) as directory:
        with ExitStack() as stack:
            work = Path(directory)
            issuer = start_jwks(stack)
            data = json.loads(
                (ROOT / 'test_data/opa/rbac_phase2_authorities.json').read_text()
            )
            data['kms_claim_authorities'][0]['source'] = f"jwt:{issuer}"
            data_file = work / 'opa.json'
            data_file.write_text(json.dumps(data))
            opa_url = start_opa(data_file, stack)
            enforcing_url = start_server(work, stack, issuer, opa_url)
            if os.environ.get('KMS_F053_VECTOR_TEST_BINARY'):
                exclusive_work = work / 'exclusive'
                exclusive_work.mkdir()
                exclusive_url = start_server(
                    exclusive_work, stack, issuer, opa_url, 'exclusive'
                )
                exercise_legacy_vectors(issuer, exclusive_url, enforcing_url)
            exercise(issuer, enforcing_url, opa_url, data)


if __name__ == '__main__':
    try:
        run()
    except Exception as error:
        sys.exit(f"ERROR: {error}")
