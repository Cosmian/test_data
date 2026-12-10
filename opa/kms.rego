# KMS RBAC policy for the Open Policy Agent server.
#
# Endpoint evaluated by KMS: POST /v1/data/kms/allow
#
# Input document (all fields are strings unless noted):
#   input.user            — authenticated identity: JWT `email` claim (falling back to `sub`),
#                           TLS client-certificate CN, or API-token id
#   input.user_domain     — domain from the `as_rid` JWT private claim (`as_domain` is accepted
#                           as a legacy alias); "" when the token has no domain claim and for
#                           non-JWT auth schemes
#   input.roles           — array of role strings from JWT `roles` claim (RFC 9068).
#                           For non-JWT auth schemes (mTLS, API token) this is []
#                           and all role-based rules deny (fail-closed).
#   input.operation       — KMIP operation name in lowercase snake_case, e.g. "create", "get_attributes"
#   input.object_uid      — UID of the target KMIP object ("*" for object-less ops)
#   input.object_domain   — domain the target object was stamped with at creation ("" when the
#                           object carries no domain); for object-less ops the KMS sends the
#                           caller's own domain
#   input.is_owner        — boolean: true when the caller owns the object
#   input.jwt_source      — validated authentication source, or null
#   input.spiffe_subject  — validated SPIFFE subject, or null
#   input.non_jwt         — true only for an authenticated non-JWT principal
#
# Role names (defined in the auth server's realm configuration, carried in JWT):
#   SuperAdmin    — unrestricted, cross-domain (JWT-granted by auth admin)
#   DomainAdmin   — full access within own domain
#   CryptoOfficer — key lifecycle operations within own domain
#   Auditor       — read-only metadata within own domain
#   User          — crypto-use only (no lifecycle, no export)
#
# Response shape: { "result": true | false }
#
# Normative references:
#   FIPS 140-3 §7.4            — CryptoOfficer and User mandatory module roles
#   NIST SP 800-57 Part 2 §4.3 — Key management role definitions
#   ANSI/INCITS 359-2004  §4.2 — Hierarchical + Constrained RBAC
#   NIST SP 800-53 Rev 5  AC-5, AC-6, AU-9 — Separation of duties, least privilege

package kms

import rego.v1

# ---------------------------------------------------------------------------
# Default: deny everything unless a rule explicitly allows.
# ---------------------------------------------------------------------------
default allow := false

# Claim authorities are supplied separately as `data.kms_claim_authorities`.
# JWT claims are usable only when the authenticated source and exact SVID
# subject match one configured record and every asserted privilege is covered.
trusted_principal if {
    input.non_jwt == true
    input.jwt_source == null
    input.spiffe_subject == null
    count(input.roles) == 0
    input.user_domain == ""
}

trusted_principal if {
    input.non_jwt == false
    is_string(input.jwt_source)
    input.jwt_source != ""
    binding := data.kms_claim_authorities[_]
    valid_binding(binding)
    binding.source == input.jwt_source
    object.get(binding, "spiffe_subject", null) == input.spiffe_subject
    allowed_domain(binding)
    count(input.roles) == count({role | role := input.roles[_]})
    every role in input.roles {
        valid_name(role)
        allowed_role(binding, role)
    }
}

valid_name(value) if {
    is_string(value)
    value != ""
    value == trim_space(value)
}

valid_subject(subject) if {
    subject == null
}

valid_subject(subject) if {
    valid_name(subject)
    regex.match(`^spiffe://[^/*]+(/.*)?$`, subject)
}

valid_binding(binding) if {
    is_object(binding)
    valid_name(binding.source)
    valid_subject(object.get(binding, "spiffe_subject", null))
    global_roles := object.get(binding, "global_roles", [])
    domain_roles := object.get(binding, "domain_roles", [])
    is_array(global_roles)
    is_array(domain_roles)
    every role in global_roles {
        valid_name(role)
    }
    every grant in domain_roles {
        is_object(grant)
        valid_name(grant.role)
        grant.role != "SuperAdmin"
        valid_name(grant.domain)
    }
}

allowed_domain(_) if {
    input.user_domain == ""
}

allowed_domain(binding) if {
    some grant in object.get(binding, "domain_roles", [])
    grant.domain == input.user_domain
}

allowed_role(binding, role) if {
    role in object.get(binding, "global_roles", [])
}

allowed_role(binding, role) if {
    role != "SuperAdmin"
    some grant in object.get(binding, "domain_roles", [])
    grant.role == role
    grant.domain == input.user_domain
    input.user_domain != ""
}

# Operations implemented by the KMIP dispatcher. The Rust operation-enumeration
# coverage test checks this set against every `OperationEnumeration` variant.
implemented_kmip_operations := {
    "activate",
    "add_attribute",
    "certify",
    "check",
    "create",
    "create_key_pair",
    "create_split_key",
    "decrypt",
    "delete_attribute",
    "derive_key",
    "destroy",
    "discover_versions",
    "encrypt",
    "export",
    "get",
    "get_attribute_list",
    "get_attributes",
    "hash",
    "import",
    "interop",
    "join_split_key",
    "locate",
    "log",
    "login",
    "logout",
    "mac",
    "mac_verify",
    "modify_attribute",
    "pkcs11",
    "ping",
    "query",
    "re_certify",
    "rekey",
    "rekey_key_pair",
    "register",
    "revoke",
    "rng_retrieve",
    "rng_seed",
    "set_attribute",
    "set_constraints",
    "sign",
    "signature_verify",
    "validate",
    "get_constraints",
}

# KMIP operations present in the protocol enum but not dispatched by this server.
# They remain denied by the default rule unless the request is a SuperAdmin.
unsupported_kmip_operations := {
    "obtain_lease",
    "get_usage_allocation",
    "archive",
    "recover",
    "cancel",
    "poll",
    "notify",
    "put",
    "delegated_login",
    "adjust_attribute",
    "set_endpoint_role",
    "re_provision",
    "set_defaults",
    "query_asynchronous_requests",
    "process",
}

# ---------------------------------------------------------------------------
# Owners always have full access to their own objects.
# ---------------------------------------------------------------------------
allow if {
    trusted_principal
    input.is_owner == true
}

# ---------------------------------------------------------------------------
# SuperAdmin role (JWT-granted) — unrestricted, cross-domain.
# (ANSI/INCITS 359 §4.2: top of the role hierarchy)
# ---------------------------------------------------------------------------
allow if {
    trusted_principal
    input.roles[_] == "SuperAdmin"
}

# ---------------------------------------------------------------------------
# DomainAdmin — full control, but only within their own domain.
# (ANSI/INCITS 359 §4.2: senior role scoped to one namespace)
# ---------------------------------------------------------------------------
allow if {
    trusted_principal
    input.roles[_] == "DomainAdmin"
    same_domain
    implemented_kmip_operations[input.operation]
}

# ---------------------------------------------------------------------------
# CryptoOfficer — key lifecycle operations, scoped to domain.
# (FIPS 140-3 §7.4; NIST SP 800-57 Part 2 §4.3 "Key Management Officer")
# ---------------------------------------------------------------------------
crypto_officer_ops := {
    # Key creation and ingest
    "create",
    "create_key_pair",
    "import",
    # Key retrieval and export
    "get",
    "get_attribute_list",
    "export",
    "locate",
    "get_attributes",
    # Attribute management (no key-material exposure)
    "set_attribute",
    "modify_attribute",
    "delete_attribute",
    "add_attribute",
    # Key lifecycle management
    "activate",
    "certify",
    "revoke",
    "destroy",
    # Re-keying
    "rekey",
    "rekey_key_pair",
    "re_certify",
    "register",
    "join_split_key",
}

allow if {
    trusted_principal
    input.roles[_] == "CryptoOfficer"
    same_domain
    crypto_officer_ops[input.operation]
}

# ---------------------------------------------------------------------------
# Auditor — read-only, metadata and access inspection only.
# (NIST SP 800-57 Part 2 §4.3 "Audit and Compliance Officer";
#  NIST SP 800-53 AU-9; PCI-DSS v4.0 Req 10)
#
# `get` is deliberately absent: it returns the key material, which an auditor
# does not need to inspect the state of the keys (`get_attributes` does).
#
# SSD constraint: must not be the same identity as CryptoOfficer in the same
# domain — enforced at role-assignment time, not in this policy.
# ---------------------------------------------------------------------------
auditor_ops := {
    "locate",
    "get_attribute_list",
    "get_attributes",
    "list_access",
    "query_access",
    # MAC/verify operations expose no key material
    "mac_verify",
}

allow if {
    trusted_principal
    input.roles[_] == "Auditor"
    same_domain
    auditor_ops[input.operation]
}

# ---------------------------------------------------------------------------
# User — cryptographic-use operations only; no key lifecycle, no export.
# (FIPS 140-3 §7.4 "User" role; PKCS#11 v3.0 CKU_USER)
# ---------------------------------------------------------------------------
user_ops := {
    "encrypt",
    "decrypt",
    "sign",
    "signature_verify",
    "mac",
    "mac_verify",
    "derive_key",
    # Locating and reading attributes of delegated objects is necessary
    # for the User to build valid KMIP requests
    "locate",
    "get_attribute_list",
    "get_attributes",
}

allow if {
    trusted_principal
    input.roles[_] == "User"
    same_domain
    user_ops[input.operation]
}

# ---------------------------------------------------------------------------
# Helper: the caller's domain and the object's domain are the same.
# Both must be non-empty. A caller without a domain claim (and every non-JWT caller),
# or an object that was never stamped with a domain, never matches: without this check
# "" == "" would let any role-holder without a domain reach every unstamped object of
# every tenant. The owner and SuperAdmin rules above do not rely on this helper.
# ---------------------------------------------------------------------------
same_domain if {
    input.user_domain != ""
    input.user_domain == input.object_domain
}

# ---------------------------------------------------------------------------
# Debug rule: reason for the access decision.
# Query via POST /v1/data/kms/reasons
# Returns a set of matching reasons (avoids Rego "complete rule" conflicts).
# ---------------------------------------------------------------------------
reasons contains "owner"                  if { trusted_principal; input.is_owner == true }
reasons contains "super_admin_role"       if { trusted_principal; input.roles[_] == "SuperAdmin"; not input.is_owner }
reasons contains "domain_admin"           if { trusted_principal; input.roles[_] == "DomainAdmin"; same_domain; implemented_kmip_operations[input.operation]; not input.is_owner }
reasons contains "crypto_officer"         if { trusted_principal; input.roles[_] == "CryptoOfficer"; same_domain; crypto_officer_ops[input.operation]; not input.is_owner }
reasons contains "auditor"                if { trusted_principal; input.roles[_] == "Auditor"; same_domain; auditor_ops[input.operation]; not input.is_owner }
reasons contains "user"                   if { trusted_principal; input.roles[_] == "User"; same_domain; user_ops[input.operation]; not input.is_owner }
reasons contains "no_role"                if { count(input.roles) == 0; not input.is_owner }
reasons contains "denied"                 if { not allow }
