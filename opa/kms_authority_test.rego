package kms

import rego.v1

base_input := {
    "user": "alice",
    "user_domain": "tenant-a",
    "roles": ["User"],
    "operation": "encrypt",
    "object_uid": "key",
    "object_domain": "tenant-a",
    "is_owner": false,
    "jwt_source": "jwt:https://issuer.example",
    "spiffe_subject": null,
    "non_jwt": false,
}

authority := [{
    "source": "jwt:https://issuer.example",
    "domain_roles": [{"role": "User", "domain": "tenant-a"}],
    "global_roles": [],
}]

test_matching_source_and_grant_allow if {
    allow with input as base_input with data.kms_claim_authorities as authority
}

test_unknown_source_denies_even_owner if {
    request := object.union(base_input, {"jwt_source": "jwt:https://other.example", "is_owner": true})
    not allow with input as request with data.kms_claim_authorities as authority
    result := reasons with input as request with data.kms_claim_authorities as authority
    result == {"denied"}
}

test_wrong_domain_denies if {
    request := object.union(base_input, {"user_domain": "tenant-b", "object_domain": "tenant-b"})
    not allow with input as request with data.kms_claim_authorities as authority
}

test_unapproved_role_denies_even_owner if {
    request := object.union(base_input, {"roles": ["SuperAdmin"], "is_owner": true})
    not allow with input as request with data.kms_claim_authorities as authority
}

test_domain_scoped_superadmin_never_grants_global_privilege if {
    request := object.union(base_input, {"roles": ["SuperAdmin"]})
    binding := [{"source": "jwt:https://issuer.example", "domain_roles": [{"role": "SuperAdmin", "domain": "tenant-a"}]}]
    not allow with input as request with data.kms_claim_authorities as binding
}

test_workload_must_match_exact_subject if {
    binding := [object.union(authority[0], {"spiffe_subject": "spiffe://example.org/a"})]
    request := object.union(base_input, {"spiffe_subject": "spiffe://example.org/b", "is_owner": true})
    not allow with input as request with data.kms_claim_authorities as binding
    valid_request := object.union(base_input, {"spiffe_subject": "spiffe://example.org/a"})
    allow with input as valid_request with data.kms_claim_authorities as binding
}

test_non_jwt_owner_is_preserved if {
    request := object.union(base_input, {"jwt_source": null, "non_jwt": true, "roles": [], "user_domain": "", "is_owner": true})
    allow with input as request
}

test_missing_context_does_not_inherit_owner_access if {
    request := object.union(base_input, {"jwt_source": null, "non_jwt": false, "roles": [], "user_domain": "", "is_owner": true})
    not allow with input as request
}

test_malformed_authority_denies_owner if {
    request := object.union(base_input, {"roles": [], "user_domain": "", "is_owner": true})
    binding := [{"source": "jwt:https://issuer.example", "global_roles": "SuperAdmin"}]
    not allow with input as request with data.kms_claim_authorities as binding
}

test_duplicate_or_malformed_claims_deny_owner if {
    request := object.union(base_input, {"roles": ["User", "User"], "is_owner": true})
    not allow with input as request with data.kms_claim_authorities as authority
    invalid := object.union(base_input, {"roles": [" User"], "is_owner": true})
    not allow with input as invalid with data.kms_claim_authorities as authority
}
