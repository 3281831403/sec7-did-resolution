"""Public smoke tests for DID resolution."""

from __future__ import annotations

import pytest

from didresolve import (
    apply_update,
    canonical_did,
    deactivate,
    is_deactivated,
    parse_did,
    resolve,
    validate_document,
)

DID = "did:web:verifier.example"
CONTEXT = "https://www.w3.org/ns/did/v1"


def document(*, did=DID, context=None, aliases=None, method_id=None, controller=None, endpoint=None):
    doc = {
        "@context": [CONTEXT] if context is None else context,
        "id": did,
        "verificationMethod": [
            {
                "id": method_id or (did + "#key-1"),
                "type": "JsonWebKey2020",
                "controller": controller or did,
                "publicKeyJwk": {"kty": "OKP"},
            }
        ],
        "service": [
            {
                "id": did + "#svc",
                "type": "LinkedDomains",
                "serviceEndpoint": "https://verifier.example" if endpoint is None else endpoint,
            }
        ],
    }
    if aliases is not None:
        doc["alsoKnownAs"] = aliases
    return doc


def make_registry(*, version=3, deactivated=False, doc=None):
    return {
        DID: {
            "document": doc or document(),
            "metadata": {"versionId": version, "deactivated": deactivated, "updated": 0},
        }
    }


def test_identifiers_are_parsed_and_canonicalised():
    assert parse_did(DID) == {"method": "web", "method_id": "verifier.example"}

    for bad in (
        "did:WEB:verifier.example",
        "did:web:",
        "did:web",
        "did:web:verifier.example#key-1",
        "did:web:verifier example",
    ):
        with pytest.raises(ValueError):
            parse_did(bad)

    assert canonical_did("did:web:verifier%2Eexample") == DID
    assert canonical_did(DID) == DID


def test_document_must_be_bound_to_its_identifier():
    assert validate_document(document(), DID)["id"] == DID

    for broken in (
        document(did=DID.upper()),
        document(aliases=[DID]),
        document(method_id="did:web:other.example#key-1"),
        document(controller="did:web:other.example"),
        document(endpoint="http://verifier.example"),
        document(context=["https://example.com/context"]),
    ):
        with pytest.raises(ValueError):
            validate_document(broken, DID)


def test_resolution_returns_an_isolated_copy():
    registry = make_registry()

    result = resolve(DID, registry)

    assert result["ok"] is True
    assert result["reason"] is None
    assert result["stage"] == "emit"
    assert result["metadata"]["versionId"] == 3

    result["document"]["id"] = "tampered"
    assert registry[DID]["document"]["id"] == DID
    assert resolve(DID, registry) == resolve(DID, registry)
    assert resolve("did:web:absent.example", registry)["reason"] == "not-found"
    assert resolve(DID, make_registry(deactivated=True))["reason"] == "deactivated"


def test_deactivation_is_sticky_and_idempotent():
    registry = make_registry()

    assert is_deactivated(registry, DID) is False
    deactivate(registry, DID)
    assert is_deactivated(registry, DID) is True

    result = resolve(DID, registry)
    assert result["ok"] is False
    assert result["reason"] == "deactivated"
    assert result["document"] is None

    assert deactivate(registry, DID)["deactivated"] is True
    with pytest.raises(ValueError):
        apply_update(registry, DID, document(), 9)


def test_versions_must_strictly_increase():
    registry = make_registry()

    assert apply_update(registry, DID, document(), 4)["versionId"] == 4

    with pytest.raises(ValueError):
        apply_update(registry, DID, document(), 4)
    with pytest.raises(ValueError):
        apply_update(registry, DID, document(), 2)

    assert resolve(DID, registry)["metadata"]["versionId"] == 4