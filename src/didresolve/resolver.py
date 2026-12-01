"""DID parsing, document validation and resolution state handling.

The module implements the resolver side of DID resolution for the web and key
methods: canonical identifiers, document shape checks, a versioned registry
with sticky deactivation, and a resolution pipeline that never hands out a
mutable copy of its own state.
"""

from __future__ import annotations

import copy
import re

_METHOD = re.compile(r"[a-z0-9]+")
_CONTEXT = "https://www.w3.org/ns/did/v1"
_HEX = "0123456789abcdefABCDEF"
_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")

STAGES = ("did", "lookup", "status", "document", "version", "fragment", "emit")


class _Reject(ValueError):
    """ValueError carrying the pipeline stage and a stable reason name."""

    def __init__(self, stage, message=""):
        super().__init__(message or stage)
        self.stage = stage
        self.reason = stage


def _bad(stage, message=""):
    return _Reject(stage, message)


def _normalise_percent(text):
    out = []
    index = 0
    while index < len(text):
        char = text[index]
        if char != "%":
            out.append(char)
            index += 1
            continue
        chunk = text[index + 1 : index + 3]
        if len(chunk) != 2 or chunk[0] not in _HEX or chunk[1] not in _HEX:
            raise _bad("did", "percent escape is malformed")
        decoded = chr(int(chunk, 16))
        if decoded in _UNRESERVED:
            out.append(decoded)
        else:
            out.append("%" + chunk.upper())
        index += 3
    return "".join(out)


def parse_did(did):
    """Split a bare DID into its method and method specific identifier."""
    if not isinstance(did, str) or not did:
        raise _bad("did", "did must be text")
    if any(char.isspace() for char in did):
        raise _bad("did", "did must not contain whitespace")
    if "?" in did or "#" in did:
        raise _bad("did", "did must not carry a fragment or query")
    if not did.startswith("did:"):
        raise _bad("did", "did must start with did:")
    rest = did[4:]
    method, separator, method_id = rest.partition(":")
    if not separator or not method or not method_id:
        raise _bad("did", "did must carry a method and a method specific id")
    if not _METHOD.fullmatch(method):
        raise _bad("did", "did method must be lowercase alphanumeric")
    if method_id.startswith(":") or method_id.endswith(":"):
        raise _bad("did", "did must not carry empty segments")
    return {"method": method, "method_id": method_id}


def canonical_did(did):
    """Return the canonical spelling of a DID."""
    parsed = parse_did(did)
    return "did:" + parsed["method"] + ":" + _normalise_percent(parsed["method_id"])


def validate_document(document, did):
    """Check the DID document shape and its binding to the identifier."""
    if not isinstance(document, dict):
        raise _bad("document", "did document must be an object")
    if document.get("id") != did:
        raise _bad("document", "did document id does not match")
    context = document.get("@context")
    if isinstance(context, str):
        context = [context]
    if not isinstance(context, list) or _CONTEXT not in context:
        raise _bad("document", "did document must carry the did context")
    aliases = document.get("alsoKnownAs", [])
    if not isinstance(aliases, list) or any(not isinstance(item, str) for item in aliases):
        raise _bad("document", "also known as must be an array of strings")
    if did in aliases:
        raise _bad("document", "also known as must not contain the did itself")
    methods = document.get("verificationMethod", [])
    if not isinstance(methods, list):
        raise _bad("document", "verification methods must be an array")
    prefix = did + "#"
    for method in methods:
        if not isinstance(method, dict):
            raise _bad("document", "verification method must be an object")
        identifier = method.get("id")
        if not isinstance(identifier, str):
            raise _bad("document", "verification method id must be text")
        if not identifier.startswith(prefix):
            raise _bad("document", "verification method id must be under the did")
        if len(identifier) == len(prefix):
            raise _bad("document", "verification method id must name a fragment")
        if method.get("controller") != did:
            raise _bad("document", "verification method controller must be the did")
    services = document.get("service", [])
    if not isinstance(services, list):
        raise _bad("document", "services must be an array")
    for service in services:
        if not isinstance(service, dict):
            raise _bad("document", "service must be an object")
        endpoint = service.get("serviceEndpoint")
        if not isinstance(endpoint, str) or not endpoint.startswith("https://"):
            raise _bad("document", "service endpoint must be an https url")
        identifier = service.get("id")
        if not isinstance(identifier, str) or not identifier.startswith(prefix):
            raise _bad("document", "service id must be under the did")
    return document


def _fail(stage, reason):
    return {"ok": False, "reason": reason, "stage": stage, "document": None, "metadata": None}


def resolve(did, registry, options=None):
    """Run the ordered resolution pipeline for one identifier."""
    if not isinstance(registry, dict):
        raise ValueError("registry must be a mapping")
    options = options or {}
    if not isinstance(options, dict):
        raise ValueError("options must be a mapping")
    try:
        parsed = parse_did(did)
        canonical = canonical_did(did)
    except ValueError as exc:
        return _fail("did", getattr(exc, "reason", "malformed"))
    entry = registry.get(canonical)
    if not isinstance(entry, dict):
        return _fail("lookup", "not-found")
    metadata = entry.get("metadata")
    if not isinstance(metadata, dict):
        return _fail("document", "metadata-missing")
    if metadata.get("deactivated"):
        return _fail("status", "deactivated")
    document = entry.get("document")
    try:
        validate_document(document, canonical)
    except ValueError as exc:
        return _fail("document", getattr(exc, "reason", "document"))
    version = metadata.get("versionId")
    if isinstance(version, bool) or not isinstance(version, int):
        return _fail("version", "version-missing")
    wanted = options.get("version_id")
    if wanted is not None and wanted != version:
        return _fail("version", "version-mismatch")
    return {
        "ok": True,
        "reason": None,
        "stage": "emit",
        "did": canonical,
        "method": parsed["method"],
        "document": copy.deepcopy(document),
        "metadata": {
            "deactivated": False,
            "versionId": version,
            "updated": metadata.get("updated", 0),
        },
    }


def apply_update(registry, did, document, version_id):
    """Store a new document version; versions must strictly increase."""
    if not isinstance(registry, dict):
        raise ValueError("registry must be a mapping")
    canonical = canonical_did(did)
    entry = registry.get(canonical)
    if not isinstance(entry, dict):
        raise _bad("lookup", "not-found")
    metadata = dict(entry.get("metadata") or {})
    if metadata.get("deactivated"):
        raise _bad("status", "deactivated did must not be updated")
    current = metadata.get("versionId", 0)
    if isinstance(version_id, bool) or not isinstance(version_id, int):
        raise ValueError("version id must be an integer")
    if version_id <= current:
        raise _bad("version", "version must increase")
    validate_document(document, canonical)
    registry[canonical] = {
        "document": copy.deepcopy(document),
        "metadata": {
            "versionId": version_id,
            "deactivated": False,
            "updated": metadata.get("updated", 0),
        },
    }
    return copy.deepcopy(registry[canonical]["metadata"])


def deactivate(registry, did):
    """Mark a DID as deactivated; repeated calls are idempotent."""
    if not isinstance(registry, dict):
        raise ValueError("registry must be a mapping")
    canonical = canonical_did(did)
    entry = registry.get(canonical)
    if not isinstance(entry, dict):
        raise _bad("lookup", "not-found")
    metadata = dict(entry.get("metadata") or {})
    metadata["deactivated"] = True
    registry[canonical] = {
        "document": copy.deepcopy(entry.get("document")),
        "metadata": metadata,
    }
    return copy.deepcopy(metadata)


def is_deactivated(registry, did):
    """Report whether a registry entry is currently deactivated."""
    canonical = canonical_did(did)
    entry = registry.get(canonical)
    if not isinstance(entry, dict):
        raise _bad("lookup", "not-found")
    metadata = entry.get("metadata") or {}
    return bool(metadata.get("deactivated"))


def dereference(did_url, registry):
    """Resolve a DID URL, returning the fragment it points at."""
    if not isinstance(did_url, str):
        raise ValueError("did url must be text")
    did, _, fragment = did_url.partition("#")
    result = resolve(did, registry)
    if not result["ok"]:
        return result
    if not fragment:
        return {
            "ok": True,
            "reason": None,
            "stage": "emit",
            "did": result["did"],
            "document": result["document"],
            "fragment": None,
            "resource": None,
        }
    try:
        fragment = _normalise_percent(fragment)
    except ValueError:
        return _fail("fragment", "not-found")
    wanted = result["did"] + "#" + fragment
    for method in result["document"].get("verificationMethod", []):
        if method.get("id") == wanted:
            return {
                "ok": True,
                "reason": None,
                "stage": "emit",
                "did": result["did"],
                "document": None,
                "fragment": fragment,
                "resource": copy.deepcopy(method),
            }
    for service in result["document"].get("service", []):
        if service.get("id") == wanted:
            return {
                "ok": True,
                "reason": None,
                "stage": "emit",
                "did": result["did"],
                "document": None,
                "fragment": fragment,
                "resource": copy.deepcopy(service),
            }
    return _fail("fragment", "not-found")