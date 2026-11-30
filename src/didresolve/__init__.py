"""Public interface for the sec7-did-resolution exercise."""

from .resolver import (
    STAGES,
    apply_update,
    canonical_did,
    deactivate,
    dereference,
    is_deactivated,
    parse_did,
    resolve,
    validate_document,
)

__all__ = [
    "STAGES",
    "apply_update",
    "canonical_did",
    "deactivate",
    "dereference",
    "is_deactivated",
    "parse_did",
    "resolve",
    "validate_document",
]