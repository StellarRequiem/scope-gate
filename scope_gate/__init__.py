"""scope-gate — a deny-by-default authorization gate for responsible vulnerability research.

    from scope_gate import check
    check("github.com/acme/widget").allowed   # False unless an ACTIVE authorization says otherwise
"""
from .authz import Verdict, check, load_authorizations

__version__ = "0.1.0"
__all__ = ["check", "load_authorizations", "Verdict"]
