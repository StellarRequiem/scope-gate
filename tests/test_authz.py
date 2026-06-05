"""The gate must DENY by default and ALLOW only an active, in-scope, not-out-of-scope target."""
from scope_gate import check

AUTHS = [
    {"program": "P", "platform": "huntr", "status": "active",
     "in_scope": ["github.com/acme/widget"],
     "out_of_scope": ["github.com/acme/widget/test"],
     "rules": {"poc_required": True}},
    {"program": "Paused", "status": "paused", "in_scope": ["github.com/acme/paused"]},
    {"program": "Tmpl", "status": "example", "in_scope": ["github.com/acme/example"]},
]


def test_empty_registry_denies():
    assert check("github.com/acme/widget", []).allowed is False


def test_allow_in_scope_carries_program_and_rules():
    v = check("https://github.com/acme/widget/blob/main/app.py", AUTHS)
    assert v.allowed is True
    assert v.program == "P" and v.platform == "huntr"
    assert v.rules.get("poc_required") is True


def test_unknown_target_denied():
    assert check("github.com/evil/corp", AUTHS).allowed is False


def test_out_of_scope_denied_even_when_in_scope_matches():
    v = check("github.com/acme/widget/test/helper.py", AUTHS)
    assert v.allowed is False
    assert "out of scope" in v.reason.lower()


def test_paused_program_does_not_authorize():
    assert check("github.com/acme/paused", AUTHS).allowed is False


def test_example_status_does_not_authorize():
    assert check("github.com/acme/example", AUTHS).allowed is False


def test_empty_target_denied():
    assert check("", AUTHS).allowed is False


def test_glob_in_scope_allows():
    auths = [{"program": "G", "status": "active", "in_scope": ["github.com/acme/*"]}]
    assert check("github.com/acme/anything", auths).allowed is True


def test_cli_exit_code_is_the_verdict():
    from scope_gate.__main__ import main
    assert main(["github.com/evil/corp"]) == 1          # DENY → exit 1 (no registry on disk in CI)
    assert main([]) == 2                                # no target → usage error
