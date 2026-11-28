from types import SimpleNamespace as N

from huaweicloud_compliance.providers.huaweicloud.services.obs.lib.obs_paths import (
    analyze_policy,
    first_valid,
    parse_policy,
    resolve,
)


class TestPaths:
    def test_a_value_is_found(self):
        assert resolve(N(a=N(b="x")), "a.b") == (True, ["x"])

    def test_a_none_value_exists_but_has_no_values(self):
        assert resolve(N(a=None), "a.b") == (True, [])

    def test_a_missing_field_is_unknown_not_empty(self):
        assert resolve(N(), "a.b") == (False, [])
        assert resolve(N(a=N()), "a.b") == (False, [])

    def test_lists_are_walked(self):
        node = N(rules=[N(alg="kms"), N(alg="AES256")])
        assert resolve(node, "rules[].alg") == (True, ["kms", "AES256"])

    def test_a_single_object_works_where_a_list_is_expected(self):
        assert resolve(N(rule=N(alg="kms")), "rule[].alg") == (True, ["kms"])

    def test_the_first_existing_candidate_wins(self):
        assert first_valid(N(b="x"), ["a", "b"]) == (True, ["x"])
        assert first_valid(N(), ["a", "b"]) == (False, [])

    def test_dicts_are_supported(self):
        assert resolve({"a": {"b": 1}}, "a.b") == (True, [1])


def _statement(**fields):
    return {"Effect": "Allow", "Principal": {"ID": ["*"]}, "Action": ["GetObject"], **fields}


class TestPolicy:
    def test_public_read(self):
        assert analyze_policy({"Statement": [_statement()]}) == {
            "public_read": True, "public_write": False, "has_referer_condition": False,
        }

    def test_specific_principal_is_not_public(self):
        assert not analyze_policy({"Statement": [_statement(Principal={"ID": ["domain/a:user/b"]})]})["public_read"]

    def test_deny_is_not_public(self):
        assert not analyze_policy({"Statement": [_statement(Effect="Deny")]})["public_read"]

    def test_source_ip_condition_restricts(self):
        condition = {"IpAddress": {"SourceIp": ["10.0.0.0/8"]}}
        assert not analyze_policy({"Statement": [_statement(Condition=condition)]})["public_read"]

    def test_referer_condition_is_url_validation_but_still_public(self):
        condition = {"StringLike": {"Referer": ["*.a.com"]}}
        result = analyze_policy({"Statement": [_statement(Condition=condition)]})
        assert result["has_referer_condition"] and result["public_read"]

    def test_wildcards_and_prefixes(self):
        assert analyze_policy({"Statement": [_statement(Action="*")]})["public_write"]
        assert analyze_policy({"Statement": [_statement(Action=["Put*"])]})["public_write"]
        assert analyze_policy({"Statement": [_statement(Action=["obs:object:PutObject"])]})["public_write"]
        assert not analyze_policy({"Statement": [_statement(Action=["GetObject"])]})["public_write"]

    def test_a_single_statement_object_and_a_star_principal(self):
        assert analyze_policy({"Statement": _statement(Principal="*")})["public_read"]

    def test_text_is_parsed_and_junk_is_rejected(self):
        assert parse_policy('{"Statement": []}')["public_read"] is False
        for junk in ("nope", "[1]"):
            try:
                parse_policy(junk)
            except ValueError:
                continue
            raise AssertionError("should have been rejected")
