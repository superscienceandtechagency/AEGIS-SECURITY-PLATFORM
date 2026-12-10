from app.authz import require_organization_membership


def test_membership_requires_matching_organization() -> None:
    assert require_organization_membership(
        user_organizations={"org-a"},
        requested_organization="org-a",
    )


def test_membership_rejects_unrelated_organization() -> None:
    assert not require_organization_membership(
        user_organizations={"org-a"},
        requested_organization="org-b",
    )
