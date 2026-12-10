def require_organization_membership(
    *,
    user_organizations: set[str],
    requested_organization: str,
) -> bool:
    return requested_organization in user_organizations
