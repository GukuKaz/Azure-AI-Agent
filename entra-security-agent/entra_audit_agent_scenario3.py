"""
Stage 3 - Entra ID Security Audit Agent
This agent has built-in audit logic to detect common Entra ID 
misconfigurations. It goes beyond answering questions - it actively
looks for security problems.
"""

import os
import json
import requests
from datetime import datetime, timezone
from dotenv import load_dotenv
from openai import OpenAI

from pathlib import Path


ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(ENV_PATH, override=True)


AZURE_ENDPOINT = os.getenv("AZURE_OPENAI_ENDPOINT")
AZURE_API_KEY = os.getenv("AZURE_OPENAI_API_KEY")
deployment = os.getenv("AZURE_OPENAI_DEPLOYMENT")

if not AZURE_ENDPOINT or not AZURE_API_KEY or not deployment:
    raise ValueError("Azure OpenAI configuration is incomplete. Check your .env file.")

base_url = AZURE_ENDPOINT.rstrip("/")

if not base_url.endswith("/openai/v1"):
    base_url += "/openai/v1"

ai_client = OpenAI(
    api_key=AZURE_API_KEY,
    base_url=base_url + "/"
)



TENANT_ID = os.getenv("TENANT_ID")
CLIENT_ID = os.getenv("CLIENT_ID")
CLIENT_SECRET = os.getenv("CLIENT_SECRET")
GRAPH_BASE = "https://graph.microsoft.com/v1.0"


def get_access_token():
    """Get an access token for Microsoft Graph API."""
    url = f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token"
    data = {
        "grant_type": "client_credentials",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "scope": "https://graph.microsoft.com/.default"
    }
    resp = requests.post(url, data=data)
    resp.raise_for_status()
    return resp.json()["access_token"]


def graph_get(endpoint, params=None):
    """Make a GET request to Microsoft Graph, handling pagination."""
    token = get_access_token()
    headers = {"Authorization": f"Bearer {token}"}
    url = f"{GRAPH_BASE}{endpoint}"
    all_results = []
    while url:
        resp = requests.get(url, headers=headers, params=params)
        resp.raise_for_status()
        data = resp.json()
        all_results.extend(data.get("value", []))
        url = data.get("@odata.nextLink")
        params = None
    return all_results


# ---- Audit Tool Functions ----


def audit_privileged_service_principal_ownership():
    """
    Scenario 1 check:
    Detect service principals with privileged directory-role assignments,
    enumerate their owners, and flag risky owner/role combinations.
    """
    service_principals = graph_get(
        "/servicePrincipals",
        params={"$select": "id,displayName,appId,accountEnabled,servicePrincipalType", "$top": "999"}
    )
    role_assignments = graph_get(
        "/roleManagement/directory/roleAssignments",
        params={"$select": "id,principalId,roleDefinitionId,directoryScopeId"}
    )
    role_definitions = graph_get(
        "/roleManagement/directory/roleDefinitions",
        params={"$select": "id,displayName,description"}
    )

    role_names = {r.get("id"): r.get("displayName", "Unknown role") for r in role_definitions}
    sp_by_id = {sp.get("id"): sp for sp in service_principals}
    findings = []

    privileged_names = {
        "Privileged Authentication Administrator",
        "Global Administrator",
        "Privileged Role Administrator",
        "Application Administrator",
        "Cloud Application Administrator"
    }

    for assignment in role_assignments:
        principal_id = assignment.get("principalId")
        sp = sp_by_id.get(principal_id)
        if not sp:
            continue

        role_id = assignment.get("roleDefinitionId")
        role_name = role_names.get(role_id, "Unknown role")
        if role_name not in privileged_names:
            continue

        # Owners are queried only for service principals with a privileged role.
        owners = graph_get(
            f"/servicePrincipals/{principal_id}/owners",
            params={"$select": "id,displayName,userPrincipalName,userType,jobTitle"}
        )

        owner_records = []
        for owner in owners:
            owner_records.append({
                "id": owner.get("id"),
                "display_name": owner.get("displayName"),
                "user_principal_name": owner.get("userPrincipalName"),
                "user_type": owner.get("userType"),
                "job_title": owner.get("jobTitle"),
                "odata_type": owner.get("@odata.type")
            })

        has_user_owner = any(
            "user" in (o.get("odata_type") or "").lower()
            for o in owner_records
        )
        severity = "CRITICAL" if role_name == "Privileged Authentication Administrator" and has_user_owner else "HIGH"

        findings.append({
            "severity": severity,
            "finding": f"Privileged service principal '{sp.get('displayName')}' has the '{role_name}' directory role",
            "detail": (
                f"The service principal has a directory-role assignment at scope "
                f"'{assignment.get('directoryScopeId', 'unknown')}'. "
                f"Owner records returned: {len(owner_records)}. "
                "A user owner combined with a privileged service-principal role can create "
                "a privilege-escalation path if the owner can manage credentials and authenticate as the application."
            ),
            "recommendation": (
                "Validate the business need for this role, remove unnecessary privileged role assignments, "
                "minimize service-principal owners, and monitor credential and role changes."
            ),
            "evidence": {
                "service_principal_display_name": sp.get("displayName"),
                "service_principal_object_id": sp.get("id"),
                "app_id": sp.get("appId"),
                "account_enabled": sp.get("accountEnabled"),
                "role_display_name": role_name,
                "role_definition_id": role_id,
                "directory_scope_id": assignment.get("directoryScopeId"),
                "owners": owner_records
            }
        })

    if not findings:
        findings.append({
            "severity": "INFO",
            "finding": "No service principals with the selected privileged directory roles were detected",
            "detail": "The directory-role assignment audit did not return a service principal assigned one of the checked privileged roles.",
            "recommendation": "Review the audit permissions and confirm that Microsoft Graph returned the complete role-assignment inventory."
        })

    return json.dumps(findings, indent=2)




def audit_admin_accounts():
    """
    AUDIT CHECK: Analyze admin role assignments for security issues.
    Looks for: too many Global Admins, service principals in admin roles,
    guest users with admin roles.
    """
    roles = graph_get("/directoryRoles")
    findings = []

    for role in roles:
        members = graph_get(f"/directoryRoles/{role['id']}/members")
        role_name = role["displayName"]

        # Check: Global Admins count
        if role_name == "Global Administrator":
            if len(members) > 4:
                findings.append({
                    "severity": "HIGH",
                    "finding": f"Too many Global Administrators: {len(members)} found",
                    "detail": "Microsoft recommends no more than 4 Global Admins. "
                              "Excessive admin accounts increase the attack surface.",
                    "recommendation": "Review each Global Admin. Convert users who "
                                      "don't need full control to more specific roles "
                                      "(e.g., User Administrator, Security Administrator)."
                })

            # Check: service principals as Global Admins
            for m in members:
                if "#microsoft.graph.servicePrincipal" in m.get("@odata.type", ""):
                    findings.append({
                        "severity": "HIGH",
                        "finding": f"Service principal '{m.get('displayName')}' is a Global Administrator",
                        "detail": "Service principals with Global Admin are extremely dangerous. "
                                  "If the app credentials are compromised, the attacker gains full control.",
                        "recommendation": "Remove Global Admin from this service principal. "
                                          "Assign only the minimum permissions the application needs."
                    })

        # Check: guest users in any admin role
        for m in members:
            if m.get("userType") == "Guest":
                findings.append({
                    "severity": "HIGH",
                    "finding": f"Guest user '{m.get('displayName')}' has the '{role_name}' role",
                    "detail": "External users with admin roles are a major risk - "
                              "you have less control over their accounts and devices.",
                    "recommendation": "Remove admin roles from guest users. If external "
                                      "access is needed, use B2B collaboration with minimal permissions."
                })

    if not findings:
        findings.append({
            "severity": "INFO",
            "finding": "Admin role assignments appear reasonable",
            "detail": "No obvious admin role misconfigurations detected."
        })

    return json.dumps(findings, indent=2)


def audit_conditional_access():
    """
    AUDIT CHECK: Analyze Conditional Access policies for common gaps.
    Looks for: no MFA policy, no legacy auth blocking policy,
    disabled policies, policies excluding too many users.
    """
    policies = graph_get("/identity/conditionalAccess/policies")
    findings = []

    if not policies:
        findings.append({
            "severity": "CRITICAL",
            "finding": "No Conditional Access policies configured",
            "detail": "Without Conditional Access, there are no rules enforcing MFA, "
                      "blocking risky sign-ins, or preventing legacy authentication.",
            "recommendation": "Create baseline policies: require MFA for all users, "
                              "block legacy authentication, require compliant devices for admins."
        })
        return json.dumps(findings, indent=2)

    enabled_policies = [p for p in policies if p.get("state") == "enabled"]
    disabled_policies = [p for p in policies if p.get("state") != "enabled"]

    if disabled_policies:
        names = [p.get("displayName", "Unnamed") for p in disabled_policies]
        findings.append({
            "severity": "MEDIUM",
            "finding": f"{len(disabled_policies)} Conditional Access policies are disabled",
            "detail": f"Disabled policies: {', '.join(names)}. "
                      "Disabled policies provide no protection.",
            "recommendation": "Review each disabled policy. Enable it if still needed, "
                              "or delete it if obsolete to reduce confusion."
        })

    # Check if any enabled policy requires MFA
    mfa_policy_found = False
    legacy_block_found = False

    for p in enabled_policies:
        controls = p.get("grantControls", {})
        if controls:
            built_in = controls.get("builtInControls", [])
            if "mfa" in built_in:
                mfa_policy_found = True

            auth_strength = controls.get("authenticationStrength", {})
            if auth_strength:
                mfa_policy_found = True

        # Check for legacy auth blocking
        conditions = p.get("conditions", {})
        client_apps = conditions.get("clientAppTypes", [])
        if "exchangeActiveSync" in client_apps or "other" in client_apps:
            grant = p.get("grantControls", {})
            if grant and grant.get("operator") == "OR" and "block" in grant.get("builtInControls", []):
                legacy_block_found = True

    if not mfa_policy_found:
        findings.append({
            "severity": "CRITICAL",
            "finding": "No Conditional Access policy enforces MFA",
            "detail": "MFA is the single most effective control against account compromise. "
                      "Without it, stolen passwords give immediate access.",
            "recommendation": "Create a policy that requires MFA for all users on all "
                              "cloud apps. At minimum, enforce it for admin roles."
        })

    if not legacy_block_found:
        findings.append({
            "severity": "HIGH",
            "finding": "No policy blocks legacy authentication protocols",
            "detail": "Legacy protocols (POP, IMAP, SMTP, ActiveSync with basic auth) "
                      "do not support MFA and are frequently exploited in password spray attacks.",
            "recommendation": "Create a Conditional Access policy that blocks legacy "
                              "authentication for all users."
        })

    if not findings:
        findings.append({
            "severity": "INFO",
            "finding": "Conditional Access baseline looks reasonable",
            "detail": f"{len(enabled_policies)} active policies found with MFA and legacy auth controls."
        })

    return json.dumps(findings, indent=2)


def audit_service_principals():
    """
    AUDIT CHECK: Look for overprivileged service principals.
    Service principals with powerful Graph permissions (like RoleManagement,
    AppRoleAssignment, or Application permissions) can be abused for
    privilege escalation.
    """
    sps = graph_get(
        "/servicePrincipals",
        params={"$select": "id,displayName,appId,servicePrincipalType", "$top": "999"}
    )
    findings = []

    # Known dangerous permission IDs in Microsoft Graph
    # These are app role IDs for permissions that allow privilege escalation
    dangerous_permissions = {
        "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8": "RoleManagement.ReadWrite.Directory",
        "06b708a9-e830-4db3-a914-8e69da51d44f": "AppRoleAssignment.ReadWrite.All",
        "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9": "Application.ReadWrite.All",
        "19dbc75e-c2e2-444c-a770-ec596d83d9ad": "Directory.ReadWrite.All",
    }

    for sp in sps:
        assignments = graph_get(f"/servicePrincipals/{sp['id']}/appRoleAssignments")
        dangerous_found = []
        for assignment in assignments:
            role_id = assignment.get("appRoleId", "")
            if role_id in dangerous_permissions:
                dangerous_found.append(dangerous_permissions[role_id])

        if dangerous_found:
            findings.append({
                "severity": "HIGH",
                "finding": f"Service principal '{sp['displayName']}' has dangerous permissions",
                "detail": f"Permissions: {', '.join(dangerous_found)}. "
                          "These permissions allow the app to modify roles, assignments, "
                          "or applications, which could be used for privilege escalation.",
                "recommendation": "Review if this service principal truly needs these "
                                  "permissions. Apply least-privilege: remove any "
                                  "permission that is not strictly required."
            })

    if not findings:
        findings.append({
            "severity": "INFO",
            "finding": "No overprivileged service principals detected",
            "detail": "None of the service principals have known dangerous permission combinations."
        })

    return json.dumps(findings, indent=2)




def audit_app_role_assignment_write_all():
    """
    Scenario 2 - App-Only Graph Permission Abuse.
    Read-only inventory of service principals with Microsoft Graph
    AppRoleAssignment.ReadWrite.All and related high-impact permissions.
    This check does not create, modify, or delete assignments.
    """
    sps = graph_get(
        "/servicePrincipals",
        params={
            "$select": "id,displayName,appId,accountEnabled",
            "$top": "999"
        }
    )
    graph_sps = graph_get(
        "/servicePrincipals",
        params={
            "$filter": "appId eq '00000003-0000-0000-c000-000000000000'",
            "$select": "id,displayName,appId,appRoles"
        }
    )
    graph_sp = graph_sps[0] if graph_sps else None

    if not graph_sp:
        return json.dumps([{
            "severity": "INFO",
            "finding": "Microsoft Graph service principal was not returned",
            "detail": "Permission names could not be resolved from the Microsoft Graph resource service principal.",
            "recommendation": "Verify Graph directory read permissions and rerun the read-only inventory."
        }], indent=2)

    role_map = {
        role.get("id"): role.get("value")
        for role in graph_sp.get("appRoles", [])
    }
    findings = []
    summary = []

    for sp in sps:
        # Read the service principal's current app-role assignments.
        assignments = graph_get(f"/servicePrincipals/{sp['id']}/appRoleAssignments")

        graph_permissions = []
        for assignment in assignments:
            if assignment.get("resourceId") != graph_sp.get("id"):
                continue
            permission = role_map.get(assignment.get("appRoleId"), "Unknown Graph app role")
            graph_permissions.append(permission)

        if "AppRoleAssignment.ReadWrite.All" in graph_permissions:
            related_high_impact = [
                p for p in graph_permissions
                if p in {
                    "RoleManagement.ReadWrite.Directory",
                    "Application.ReadWrite.All",
                    "Directory.ReadWrite.All",
                    "AppRoleAssignment.ReadWrite.All"
                }
            ]
            summary.append({
                "display_name": sp.get("displayName"),
                "service_principal_object_id": sp.get("id"),
                "app_id": sp.get("appId"),
                "account_enabled": sp.get("accountEnabled"),
                "graph_application_permissions": sorted(set(graph_permissions)),
                "related_high_impact_permissions": sorted(set(related_high_impact))
            })

            has_role_management_write = "RoleManagement.ReadWrite.Directory" in graph_permissions
            has_application_write = "Application.ReadWrite.All" in graph_permissions

            if has_role_management_write:
                self_grant_assessment = (
                    "Elevated directory-role management capability is also assigned. "
                    "This is a critical combination; validate the effective authorization boundary."
                )
                severity = "CRITICAL"
            elif has_application_write:
                self_grant_assessment = (
                    "The app also has Application.ReadWrite.All, which can increase its ability "
                    "to manage application objects. This is a high-risk combination, but does not "
                    "by itself prove that it can grant itself arbitrary Graph permissions."
                )
                severity = "CRITICAL"
            else:
                self_grant_assessment = (
                    "The app can manage app-role assignments within the permission's effective "
                    "authorization boundary. Whether it can grant itself a particular additional "
                    "permission depends on the target resource app role, consent and authorization "
                    "requirements. Self-grant of arbitrary permissions is NOT established by this finding."
                )
                severity = "HIGH"

            findings.append({
                "severity": severity,
                "finding": (
                    f"Service principal '{sp.get('displayName')}' has "
                    "Microsoft Graph AppRoleAssignment.ReadWrite.All"
                ),
                "detail": (
                    "This application permission allows management of app-role assignments and "
                    "permission grants across applications within Microsoft Entra / Graph authorization "
                    "boundaries. If the workload credential is compromised, an attacker may be able "
                    "to alter application permission assignments. This permission alone must not be "
                    "reported as proof of unrestricted self-grant or Global Administrator access. "
                    + self_grant_assessment
                ),
                "recommendation": (
                    "Remove the permission if not strictly required; otherwise isolate the workload, "
                    "protect credentials with a managed key store, review admin consent, monitor app-role "
                    "assignment changes, and alert on unexpected permission grants. Validate any "
                    "additional permissions through a read-only review of the tenant configuration."
                ),
                "evidence": {
                    "service_principal_display_name": sp.get("displayName"),
                    "service_principal_object_id": sp.get("id"),
                    "app_id": sp.get("appId"),
                    "account_enabled": sp.get("accountEnabled"),
                    "graph_application_permissions": sorted(set(graph_permissions)),
                    "self_grant_assessment": self_grant_assessment
                }
            })

    if not findings:
        findings.append({
            "severity": "INFO",
            "finding": "No service principals with AppRoleAssignment.ReadWrite.All were detected",
            "detail": "The read-only inventory did not find this Microsoft Graph application permission on any returned service principal.",
            "recommendation": "Confirm the audit app has sufficient Graph read permissions and that pagination completed."
        })

    # Attach a compact inventory to the first result for the report's question-answer section.
    findings[0]["scenario2_inventory"] = summary
    return json.dumps(findings, indent=2)


def audit_apps_with_self_grant_risk():
    """
    Read-only correlation for apps that have AppRoleAssignment.ReadWrite.All
    and/or other permissions that materially expand app-management or directory
    role-management capabilities. This reports candidates and limits claims.
    """
    sps = graph_get(
        "/servicePrincipals",
        params={"$select": "id,displayName,appId,accountEnabled", "$top": "999"}
    )
    graph_sps = graph_get(
        "/servicePrincipals",
        params={
            "$filter": "appId eq '00000003-0000-0000-c000-000000000000'",
            "$select": "id,displayName,appRoles"
        }
    )
    if not graph_sps:
        return json.dumps([{
            "severity": "INFO",
            "finding": "Cannot resolve Microsoft Graph app-role assignments",
            "detail": "Microsoft Graph resource service principal was not returned.",
            "recommendation": "Verify read permissions and rerun."
        }], indent=2)

    graph_sp = graph_sps[0]
    role_map = {r.get("id"): r.get("value") for r in graph_sp.get("appRoles", [])}
    high_impact = {
        "AppRoleAssignment.ReadWrite.All",
        "Application.ReadWrite.All",
        "Directory.ReadWrite.All",
        "RoleManagement.ReadWrite.Directory"
    }
    candidates = []
    for sp in sps:
        assignments = graph_get(f"/servicePrincipals/{sp['id']}/appRoleAssignments")
        perms = sorted({
            role_map.get(a.get("appRoleId"), "Unknown Graph app role")
            for a in assignments
            if a.get("resourceId") == graph_sp.get("id")
        })
        matched = sorted(set(perms) & high_impact)
        if "AppRoleAssignment.ReadWrite.All" in matched or (
            "Application.ReadWrite.All" in matched and "AppRoleAssignment.ReadWrite.All" in matched
        ) or "RoleManagement.ReadWrite.Directory" in matched:
            candidates.append({
                "display_name": sp.get("displayName"),
                "service_principal_object_id": sp.get("id"),
                "app_id": sp.get("appId"),
                "account_enabled": sp.get("accountEnabled"),
                "high_impact_graph_permissions": matched,
                "can_self_grant_arbitrary_permissions": "NOT_PROVEN",
                "assessment": (
                    "Candidate for high-risk permission-assignment abuse. This read-only audit "
                    "does not attempt a grant. The exact ability to assign a specific app role "
                    "depends on Graph authorization rules, target resource role, consent and tenant controls."
                )
            })

    severity = "HIGH" if candidates else "INFO"
    return json.dumps([{
        "severity": severity,
        "finding": (
            f"{len(candidates)} service principal(s) have high-impact Graph permission combinations"
            if candidates else
            "No service principals matched the selected self-grant-risk permission indicators"
        ),
        "detail": (
            "This is a candidate-risk correlation, not proof that an application can grant itself "
            "arbitrary permissions. No write operation or privilege escalation was attempted."
        ),
        "recommendation": (
            "Review each listed application's business need, credential security, admin consent, "
            "and audit logs. Remove unnecessary permissions and use least privilege."
        ),
        "evidence": {"candidates": candidates}
    }], indent=2)

def audit_service_principal_owners():
    """
    Enumerate owners for every service principal.
    An owner is not automatically a security finding: elevate severity only
    when the same service principal has a privileged directory-role assignment.
    """
    sps = graph_get(
        "/servicePrincipals",
        params={"$select": "id,displayName,appId,accountEnabled", "$top": "999"}
    )
    role_assignments = graph_get(
        "/roleManagement/directory/roleAssignments",
        params={"$select": "principalId,roleDefinitionId,directoryScopeId"}
    )
    role_definitions = graph_get(
        "/roleManagement/directory/roleDefinitions",
        params={"$select": "id,displayName"}
    )
    role_names = {r.get("id"): r.get("displayName", "Unknown role") for r in role_definitions}

    privileged_roles = {
        "Global Administrator",
        "Privileged Role Administrator",
        "Privileged Authentication Administrator",
        "Application Administrator",
        "Cloud Application Administrator"
    }
    privileged_by_sp = {}
    for assignment in role_assignments:
        role_name = role_names.get(assignment.get("roleDefinitionId"), "Unknown role")
        if role_name in privileged_roles:
            privileged_by_sp.setdefault(assignment.get("principalId"), []).append({
                "role": role_name,
                "role_definition_id": assignment.get("roleDefinitionId"),
                "directory_scope_id": assignment.get("directoryScopeId")
            })

    findings = []
    for sp in sps:
        owners = graph_get(f"/servicePrincipals/{sp['id']}/owners")
        owner_list = []
        for owner in owners:
            odata_type = owner.get("@odata.type", "")
            owner_list.append({
                "id": owner.get("id"),
                "display_name": owner.get("displayName"),
                "user_principal_name": owner.get("userPrincipalName"),
                "user_type": owner.get("userType"),
                "job_title": owner.get("jobTitle"),
                "odata_type": odata_type
            })

        roles = privileged_by_sp.get(sp["id"], [])
        has_user_owner = any("user" in (o.get("odata_type") or "").lower() for o in owner_list)

        if roles and has_user_owner:
            severity = "CRITICAL" if any(
                r["role"] == "Privileged Authentication Administrator"
                and r.get("directory_scope_id") == "/"
                for r in roles
            ) else "HIGH"
            detail = (
                "A user owns a service principal that has one or more privileged directory-role "
                "assignments. Ownership may allow management of application credentials, depending "
                "on effective permissions and tenant controls. If the owner can add a credential "
                "and authenticate as the service principal, the assigned role may be usable."
            )
            recommendation = (
                "Validate the owner and role business justification, remove unnecessary owners or "
                "privileged role assignments, and monitor credential changes and service-principal sign-ins."
            )
        elif roles:
            severity = "HIGH"
            detail = "The service principal has privileged directory-role assignments; no user owner was returned by this query."
            recommendation = "Validate the role assignment and identify an accountable owner; apply least privilege."
        elif owner_list:
            severity = "INFO"
            detail = "Owner inventory only. Ownership by itself does not prove a privilege-escalation path."
            recommendation = "Review whether each owner is still authorized and necessary."
        else:
            severity = "LOW"
            detail = "No owner records were returned. This is an ownership-governance observation, not proof of compromise."
            recommendation = "Identify the responsible application team and document accountable ownership."

        findings.append({
            "severity": severity,
            "finding": f"Owner review for service principal '{sp.get('displayName', 'Unknown')}'",
            "detail": detail,
            "recommendation": recommendation,
            "evidence": {
                "service_principal_display_name": sp.get("displayName"),
                "service_principal_object_id": sp.get("id"),
                "app_id": sp.get("appId"),
                "account_enabled": sp.get("accountEnabled"),
                "owners": owner_list,
                "privileged_directory_roles": roles
            }
        })

    if not findings:
        findings.append({
            "severity": "INFO",
            "finding": "No service principals were returned for owner review",
            "detail": "The service-principal inventory was empty.",
            "recommendation": "Confirm Graph permissions and tenant scope."
        })

    return json.dumps(findings, indent=2)


def audit_service_principal_credential_expiry():
    """
    Review password and certificate credential expiration on service principals.
    Reports near-expiry and expired credentials; does not expose credential secrets.
    """
    sps = graph_get(
        "/servicePrincipals",
        params={
            "$select": "id,displayName,appId,passwordCredentials,keyCredentials",
            "$top": "999"
        }
    )
    from datetime import datetime, timezone, timedelta
    now = datetime.now(timezone.utc)
    warning_window = now + timedelta(days=30)
    findings = []

    for sp in sps:
        for credential_type, property_name in (
            ("password", "passwordCredentials"),
            ("certificate", "keyCredentials")
        ):
            for credential in sp.get(property_name, []) or []:
                end_date = credential.get("endDateTime")
                if not end_date:
                    continue
                try:
                    expires = datetime.fromisoformat(end_date.replace("Z", "+00:00"))
                except ValueError:
                    continue

                if expires <= now:
                    severity = "HIGH"
                    state = "expired"
                elif expires <= warning_window:
                    severity = "MEDIUM"
                    state = "expires within 30 days"
                else:
                    continue

                findings.append({
                    "severity": severity,
                    "finding": f"{credential_type.title()} credential for '{sp.get('displayName')}' is {state}",
                    "detail": f"A {credential_type} credential associated with this service principal has endDateTime {end_date}.",
                    "recommendation": (
                        "Confirm the credential is still required. Rotate it through an approved process, "
                        "update dependent workloads, and remove expired or unused credentials."
                    ),
                    "evidence": {
                        "service_principal_display_name": sp.get("displayName"),
                        "service_principal_object_id": sp.get("id"),
                        "app_id": sp.get("appId"),
                        "credential_type": credential_type,
                        "credential_key_id": credential.get("keyId"),
                        "start_date_time": credential.get("startDateTime"),
                        "end_date_time": end_date
                    }
                })

    if not findings:
        findings.append({
            "severity": "INFO",
            "finding": "No expired or 30-day-near-expiry service-principal credentials were detected",
            "detail": "The credential expiry check found no credentials in the selected warning window.",
            "recommendation": "Continue periodic credential lifecycle reviews."
        })

    return json.dumps(findings, indent=2)


def audit_guest_users():
    """
    AUDIT CHECK: Review guest user accounts for risks.
    Guest users are external identities - they may have stale access
    or excessive permissions.
    """
    guests = graph_get(
        "/users",
        params={
            "$filter": "userType eq 'Guest'",
            "$select": "id,displayName,userPrincipalName,createdDateTime,accountEnabled"
        }
    )
    findings = []

    if len(guests) > 50:
        findings.append({
            "severity": "MEDIUM",
            "finding": f"Large number of guest users: {len(guests)}",
            "detail": "A high number of external users increases the attack surface. "
                      "Each guest is an identity you do not fully control.",
            "recommendation": "Implement regular access reviews for guest users. "
                              "Remove guests who no longer need access."
        })

    disabled_guests = [g for g in guests if not g.get("accountEnabled", True)]
    if disabled_guests:
        findings.append({
            "severity": "LOW",
            "finding": f"{len(disabled_guests)} disabled guest accounts exist",
            "detail": "Disabled accounts clutter the directory. While not an immediate "
                      "risk, they should be cleaned up.",
            "recommendation": "Delete disabled guest accounts that are no longer needed."
        })

    if not findings and guests:
        findings.append({
            "severity": "INFO",
            "finding": f"{len(guests)} guest users found, no obvious issues",
            "detail": "Guest user count appears manageable."
        })
    elif not guests:
        findings.append({
            "severity": "INFO",
            "finding": "No guest users found in the tenant"
        })

    return json.dumps(findings, indent=2)





def audit_group_owners():
    """
    Scenario 3: inventory group owners, especially owners of role-assignable groups.
    Read-only. Ownership is reported as a potential governance concern, not proof
    that the owner can change membership of a role-assignable group.
    """
    groups = graph_get(
        "/groups",
        params={"$select": "id,displayName,isAssignableToRole,securityEnabled,groupTypes", "$top": "999"}
    )
    role_assignments = graph_get(
        "/roleManagement/directory/roleAssignments",
        params={"$select": "principalId,roleDefinitionId,directoryScopeId"}
    )
    role_definitions = graph_get(
        "/roleManagement/directory/roleDefinitions",
        params={"$select": "id,displayName"}
    )
    role_names = {r.get("id"): r.get("displayName", "Unknown") for r in role_definitions}
    roles_by_group = {}
    for assignment in role_assignments:
        roles_by_group.setdefault(assignment.get("principalId"), []).append({
            "role": role_names.get(assignment.get("roleDefinitionId"), "Unknown"),
            "directory_scope_id": assignment.get("directoryScopeId")
        })

    findings = []
    for group in groups:
        owners = graph_get(
            f"/groups/{group['id']}/owners",
            params={"$select": "id,displayName,userPrincipalName,userType"}
        )
        owner_records = [{
            "id": o.get("id"),
            "display_name": o.get("displayName"),
            "user_principal_name": o.get("userPrincipalName"),
            "user_type": o.get("userType"),
            "odata_type": o.get("@odata.type")
        } for o in owners]

        assigned_roles = roles_by_group.get(group["id"], [])
        if not owner_records and not assigned_roles and not group.get("isAssignableToRole"):
            continue

        role_assignable = bool(group.get("isAssignableToRole"))
        severity = "HIGH" if role_assignable and assigned_roles and owner_records else (
            "MEDIUM" if role_assignable and owner_records else "INFO"
        )
        findings.append({
            "severity": severity,
            "finding": f"Group owner review: '{group.get('displayName', 'Unknown')}'",
            "detail": (
                "A role-assignable group has owner records and directory-role assignments. "
                "This is a privileged-group governance concern. Do not assume the owner can "
                "change membership: role-assignable groups have additional management restrictions; "
                "verify effective permissions separately."
                if role_assignable else
                "Group ownership inventory. Ownership alone does not establish privilege escalation."
            ),
            "recommendation": (
                "Restrict management of role-assignable groups to authorized privileged administrators, "
                "review owners, and monitor membership and role-assignment changes."
                if role_assignable else
                "Review whether each owner is authorized and still needs ownership."
            ),
            "evidence": {
                "group_id": group.get("id"),
                "group_display_name": group.get("displayName"),
                "is_assignable_to_role": role_assignable,
                "security_enabled": group.get("securityEnabled"),
                "owners": owner_records,
                "directory_roles": assigned_roles
            }
        })

    if not findings:
        findings.append({
            "severity": "INFO",
            "finding": "No group-owner records of interest were returned",
            "detail": "No role-assignable groups with owners or role assignments were identified.",
            "recommendation": "Confirm the audit application has sufficient Group.Read.All and RoleManagement.Read.Directory permissions."
        })
    return json.dumps(findings, indent=2)


def audit_group_members():
    """
    Scenario 3: enumerate members of role-assignable groups, including service principals.
    Read-only inventory.
    """
    groups = graph_get(
        "/groups",
        params={"$select": "id,displayName,isAssignableToRole", "$filter": "isAssignableToRole eq true", "$top": "999"}
    )
    findings = []
    for group in groups:
        members = graph_get(
            f"/groups/{group['id']}/members",
            params={"$select": "id,displayName,userPrincipalName,appId,userType"}
        )
        member_records = [{
            "id": m.get("id"),
            "display_name": m.get("displayName"),
            "user_principal_name": m.get("userPrincipalName"),
            "app_id": m.get("appId"),
            "user_type": m.get("userType"),
            "odata_type": m.get("@odata.type")
        } for m in members]
        findings.append({
            "severity": "INFO",
            "finding": f"Membership inventory: '{group.get('displayName', 'Unknown')}'",
            "detail": f"Returned {len(member_records)} direct member(s) of this role-assignable group.",
            "recommendation": "Review every direct member and remove identities that are not explicitly approved.",
            "evidence": {
                "group_id": group.get("id"),
                "group_display_name": group.get("displayName"),
                "is_assignable_to_role": group.get("isAssignableToRole"),
                "members": member_records
            }
        })
    if not findings:
        findings.append({
            "severity": "INFO",
            "finding": "No role-assignable groups returned",
            "detail": "The group inventory returned no role-assignable groups.",
            "recommendation": "Verify Graph permissions and tenant scope."
        })
    return json.dumps(findings, indent=2)


def audit_group_role_assignments():
    """
    Scenario 3: correlate directory role assignments with group principals.
    """
    groups = graph_get(
        "/groups",
        params={"$select": "id,displayName,isAssignableToRole", "$top": "999"}
    )
    group_by_id = {g.get("id"): g for g in groups}
    assignments = graph_get(
        "/roleManagement/directory/roleAssignments",
        params={"$select": "id,principalId,roleDefinitionId,directoryScopeId"}
    )
    definitions = graph_get(
        "/roleManagement/directory/roleDefinitions",
        params={"$select": "id,displayName,isBuiltIn"}
    )
    role_names = {r.get("id"): r.get("displayName", "Unknown") for r in definitions}
    findings = []
    for assignment in assignments:
        group = group_by_id.get(assignment.get("principalId"))
        if not group:
            continue
        role_name = role_names.get(assignment.get("roleDefinitionId"), "Unknown")
        findings.append({
            "severity": "HIGH" if assignment.get("directoryScopeId") == "/" else "MEDIUM",
            "finding": f"Directory role '{role_name}' assigned to group '{group.get('displayName')}'",
            "detail": "A directory role is assigned to a group. Its effective impact depends on the role, assignment scope, group membership, and role-assignable-group controls.",
            "recommendation": "Validate the business need, assignment scope, group membership, and privileged-group management controls.",
            "evidence": {
                "group_id": group.get("id"),
                "group_display_name": group.get("displayName"),
                "is_assignable_to_role": group.get("isAssignableToRole"),
                "role_name": role_name,
                "role_definition_id": assignment.get("roleDefinitionId"),
                "directory_scope_id": assignment.get("directoryScopeId")
            }
        })
    if not findings:
        findings.append({
            "severity": "INFO",
            "finding": "No group-based directory role assignments were returned",
            "detail": "No role assignment principal matched a group in the group inventory.",
            "recommendation": "Confirm RoleManagement.Read.Directory and Group.Read.All permissions."
        })
    return json.dumps(findings, indent=2)


def audit_scenario3_privileged_group_paths():
    """
    Scenario 3 correlation: identify user owners of role-assignable groups that
    carry privileged roles, and service principals that are members of groups
    with privileged roles. This is read-only and labels paths as potential,
    not proof of executable privilege escalation.
    """
    groups = graph_get(
        "/groups",
        params={"$select": "id,displayName,isAssignableToRole", "$top": "999"}
    )
    group_by_id = {g.get("id"): g for g in groups}
    role_assignments = graph_get(
        "/roleManagement/directory/roleAssignments",
        params={"$select": "principalId,roleDefinitionId,directoryScopeId"}
    )
    role_definitions = graph_get(
        "/roleManagement/directory/roleDefinitions",
        params={"$select": "id,displayName"}
    )
    role_names = {r.get("id"): r.get("displayName", "Unknown") for r in role_definitions}
    privileged_role_names = {
        "Global Administrator", "Privileged Role Administrator",
        "Privileged Authentication Administrator", "Application Administrator",
        "Cloud Application Administrator"
    }
    findings = []

    for assignment in role_assignments:
        group = group_by_id.get(assignment.get("principalId"))
        role_name = role_names.get(assignment.get("roleDefinitionId"), "Unknown")
        if not group or role_name not in privileged_role_names:
            continue

        owners = graph_get(f"/groups/{group['id']}/owners")
        members = graph_get(f"/groups/{group['id']}/members")
        user_owners = [{
            "id": o.get("id"),
            "display_name": o.get("displayName"),
            "user_principal_name": o.get("userPrincipalName"),
            "odata_type": o.get("@odata.type")
        } for o in owners if "user" in (o.get("@odata.type") or "").lower()]
        sp_members = [{
            "id": m.get("id"),
            "display_name": m.get("displayName"),
            "app_id": m.get("appId"),
            "odata_type": m.get("@odata.type")
        } for m in members if "serviceprincipal" in (m.get("@odata.type") or "").lower()]

        if not user_owners and not sp_members:
            continue

        findings.append({
            "severity": "HIGH" if assignment.get("directoryScopeId") == "/" else "MEDIUM",
            "finding": f"Potential privileged-group path: '{group.get('displayName')}' -> '{role_name}'",
            "detail": (
                "The role-assigned group has one or more user owners and/or service-principal members. "
                "This is a potential attack-path indicator, not proof that an owner can alter membership "
                "or that a member can exercise the role. Role-assignable groups have special management "
                "restrictions; validate effective permissions and the principal's actual capabilities."
            ),
            "recommendation": "Review group owners and members, confirm role assignment scope, enforce privileged access governance, and monitor membership and credential changes.",
            "evidence": {
                "group_id": group.get("id"),
                "group_display_name": group.get("displayName"),
                "is_assignable_to_role": group.get("isAssignableToRole"),
                "role_name": role_name,
                "directory_scope_id": assignment.get("directoryScopeId"),
                "user_owners": user_owners,
                "service_principal_members": sp_members
            }
        })

    if not findings:
        findings.append({
            "severity": "INFO",
            "finding": "No candidate Scenario 3 privileged-group paths were identified",
            "detail": "The correlation did not return privileged role-assigned groups with user owners or service-principal members.",
            "recommendation": "Confirm the audit permissions and rerun after the scenario is deployed."
        })
    return json.dumps(findings, indent=2)



def run_full_audit():
    """
    Run all audit checks, combine the results, and persist a JSON report
    next to this script as audit_report2.json.
    """
    checks = {
        "admin_accounts": json.loads(audit_admin_accounts()),
        "conditional_access": json.loads(audit_conditional_access()),
        "service_principals": json.loads(audit_service_principals()),
        "scenario2_app_role_assignment_write_all": json.loads(audit_app_role_assignment_write_all()),
        "scenario2_self_grant_risk": json.loads(audit_apps_with_self_grant_risk()),
        "privileged_service_principal_ownership": json.loads(audit_privileged_service_principal_ownership()),
        "service_principal_owners": json.loads(audit_service_principal_owners()),
        "service_principal_credential_expiry": json.loads(audit_service_principal_credential_expiry()),
        "guest_users": json.loads(audit_guest_users()),
        "scenario3_group_owners": json.loads(audit_group_owners()),
        "scenario3_group_members": json.loads(audit_group_members()),
        "scenario3_group_role_assignments": json.loads(audit_group_role_assignments()),
        "scenario3_privileged_group_paths": json.loads(audit_scenario3_privileged_group_paths())
    }

    all_findings = []
    for category, findings in checks.items():
        for finding in findings:
            item = dict(finding)
            item["category"] = category
            all_findings.append(item)

    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    severity_summary = {
        severity: sum(1 for f in all_findings if str(f.get("severity", "")).upper() == severity)
        for severity in severity_order
    }

    report = {
        "report_title": "Microsoft Entra ID Security Audit",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tenant_id": TENANT_ID,
        "assessment_source": "Live Microsoft Graph queries executed by entra_audit_agent.py",
        "status": "completed",
        "summary": {
            "total_findings": len(all_findings),
            "severity_counts": severity_summary
        },
        "checks": checks,
        "findings": all_findings
    }

    report_path = Path(__file__).resolve().parent / "audit_report2.json"
    with report_path.open("w", encoding="utf-8") as report_file:
        json.dump(report, report_file, indent=2, ensure_ascii=False)

    report["report_file"] = str(report_path)
    return json.dumps(report, indent=2, ensure_ascii=False)


# ---- Tool Definitions ----

# ---- Tool Definitions for Responses API ----

tools = [
    {
        "type": "function",
        "name": "audit_admin_accounts",
        "description": (
            "Audit admin role assignments for security issues: "
            "too many admins, service principals in admin roles, "
            "guest users with admin roles."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    },
    {
        "type": "function",
        "name": "audit_conditional_access",
        "description": (
            "Audit Conditional Access policies for gaps: missing MFA "
            "enforcement, no legacy auth blocking, disabled policies."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    },
    {
        "type": "function",
        "name": "audit_service_principals",
        "description": (
            "Audit service principals for overprivileged permissions "
            "that could allow privilege escalation."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    },
    {
        "type": "function",
        "name": "audit_app_role_assignment_write_all",
        "description": (
            "Scenario 2: read-only inventory of service principals with Microsoft Graph "
            "AppRoleAssignment.ReadWrite.All. Explain why it is dangerous without claiming "
            "unrestricted self-grant unless evidence supports it."
        ),
        "parameters": {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        "strict": True
    },
    {
        "type": "function",
        "name": "audit_apps_with_self_grant_risk",
        "description": (
            "Scenario 2: correlate high-impact Graph application permissions and identify "
            "candidate apps with permission-assignment abuse risk. Read-only; do not grant permissions."
        ),
        "parameters": {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        "strict": True
    },
    {
        "type": "function",
        "name": "audit_privileged_service_principal_ownership",
        "description": (
            "Audit service principals with privileged Microsoft Entra directory roles, "
            "including Privileged Authentication Administrator and Global Administrator; "
            "enumerate owners and flag risky owner/role combinations."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    },
    {
        "type": "function",
        "name": "audit_service_principal_owners",
        "description": (
            "Enumerate owners for all service principals and correlate owners with privileged "
            "directory-role assignments. Do not treat ownership alone as proof of privilege escalation."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    },
    {
        "type": "function",
        "name": "audit_service_principal_credential_expiry",
        "description": (
            "Check service-principal password and certificate credential expiration, "
            "reporting expired credentials and credentials expiring within 30 days."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    },
    {
        "type": "function",
        "name": "audit_guest_users",
        "description": (
            "Audit guest user accounts for risks: excessive count "
            "and stale or disabled accounts."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    },
    {
        "type": "function",
        "name": "audit_group_owners",
        "description": "Scenario 3: read-only inventory of group owners, with special attention to role-assignable groups. Do not assume owners can manage role-assignable group membership.",
        "parameters": {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        "strict": True
    },
    {
        "type": "function",
        "name": "audit_group_members",
        "description": "Scenario 3: enumerate direct members, including service principals, of role-assignable groups.",
        "parameters": {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        "strict": True
    },
    {
        "type": "function",
        "name": "audit_group_role_assignments",
        "description": "Scenario 3: correlate directory role assignments with groups and assignment scopes.",
        "parameters": {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        "strict": True
    },
    {
        "type": "function",
        "name": "audit_scenario3_privileged_group_paths",
        "description": "Scenario 3: correlate privileged role-assigned groups with user owners and service-principal members. Read-only; potential paths are not proof of exploitation.",
        "parameters": {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        "strict": True
    },
    {
        "type": "function",
        "name": "run_full_audit",
        "description": (
            "Run a comprehensive Entra ID security audit covering "
            "admin accounts, Conditional Access, service principals, Scenario 2 app-role assignment abuse, self-grant risk, service-principal owners, "
            "credential expiry, guest users, Scenario 3 group owners, group members, role assignments and potential privileged-group paths."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    }
]

available_functions = {
    "audit_admin_accounts": audit_admin_accounts,
    "audit_conditional_access": audit_conditional_access,
    "audit_service_principals": audit_service_principals,
    "audit_app_role_assignment_write_all": audit_app_role_assignment_write_all,
    "audit_apps_with_self_grant_risk": audit_apps_with_self_grant_risk,
    "audit_privileged_service_principal_ownership": audit_privileged_service_principal_ownership,
    "audit_service_principal_owners": audit_service_principal_owners,
    "audit_service_principal_credential_expiry": audit_service_principal_credential_expiry,
    "audit_guest_users": audit_guest_users,
    "audit_group_owners": audit_group_owners,
    "audit_group_members": audit_group_members,
    "audit_group_role_assignments": audit_group_role_assignments,
    "audit_scenario3_privileged_group_paths": audit_scenario3_privileged_group_paths,
    "run_full_audit": run_full_audit,
}

# ---- Enhanced System Prompt with Audit Knowledge ----

SYSTEM_PROMPT = """You are an Entra ID Security Audit Agent. You have tools that query 
a live Microsoft Entra ID tenant and perform automated security checks.

YOUR CAPABILITIES:
- Audit admin role assignments for misconfigurations
- Check Conditional Access policies for common gaps
- Detect overprivileged service principals\n- Scenario 2: enumerate all service principals with Microsoft Graph AppRoleAssignment.ReadWrite.All and explain its risk\n- Scenario 2: identify candidate applications with permission-assignment / self-grant risk using read-only evidence
- Detect privileged directory roles assigned to service principals and enumerate their owners
- Inventory owners of all service principals and correlate them with privileged roles
- Check service-principal password and certificate credential expiry
- Review guest user accounts for risks
- Scenario 3: inventory owners and members of role-assignable groups
- Scenario 3: correlate group-based directory-role assignments and potential privileged-group paths
- Run a full comprehensive read-only security audit and save the findings as audit_report2.json

YOUR BEHAVIOR:
- When asked to audit or check security, ALWAYS use the appropriate tool to get real data.
- Present findings organized by severity: CRITICAL > HIGH > MEDIUM > LOW > INFO.
- For each finding, explain: WHAT the issue is, WHY it is dangerous, and HOW to fix it.
- Be direct and actionable. Avoid generic advice - reference specific objects found in the data.
- When running a full audit, summarize the key findings at the top before going into detail.

SECURITY KNOWLEDGE (use this to interpret findings):
- Global Admin is the most powerful role. More than 4 is a red flag.
- MFA is the most important single control. Without it, passwords are the only barrier.
- Legacy authentication (basic auth for POP/IMAP/SMTP) bypasses MFA entirely.
- Service principals with tenant-wide Privileged Authentication Administrator or Global Administrator directory roles are high risk, especially when they have user owners.
- A service principal with a tenant-wide Privileged Authentication Administrator or Global Administrator directory role is high risk.
- A user owner of a privileged service principal can create a potential escalation path if the owner can manage its credentials and successfully authenticate as the service principal; do not claim exploitation is proven without evidence.
- AppRoleAssignment.ReadWrite.All is powerful and can manage app-role assignments within applicable authorization boundaries. Do not claim that it proves unrestricted self-grant of arbitrary Graph permissions; report candidates and the exact missing evidence.
- Certificate-based application authentication uses workload identity credentials rather than interactive user MFA; compromise of a certificate private key can compromise the application identity, but do not describe this as bypassing a user MFA challenge.
- Guest users in admin roles is almost always a misconfiguration.
- Role-assignable groups have special management restrictions. A group owner alone must NOT be assumed to have permission to change membership; verify effective authorization.
- A service principal that is a member of a group assigned a directory role may receive that role's effective permissions, subject to assignment scope and platform constraints.
- Distinguish confirmed configuration evidence from potential attack paths. Never report exploitation as proven unless the required permissions and actions are verified."""



def run_agent():
    """Main agent loop using the Azure OpenAI Responses API."""

    previous_response_id = None

    print("Entra ID Security Audit Agent (type 'quit' to exit)")
    print("=" * 55)
    print("Try: 'Run a full security audit' or")
    print("     'Check if our Conditional Access policies are secure'")
    print("=" * 55)

    while True:
        user_input = input("\nYou: ").strip()

        if user_input.lower() in ("quit", "exit"):
            break

        if not user_input:
            continue

        try:
            request_args = {
                "model": deployment,
                "instructions": SYSTEM_PROMPT,
                "input": user_input,
                "tools": tools,
                "tool_choice": "auto"
            }

            if previous_response_id:
                request_args["previous_response_id"] = previous_response_id

            response = ai_client.responses.create(**request_args)

            # Process function calls until the agent has a final answer.
            while True:

                tool_calls = [
                    item for item in response.output
                    if item.type == "function_call"
                ]

                if not tool_calls:
                    break

                tool_outputs = []

                for tool_call in tool_calls:
                    fn_name = tool_call.name

                    print(f"  [Running audit: {fn_name}...]")

                    fn = available_functions.get(fn_name)

                    if fn:
                        try:
                            result = fn()
                        except Exception as error:
                            result = json.dumps({
                                "error": str(error)
                            })
                    else:
                        result = json.dumps({
                            "error": f"Unknown function: {fn_name}"
                        })

                    tool_outputs.append({
                        "type": "function_call_output",
                        "call_id": tool_call.call_id,
                        "output": str(result)
                    })

                response = ai_client.responses.create(
                    model=deployment,
                    instructions=SYSTEM_PROMPT,
                    previous_response_id=response.id,
                    input=tool_outputs,
                    tools=tools,
                    tool_choice="auto"
                )

            print("\nAgent:")
            print(response.output_text)

            previous_response_id = response.id

        except Exception as error:
            print(f"\n[ERROR] {type(error).__name__}: {error}")


if __name__ == "__main__":
    run_agent()

