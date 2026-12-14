
"""
Stage 2 - Entra ID Security Agent with Tool Calling

Uses:
- Azure OpenAI Responses API
- Microsoft Graph API
- Microsoft Entra ID Client Credentials authentication
"""

import os
import json
import requests

from pathlib import Path
from dotenv import load_dotenv
from openai import OpenAI


# ============================================================
# 1. LOAD CONFIGURATION
# ============================================================

ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(ENV_PATH, override=True)

AZURE_ENDPOINT = os.getenv("AZURE_OPENAI_ENDPOINT")
AZURE_API_KEY = os.getenv("AZURE_OPENAI_API_KEY")
DEPLOYMENT = os.getenv("AZURE_OPENAI_DEPLOYMENT")

TENANT_ID = os.getenv("TENANT_ID")
CLIENT_ID = os.getenv("CLIENT_ID")
CLIENT_SECRET = os.getenv("CLIENT_SECRET")

if not all([AZURE_ENDPOINT, AZURE_API_KEY, DEPLOYMENT]):
    raise SystemExit("Missing Azure OpenAI configuration in .env")

if not all([TENANT_ID, CLIENT_ID, CLIENT_SECRET]):
    raise SystemExit("Missing Pearson Entra credentials in .env")


# ============================================================
# 2. AZURE OPENAI CLIENT - RESPONSES API
# ============================================================

base_url = AZURE_ENDPOINT.rstrip("/")

if not base_url.endswith("/openai/v1"):
    base_url += "/openai/v1"

ai_client = OpenAI(
    api_key=AZURE_API_KEY,
    base_url=base_url + "/"
)

print("Azure OpenAI client initialized.")


# ============================================================
# 3. MICROSOFT GRAPH CONFIGURATION
# ============================================================

GRAPH_BASE = "https://graph.microsoft.com/v1.0"


# ============================================================
# 4. AUTHENTICATION
# ============================================================

def get_access_token():
    """Get an access token for Microsoft Graph API."""

    url = (
        f"https://login.microsoftonline.com/"
        f"{TENANT_ID}/oauth2/v2.0/token"
    )

    data = {
        "grant_type": "client_credentials",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "scope": "https://graph.microsoft.com/.default"
    }

    resp = requests.post(url, data=data, timeout=30)
    resp.raise_for_status()

    return resp.json()["access_token"]


def graph_get(endpoint, params=None):
    """Make a GET request to Microsoft Graph, handling pagination."""

    token = get_access_token()

    headers = {
        "Authorization": f"Bearer {token}"
    }

    url = f"{GRAPH_BASE}{endpoint}"
    all_results = []

    while url:
        resp = requests.get(
            url,
            headers=headers,
            params=params,
            timeout=30
        )

        resp.raise_for_status()

        data = resp.json()

        all_results.extend(data.get("value", []))

        url = data.get("@odata.nextLink")
        params = None

    return all_results


# ============================================================
# 5. MICROSOFT GRAPH TOOL FUNCTIONS
# ============================================================

def get_users():
    """Return all users with key security properties."""

    users = graph_get(
        "/users",
        params={
            "$select": (
                "id,displayName,userPrincipalName,userType,"
                "accountEnabled,createdDateTime"
            ),
            "$top": "999"
        }
    )

    return json.dumps(users, indent=2, default=str)


def get_global_admins():
    """Return users and service principals with Global Administrator role."""

    roles = graph_get("/directoryRoles")

    for role in roles:
        if role["displayName"] == "Global Administrator":

            members = graph_get(
                f"/directoryRoles/{role['id']}/members"
            )

            return json.dumps(
                members,
                indent=2,
                default=str
            )

    return json.dumps({
        "message": (
            "Global Administrator role not found "
            "or not activated."
        )
    })


def get_role_assignments():
    """Return all activated directory roles and their members."""

    roles = graph_get("/directoryRoles")

    result = []

    for role in roles:

        members = graph_get(
            f"/directoryRoles/{role['id']}/members"
        )

        result.append({
            "role": role["displayName"],
            "memberCount": len(members),
            "members": [
                {
                    "name": m.get("displayName"),
                    "upn": m.get("userPrincipalName")
                }
                for m in members
            ]
        })

    return json.dumps(result, indent=2, default=str)


def get_conditional_access_policies():
    """Return all Conditional Access policies."""

    policies = graph_get(
        "/identity/conditionalAccess/policies"
    )

    return json.dumps(
        policies,
        indent=2,
        default=str
    )


def get_service_principals_with_high_permissions():
    """
    Return service principals with app role assignments.

    Note: Having app role assignments does not automatically
    mean that an application is overprivileged.
    """

    sps = graph_get(
        "/servicePrincipals",
        params={
            "$select": (
                "id,displayName,appId,servicePrincipalType"
            ),
            "$top": "999"
        }
    )

    results = []

    for sp in sps:

        assignments = graph_get(
            f"/servicePrincipals/{sp['id']}/appRoleAssignments"
        )

        if assignments:

            results.append({
                "displayName": sp["displayName"],
                "appId": sp["appId"],
                "type": sp["servicePrincipalType"],
                "appRoleAssignmentCount": len(assignments)
            })

    return json.dumps(
        results,
        indent=2,
        default=str
    )


def get_guest_users():
    """Return all guest users in the tenant."""

    guests = graph_get(
        "/users",
        params={
            "$filter": "userType eq 'Guest'",
            "$select": (
                "id,displayName,userPrincipalName,"
                "createdDateTime,accountEnabled"
            )
        }
    )

    return json.dumps(
        guests,
        indent=2,
        default=str
    )


# ============================================================
# 6. RESPONSES API TOOL DEFINITIONS
# ============================================================

def make_tool(name, description):
    """Create a Responses API function tool."""

    return {
        "type": "function",
        "name": name,
        "description": description,
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    }


tools = [
    make_tool(
        "get_users",
        "Get all Entra ID users with name, UPN, type and enabled status."
    ),

    make_tool(
        "get_global_admins",
        "Get users and service principals assigned the Global Administrator role."
    ),

    make_tool(
        "get_role_assignments",
        "Get activated directory roles and their members."
    ),

    make_tool(
        "get_conditional_access_policies",
        "Get all Conditional Access policies and their configurations."
    ),

    make_tool(
        "get_service_principals_with_high_permissions",
        "Get service principals that have Microsoft Graph app role assignments."
    ),

    make_tool(
        "get_guest_users",
        "Get all external guest users in the Entra ID tenant."
    )
]


# ============================================================
# 7. MAP TOOL NAMES TO PYTHON FUNCTIONS
# ============================================================

available_functions = {
    "get_users": get_users,
    "get_global_admins": get_global_admins,
    "get_role_assignments": get_role_assignments,
    "get_conditional_access_policies": get_conditional_access_policies,
    "get_service_principals_with_high_permissions":
        get_service_principals_with_high_permissions,
    "get_guest_users": get_guest_users
}


# ============================================================
# 8. SYSTEM PROMPT
# ============================================================

SYSTEM_PROMPT = """
You are an Entra ID Security Analyst AI Agent.

You have access to tools that query a live Microsoft Entra ID
tenant through the Microsoft Graph API.

Your responsibilities:

- Answer questions about the tenant using REAL data from tools.
- Always use the appropriate tool when asked about users,
  roles, Conditional Access policies or service principals.
- Never invent tenant data.
- Never claim a security check succeeded if it was not performed.
- Clearly distinguish observed facts from potential risks.
- When finding a security issue, explain:

  1. What the issue is.
  2. Why it is a security risk.
  3. How to fix it.

- Be concise and actionable.
- Use bullet points or numbered lists where appropriate.
"""


# ============================================================
# 9. EXECUTE REQUESTED TOOLS
# ============================================================

def execute_tool_call(item):
    """Execute one model-requested function from the allowlist."""

    function_name = item.name

    print(f"  [Calling: {function_name}...]")

    function = available_functions.get(function_name)

    if function is None:
        result = json.dumps({
            "error": f"Unknown function: {function_name}"
        })
    else:
        try:
            result = function()

        except requests.HTTPError as error:
            status = (
                error.response.status_code
                if error.response is not None
                else "unknown"
            )

            result = json.dumps({
                "error": "Microsoft Graph request failed",
                "http_status": status
            })

        except Exception as error:
            result = json.dumps({
                "error": str(error)
            })

    return {
        "type": "function_call_output",
        "call_id": item.call_id,
        "output": result
    }


# ============================================================
# 10. AGENT LOOP - RESPONSES API
# ============================================================

def run_agent():
    """Run the interactive Entra ID Security Agent."""

    previous_response_id = None

    print("\nEntra ID Security Agent (type 'quit' to exit)")
    print("=" * 55)

    print("Try asking:")
    print("- Who are the Global Admins?")
    print("- What Conditional Access policies do we have?")
    print("- Show me all guest users.")
    print("- Which service principals have app role assignments?")

    print("=" * 55)

    while True:

        user_input = input("\nYou: ").strip()

        if user_input.lower() in ("quit", "exit"):
            print("Agent: Goodbye!")
            break

        if not user_input:
            continue

        try:

            # Step 1: Send user input to the AI model
            response = ai_client.responses.create(
                model=DEPLOYMENT,
                instructions=SYSTEM_PROMPT,
                input=user_input,
                tools=tools
            )

            # Step 2: Process tool calls until the model
            # produces a final answer.
            while True:

                tool_calls = [
                    item for item in response.output
                    if item.type == "function_call"
                ]

                if not tool_calls:
                    break

                print("\nAI requested tool execution:")

                tool_outputs = [
                    execute_tool_call(item)
                    for item in tool_calls
                ]

                # Step 3: Return the tool results to the AI
                response = ai_client.responses.create(
                    model=DEPLOYMENT,
                    instructions=SYSTEM_PROMPT,
                    previous_response_id=response.id,
                    input=tool_outputs,
                    tools=tools
                )

            # Step 4: Display the final answer
            print(f"\nAgent: {response.output_text}")

            # Save response ID for the next user turn
            previous_response_id = response.id

        except Exception as error:

            print(f"\nAgent Error: {error}")


# ============================================================
# 11. START APPLICATION
# ============================================================

if __name__ == "__main__":
    run_agent()
