
"""
Stage 0 - Basic Agent with Tool Calling
Using the Responses API for modern reasoning models.
"""

import os
import json
from datetime import datetime
from dotenv import load_dotenv
from openai import OpenAI

# Load environment variables
load_dotenv()

endpoint = os.getenv("AZURE_OPENAI_ENDPOINT")
api_key = os.getenv("AZURE_OPENAI_API_KEY")
deployment = os.getenv("AZURE_OPENAI_DEPLOYMENT")

if not all([endpoint, api_key, deployment]):
    raise SystemExit("Missing Azure OpenAI configuration in .env")

# Connect to Azure OpenAI using the v1 API
client = OpenAI(
    api_key=api_key,
    base_url=f"{endpoint.rstrip('/')}/openai/v1/"
)

# Define a real Python function
def get_current_time():
    """Returns the current date and time."""
    return datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

# Define the function tool
tools = [
    {
        "type": "function",
        "name": "get_current_time",
        "description": "Returns the current local date and time.",
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False
        },
        "strict": True
    }
]

# Map tool names to Python functions
available_functions = {
    "get_current_time": get_current_time
}

print("Sending message to AI: 'What time is it right now?'")
print("-" * 50)

# Step 1: Send request with available tools
response = client.responses.create(
    model=deployment,
    input="What time is it right now?",
    tools=tools
)

# Step 2: Check whether the AI requested a tool
tool_outputs = []

for item in response.output:
    if item.type == "function_call":
        function_name = item.name

        print("The AI decided to call a tool!")
        print(f"  -> Calling function: {function_name}")

        if function_name not in available_functions:
            raise ValueError(f"Unknown tool: {function_name}")

        arguments = json.loads(item.arguments)

        # This tool does not require arguments
        function_response = available_functions[function_name]()

        print(f"  -> Function returned: {function_response}")

        tool_outputs.append({
            "type": "function_call_output",
            "call_id": item.call_id,
            "output": function_response
        })

# Step 3: Return the tool result to the AI
if tool_outputs:
    final_response = client.responses.create(
        model=deployment,
        previous_response_id=response.id,
        input=tool_outputs,
        tools=tools
    )

    print(f"\nFinal Answer: {final_response.output_text}")

else:
    print(f"\nAnswer: {response.output_text}")
