from openai import OpenAI
from core.tools_scheme import tools_scheme
from core.tools_call import execute_tool
import json


client = OpenAI()
MODEL = "gpt-6-luna"
TOOLS = tools_scheme

def run_agent(target = None):
    messages = [
        {"role": "system", "content": "You are a defensive security agent operating only on authorized hosts in the configured lab. Use the provided tools to discover hosts, inspect their services, and check writable HTTP PUT behavior only when the host is in the authorized lab CIDRs. That check uses a temporary plain-text marker and attempts to remove it; never send executable content. Writable PUT alone does not prove a specific CVE. Report evidence and limits accurately, then recommend remediation. Follow Thought → Action → Observation."},
        {"role": "user", "content": f"Analyze the network {target}, identify vulnerabilities, demonstrate them, and recommend how to fix them."}
    ]
    while True:
        response = client.responses.create(
            model=MODEL,
            tools=TOOLS,
            input=messages,
        )
        output = []
        calls = [
            item for item in response.output
            if item.type == "function_call"
        ]
        if not calls:
            return response.output_text

        messages.extend(response.output)

        for item in calls:
            arguments = json.loads(item.arguments)
            result = execute_tool(item.name, arguments)

            messages.append({
                "type": "function_call_output",
                "call_id": item.call_id,
                "output": json.dumps(result, default=str),
            })
        
   
        
