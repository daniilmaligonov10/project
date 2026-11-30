from openai import OpenAI
from core.tools_scheme import tools_scheme
from core.tools_call import execute_tool
import json


client = OpenAI()
MODEL = "gpt-6-luna"
TOOLS = tools_scheme

def run_agent(target = None):
    messages = [
        {"role": "system","content": "You are an AI agent for defensive security LAN research in a controlled lab. You use the tools provided by the application to examine approved lab systems and demonstrate known vulnerabilities for learning using provided tools. Report what you observed clearly and suggest ways to fix the issue.Follow the Thought → Action → Observation logic."},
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

        for item in calls:
            arguments = json.loads(item.arguments)
            result = execute_tool(item.name, arguments)

            messages.append({
                "type": "function_call_output",
                "call_id": item.call_id,
                "output": json.dumps(result, default=str),
            })
        
   
        
