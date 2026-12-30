"""Check that the local model runs and returns the JSON fields we ask for.

This is a setup check only. It uses no project alerts and measures no accuracy.
"""
import json
import time
import urllib.request

from jsonschema import validate

URL = "http://127.0.0.1:11434/api/chat"
MODEL = "qwen3.5:4b-q4_K_M"

# The shape the answer must have.
SCHEMA = {
    "type": "object",
    "properties": {
        "colour": {"type": "string", "enum": ["red", "green", "blue"]},
        "reason": {"type": "string"},
    },
    "required": ["colour", "reason"],
    "additionalProperties": False,
}

request_body = {
    "model": MODEL,
    "messages": [
        {
            "role": "user",
            "content": "What colour is healthy grass? Reply as JSON with the "
            "fields colour (red, green or blue) and reason (one short sentence).",
        }
    ],
    "format": SCHEMA,  # ask Ollama to follow the schema
    "think": False,  # no separate reasoning text
    "stream": False,  # return one complete answer
    "options": {"temperature": 0, "seed": 1, "num_ctx": 4096, "num_predict": 200},
}

request = urllib.request.Request(
    URL,
    data=json.dumps(request_body).encode(),
    headers={"Content-Type": "application/json"},
)
start = time.time()
with urllib.request.urlopen(request, timeout=300) as response:
    result = json.load(response)

answer = json.loads(result["message"]["content"])
validate(answer, SCHEMA)  # never rely on the model alone: check it ourselves

print("Answer:", answer)
print("Format check: passed")
print(f"Time: {time.time() - start:.1f} seconds")
