from dotenv import load_dotenv
from anthropic import Anthropic

load_dotenv()          # reads your API key from .env
client = Anthropic()   # connects to Claude using that key

finding = """
Rule: success_after_repeated_failures
Username: admin
Source IP: 198.51.100.21
Failure count: 6
Explanation: 6 failed logins were followed by a successful login for the same account and source IP.
"""

response = client.messages.create(
    model="claude-haiku-5-5",
    max_tokens=1500,
    messages=[
        {"role": "user", "content": "You are a security analyst. Explain this login finding in plain English and suggest next steps:\n" + finding}
    ],
)

# The response comes in pieces (blocks). Print only the text pieces.
for block in response.content:
    if block.type == "text":
        print(block.text)