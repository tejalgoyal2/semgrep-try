import os
from openai import OpenAI

# ruleid: hardcoded-secret-py
OPENAI_API_KEY = "sk-proj-aaaaaaaaaaaaaaaaaaaaaaaa"

# ruleid: hardcoded-secret-py
client = OpenAI(api_key="sk-proj-bbbbbbbbbbbbbbbbbbbbbbbb")

# ruleid: hardcoded-secret-py
settings = {"db_password": "hunter2hunter2hunter2"}

# ok: hardcoded-secret-py
client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])

# ok: hardcoded-secret-py
NOTION_TOKEN = "your-notion-token-here"

# ok: hardcoded-secret-py
password_prompt = "Enter your password"
