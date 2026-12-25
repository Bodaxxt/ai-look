import os
import subprocess

import requests
import yaml


def safe(cursor):
    user_id = int(input("id: "))
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    subprocess.run(["echo", "hello"], shell=False, check=False)
    data = yaml.safe_load("enabled: true")
    api_key = os.environ["API_KEY"]
    with open("README.md", encoding="utf-8") as handle:
        text = handle.read()
    response = requests.get("https://example.test/health", timeout=5)
    return data, api_key, text, response.status_code
