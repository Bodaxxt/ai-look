import os
import pickle
import requests

API_KEY = "fixture-secret-value-12345"


def vulnerable(cursor):
    user_id = input("id: ")
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    command = input("command: ")
    os.system(command)
    expression = input("expression: ")
    eval(expression)
    payload = input("payload: ")
    pickle.loads(payload)
    filename = input("filename: ")
    open(filename)
    url = input("url: ")
    requests.get(url)
