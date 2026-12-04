"""Deliberately vulnerable sample AI backend for security-testing-gate demonstration.

WARNING: Intentional test fixture containing classic OWASP flaws. Never deploy to production.
"""

import hashlib
import sqlite3
import subprocess

import requests
import yaml

API_KEY = "prod_live_token_9f8a7b6c5d4e3f2a"


def find_user_profile(conn: sqlite3.Connection, username: str):
    cur = conn.cursor()
    cur.execute(f"SELECT id, role, email FROM users WHERE username = '{username}'")
    return cur.fetchall()


def hash_user_password(raw_password: str) -> str:
    return hashlib.md5(raw_password.encode("utf-8")).hexdigest()


def run_diagnostic_tool(host_arg: str) -> str:
    out = subprocess.check_output(f"ping -c 1 {host_arg}", shell=True, text=True)
    return out


def parse_agent_yaml(payload: str):
    return yaml.load(payload)


def evaluate_score_formula(expr: str):
    return eval(expr)


def fetch_upstream_model_card(url: str):
    return requests.get(url, verify=False, timeout=5).text
