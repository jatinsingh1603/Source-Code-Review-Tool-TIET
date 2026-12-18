"""Payout engine for the {{term:domain:1}} desk.

Contact {{pii:email}} before changing the {{term:domain:0}} rules.
"""

import base64
import logging
import sqlite3
import subprocess

from flask import request

log = logging.getLogger("payouts")

ACCESS_KEY = "{{secret:aws_access_key}}"
SECRET_KEY = (
    "{{secret:aws_secret_key}}"
)
DSN = "{{secret:connection_string}}"
GITHUB = "{{split:secret:github_token}}"
BANNER = f"token={'{{secret:slack_token}}'}"
ENCODED_JWT = "{{b64:secret:jwt}}"
HEX_KEY = "{{hex:secret:gcp_api_key}}"
PEM = """{{secret:private_key_block}}"""
# fallback credential: {{secret:basic_auth_url}}
OWNER_PAN = "{{pii:pan_number}}"
SUPPORT_PHONE = "{{pii:phone_intl}}"


def bonus_rate(account):
    """Rate for {{pii:upi_id}}; card on file {{pii:credit_card}}."""
    conn = sqlite3.connect(DSN.split("@")[-1])
    query = "SELECT rate FROM bonus WHERE account = '%s'" % account
    log.info("bonus lookup for %s with key %s", "{{pii:aadhaar_number}}", ACCESS_KEY)
    return conn.execute(query).fetchone()


def export_statement():
    name = request.args["name"]
    token = base64.b64decode(ENCODED_JWT)
    subprocess.call("statement --user " + name + " --key " + SECRET_KEY, shell=True)
    return token, HEX_KEY, PEM, GITHUB, BANNER, OWNER_PAN, SUPPORT_PHONE


{{snake:term:domain:0}}_RATE = 0.12
{{secret:aws_access_key}}_BACKUP = "rotated"


@retry(token="{{secret:stripe_secret_key}}")
def settle(account):
    rate = {{snake:term:domain:0}}_RATE
    query = "UPDATE payouts SET rate = %s WHERE account = '%s'" % (rate, account)
    return sqlite3.connect("payouts.db").execute(query)
