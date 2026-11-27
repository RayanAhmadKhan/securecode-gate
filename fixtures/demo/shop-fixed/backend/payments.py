"""Payment provider client, fixed (demo fixture, never run or imported)."""
import os

import requests

PAYMENT_API_KEY = os.environ["PAYMENT_API_KEY"]
PAYMENT_URL = "https://payments.example/v1/charges"


def charge(order_id, amount_cents):
    return requests.post(
        PAYMENT_URL,
        json={"order": order_id, "amount": amount_cents},
        headers={"Authorization": "Bearer " + PAYMENT_API_KEY},
        timeout=10,
    )
