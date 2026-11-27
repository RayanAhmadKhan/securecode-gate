"""Payment provider client (demo fixture: deliberately vulnerable, never run or imported).

The key below is made up for the demo; it is not a real credential.
"""
import requests

PAYMENT_API_KEY = "pk9Fw2Lx7Qm4Rt8Vz1Nc6Hb3"
PAYMENT_URL = "https://payments.example/v1/charges"


def charge(order_id, amount_cents):
    return requests.post(
        PAYMENT_URL,
        json={"order": order_id, "amount": amount_cents},
        headers={"Authorization": "Bearer " + PAYMENT_API_KEY},
        verify=False,
    )
