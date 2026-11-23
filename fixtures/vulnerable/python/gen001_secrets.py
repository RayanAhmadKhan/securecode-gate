"""GEN001 positives (Python): hardcoded secrets.

Test fixture only - never executed or imported. The values are random strings made up for
this fixture; they are not real credentials. `# expect: <RULE>` marks each line the engine
must report.
"""

API_KEY = "q8Z3vR7wK2pX9mL4tN6yB1cD"  # expect: GEN001
db_password = "Tr0ub4dor-Xk9!pQ2zWm5"  # expect: GEN001


class Settings:
    secret_token: str = "hV5nJ8sW2eR6tY9uI3oP7aS1"  # expect: GEN001


def connect(client):
    return client.login(user="svc", password="zN4mX7cV1bL9kJ3hG6fD")  # expect: GEN001


CONFIG = {"stripe_secret": "Lm9Qw2Er5Ty8Ui1Op4As7Df"}  # expect: GEN001
