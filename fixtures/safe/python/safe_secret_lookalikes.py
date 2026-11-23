"""Safe look-alikes for GEN001 - must produce ZERO findings. Never executed or imported."""
import os
from getpass import getpass

API_KEY = os.environ["API_KEY"]  # loaded at runtime, not hardcoded
password = getpass()
token = "changeme-before-deploying"  # placeholder
SECRET = "<your-secret-goes-here>"  # placeholder
SECRET_KEY = "xxxxxxxxxxxxxxxxxxxxxxxx"  # placeholder
api_url = "https://api.example.com/v1/resources/items"  # URL without credentials
token_pattern = r"[A-Za-z0-9]{32,64}"  # a regex, not a secret
password_hint = "Use at least twelve characters"  # a sentence
KEY_LENGTH = 32  # not a string
short_token = "abc123"  # too short
password_filler = "aaaaaaaabbbbbbbbcccc"  # low entropy
cache_key = "user-profile-settings"  # weak name and no digits
DEFAULTS = {"token_header": "Authorization"}  # too short for a secret
