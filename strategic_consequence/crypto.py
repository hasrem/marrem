from cryptography.fernet import Fernet
import hashlib, base64, os

def make_key(password: str) -> bytes:
    h = hashlib.sha256(password.encode()).digest()
    return base64.urlsafe_b64encode(h)

class EvidenceCrypto:
    def __init__(self, password: str):
        self.f = Fernet(make_key(password))

    def encrypt(self, text: str) -> str:
        return self.f.encrypt(text.encode()).decode()

    def decrypt(self, token: str) -> str:
        return self.f.decrypt(token.encode()).decode()
