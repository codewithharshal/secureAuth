from pwdlib import PasswordHash

password_hash = PasswordHash.recommended()
# Used to keep login timing comparable when the email does not exist.
DUMMY_PASSWORD_HASH = password_hash.hash("secureauth-invalid-password")

def hash_password(password:str) -> str:
    return password_hash.hash(password)

def verify_password(password:str, hashed_password:str) -> bool:
    return password_hash.verify(password, hashed_password)
