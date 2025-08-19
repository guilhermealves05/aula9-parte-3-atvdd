# generate_hash.py
from werkzeug.security import generate_password_hash

# Pede ao usuário para digitar uma senha
password = input("Digite a senha que você quer transformar em hash: ")

# Gera o hash
hashed_password = generate_password_hash(password)

# Imprime o resultado
print("\nSeu hash é:")
print(hashed_password)
print("\nCopie a linha acima (começando com 'pbkdf2:sha256:...') e cole no seu arquivo users.json.")