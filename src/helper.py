import json
from werkzeug.security import generate_password_hash, check_password_hash
from config import Config

def load_users():
    """Lê e retorna a lista de usuários do arquivo JSON."""
    try:
        with open(Config.USERS_FILE_PATH, 'r', encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        # Retorna lista vazia se o arquivo não existir ou estiver mal formatado
        return []

def save_users(users):
    """Salva a lista de usuários no arquivo JSON."""
    with open(Config.USERS_FILE_PATH, 'w', encoding="utf-8") as f:
        json.dump(users, f, indent=2, ensure_ascii=False)

def find_user_by_username(username):
    """Busca um usuário pelo nome de usuário."""
    users = load_users()
    for user in users:
        if user['username'] == username:
            return user
    return None

def find_user_by_id(user_id):
    """Busca um usuário pelo ID."""
    users = load_users()
    for user in users:
        if user['id'] == user_id:
            return user
    return None

def add_user(username, password, role="user"):
    """Adiciona um novo usuário, com senha hasheada."""
    users = load_users()

    # Verifica se o usuário já existe
    if find_user_by_username(username):
        return None, "Usuário já existe."

    # Gera o hash da senha
    hashed_password = generate_password_hash(password)

    # Cria o novo usuário
    new_id = max([user['id'] for user in users] + [0]) + 1
    new_user = {
        "id": new_id,
        "username": username,
        "password": hashed_password,
        "role": role
    }

    users.append(new_user)
    save_users(users)
    return new_user, "Usuário criado com sucesso."

def delete_user_by_id(user_id):
    """Remove um usuário pelo ID."""
    users = load_users()
    user_to_delete = find_user_by_id(user_id)
    
    if not user_to_delete:
        return False, "Usuário não encontrado."
        
    # Não permite deletar o admin principal
    if user_to_delete['username'] == 'admin':
        return False, "Não é possível deletar o usuário admin principal."

    users_updated = [user for user in users if user['id'] != user_id]
    
    if len(users) == len(users_updated):
        return False, "Usuário não encontrado."

    save_users(users_updated)
    return True, "Usuário removido com sucesso."

def verify_user(username, password):
    """Verifica as credenciais do usuário comparando o hash da senha."""
    user = find_user_by_username(username)
    if user and check_password_hash(user['password'], password):
        return user
    return None