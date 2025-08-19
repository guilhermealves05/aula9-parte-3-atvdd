import base64
import logging
from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import (Flask, Response, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)

from config import Config
from helper import (add_user, delete_user_by_id, find_user_by_id,
                    find_user_by_username, load_users, verify_user)

# --- Configuração da Aplicação ---
app = Flask(__name__, template_folder='../templates', static_folder='../static')
app.config.from_object(Config)

# Configura o sistema de logging
logging.basicConfig(
    level=app.config['LOG_LEVEL'],
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# --- Decoradores de Autenticação e Autorização ---

def get_user_from_auth_methods():
    """Tenta obter o usuário autenticado via Sessão, JWT ou Basic Auth."""
    # 1. Tenta via Sessão
    if 'user_id' in session:
        user = find_user_by_id(session['user_id'])
        if user:
            logger.debug(f"Acesso via SESSÃO validado para o usuário: {user['username']}")
            return user

    # 2. Tenta via JWT
    auth_header = request.headers.get('Authorization')
    if auth_header and auth_header.startswith('Bearer '):
        token = auth_header.split(" ")[1]
        try:
            payload = jwt.decode(token, app.config['JWT_SECRET'], algorithms=["HS256"])
            user = find_user_by_id(payload['sub'])
            if user:
                logger.debug(f"Acesso via JWT validado para o usuário: {user['username']}. Payload: {payload}")
                return user
        except jwt.ExpiredSignatureError:
            logger.warning("Tentativa de acesso com JWT expirado.")
        except jwt.InvalidTokenError:
            logger.warning("Tentativa de acesso com JWT inválido.")

    # 3. Tenta via Basic Auth
    if request.authorization:
        username = request.authorization.username
        password = request.authorization.password
        user = verify_user(username, password)
        if user:
            logger.debug(f"Acesso via BASIC AUTH validado para o usuário: {username}")
            return user

    return None

def login_required(f):
    """Decorador que exige autenticação (qualquer método)."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = get_user_from_auth_methods()
        if user is None:
            logger.warning(f"Acesso não autorizado à rota protegida: {request.path}")
            return jsonify({"error": "Autenticação necessária"}), 401
        g.user = user  # Disponibiliza o usuário no contexto da requisição
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    """Decorador que exige que o usuário tenha a role 'admin'."""
    @wraps(f)
    @login_required
    def decorated_function(*args, **kwargs):
        if g.user.get('role') != 'admin':
            logger.warning(f"Usuário '{g.user['username']}' tentou acessar rota de admin: {request.path}")
            return jsonify({"error": "Acesso negado: permissão de administrador necessária"}), 403
        return f(*args, **kwargs)
    return decorated_function

# --- Rotas da Aplicação ---

@app.route('/')
def index():
    """Página inicial com links para login e dashboard."""
    return render_template('index.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Página de login que autentica e gera sessão e token JWT."""
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        ip_address = request.remote_addr
        
        # Log da tentativa de login
        logger.debug(f"Tentativa de login para usuário: '{username}' do IP: {ip_address} (senha mascarada)")

        user = verify_user(username, password)

        if user:
            # SESSÃO: Armazena o ID do usuário na sessão
            session['user_id'] = user['id']

            # JWT: Gera o token
            payload = {
                'sub': user['id'],
                'username': user['username'],
                'role': user['role'],
                'exp': datetime.now(timezone.utc) + timedelta(minutes=app.config['JWT_EXPIRES_MIN'])
            }
            token = jwt.encode(payload, app.config['JWT_SECRET'], algorithm="HS256")
            
            logger.info(f"Login BEM-SUCEDIDO para usuário: '{username}'")
            logger.debug(f"JWT emitido para '{username}'. Payload: {payload}")
            
            flash('Login bem-sucedido!', 'success')
            
            # Retorna o token no corpo da resposta para APIs e redireciona para o dashboard
            # Em uma aplicação real, você escolheria um ou outro.
            response_data = {
                "message": "Login bem-sucedido",
                "jwt_token": token
            }
            # Para fins didáticos, vamos redirecionar e o token pode ser pego pelo cliente se for uma SPA
            return redirect(url_for('dashboard'))
        else:
            logger.warning(f"Login FALHOU para usuário: '{username}'. Motivo: Credenciais inválidas.")
            flash('Usuário ou senha inválidos.', 'danger')
            return render_template('login.html'), 401
    
    return render_template('login.html')

@app.route('/dashboard')
@login_required
def dashboard():
    """Página protegida que exibe informações do usuário."""
    # g.user é definido pelo decorador @login_required
    return render_template('dashboard.html', user=g.user)

@app.route('/logout')
def logout():
    """Encerra a sessão do usuário."""
    if 'user_id' in session:
        user = find_user_by_id(session.get('user_id'))
        logger.info(f"Logout realizado para o usuário: {user['username'] if user else 'desconhecido'}")
        session.clear()
    flash('Você foi desconectado.', 'info')
    return redirect(url_for('index'))

# --- Rotas de Gerenciamento de Usuários (API) ---

@app.route('/users', methods=['GET'])
@admin_required
def get_users():
    """(Admin) Lista todos os usuários."""
    users = load_users()
    # Remove o campo de senha por segurança antes de retornar
    for user in users:
        del user['password']
    return jsonify(users)

@app.route('/users', methods=['POST'])
def create_user():
    """Cria um novo usuário."""
    data = request.json
    username = data.get('username')
    password = data.get('password')
    role = data.get('role', 'user') # Padrão é 'user' se não for fornecido

    if not username or not password:
        return jsonify({"error": "Username e password são obrigatórios"}), 400

    new_user, message = add_user(username, password, role)

    if not new_user:
        return jsonify({"error": message}), 409 # 409 Conflict (usuário já existe)

    logger.info(f"Novo usuário '{username}' criado com role '{role}'.")
    
    # Remove a senha antes de retornar
    del new_user['password']
    return jsonify(new_user), 201

@app.route('/users/<int:user_id>', methods=['DELETE'])
@admin_required
def remove_user(user_id):
    """(Admin) Remove um usuário pelo ID."""
    success, message = delete_user_by_id(user_id)
    if success:
        logger.info(f"Usuário com ID {user_id} foi removido pelo admin '{g.user['username']}'.")
        return jsonify({"message": message}), 200
    else:
        # Se o erro for "Não encontrado", retorna 404. Outros erros, 400.
        status_code = 404 if "encontrado" in message else 400
        return jsonify({"error": message}), status_code

if __name__ == '__main__':
    app.run()