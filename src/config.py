import os
from dotenv import load_dotenv

# Carrega as variáveis do arquivo .env para o ambiente
load_dotenv()

class Config:
    """Classe de configuração da aplicação."""
    # Chave secreta para sessões e outros fins de segurança
    SECRET_KEY = os.environ.get("SECRET_KEY", "default-secret-key-for-dev")

    # Configurações do JWT
    JWT_SECRET = os.environ.get("JWT_SECRET", "default-jwt-secret")
    JWT_EXPIRES_MIN = int(os.environ.get("JWT_EXPIRES_MIN", 15))

    # Nível de log (DEBUG, INFO, WARNING, ERROR)
    LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()

    # Caminho do arquivo de usuários
    USERS_FILE_PATH = os.path.join(os.path.dirname(__file__), "users.json")