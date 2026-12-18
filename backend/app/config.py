import os

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./shieldguard.db")
API_AUTH_TOKEN = os.getenv("SHIELDGUARD_API_TOKEN", "")
SAVED_MODELS_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "machine-learning", "saved_models")
)
