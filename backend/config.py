"""Environment configuration. Secrets are never committed; production requires explicit values."""
import os
from pathlib import Path
try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parents[1] / ".env")
except ImportError:
    pass

ROOT = Path(__file__).resolve().parents[1]
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{ROOT / 'aegis.db'}")
API_KEY = os.getenv("AEGIS_API_KEY", "")
ENVIRONMENT = os.getenv("ENVIRONMENT", "development").lower()
CORS_ORIGINS = [x.strip() for x in os.getenv("CORS_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000").split(",") if x.strip()]
MAX_INGEST_BATCH = int(os.getenv("MAX_INGEST_BATCH", "500"))
DEDUP_SECONDS = int(os.getenv("DEDUP_SECONDS", "60"))
EXTERNAL_LOOKUP_TIMEOUT = float(os.getenv("EXTERNAL_LOOKUP_TIMEOUT", "4"))
SEED_ON_START = os.getenv("SEED_ON_START", "true").lower() == "true"
if ENVIRONMENT == "production" and (not API_KEY or len(API_KEY) < 32):
    raise RuntimeError("Production requires AEGIS_API_KEY with at least 32 characters")
