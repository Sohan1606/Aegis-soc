#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
if [ ! -d .venv ]; then python3 -m venv .venv; fi
. .venv/bin/activate
python -m pip install --upgrade pip
pip install -r backend/requirements.txt
if [ ! -f .env ]; then cp .env.example .env; fi
python -m backend.database.seed_data
python - <<'PY'
from backend.models.threat_classifier import ThreatClassifier
from backend.database.db import SessionLocal
from backend.database.models_db import Alert
from pathlib import Path
out=Path('data/trained_models/threat_classifier.joblib'); out.parent.mkdir(parents=True,exist_ok=True)
db=SessionLocal()
try:
 rows=db.query(Alert).all()
 texts=[f'{a.event_type} {a.raw_message}' for a in rows]
 labels=[a.event_type for a in rows]
finally: db.close()
model=ThreatClassifier(); print('Seed-data classifier training:', 'saved' if model.train(texts,labels,str(out)) else 'sklearn unavailable; rules fallback active')
PY
exec .venv/bin/uvicorn backend.app:app --host 0.0.0.0 --port "${PORT:-8000}"
