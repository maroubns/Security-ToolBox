# Security Toolbox Pro

Plateforme web professionnelle de cybersécurité construite avec **Python 3.12 + FastAPI + React + TypeScript + Vite**.

## Fonctionnalités
- Dashboard SaaS responsive dark mode
- Générateur et analyseur de mots de passe
- Hash texte/fichier avec avertissements MD5/SHA1
- Base64 strict avec erreurs explicites
- Scanner de ports limité, timeout configurable, export CSV/JSON côté API
- Validation IPv4/IPv6 et CIDR sans chargement complet mémoire
- Manifestes d'intégrité portables à chemins relatifs
- Tests backend et structure frontend testable
- Docker Compose et GitHub Actions

## Lancement rapide Docker
```bash
docker compose up --build
```
Frontend: http://localhost:8080  
API: http://localhost:8000/docs

## Lancement développement
```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt pytest httpx ruff black mypy pydantic-settings
PYTHONPATH=. uvicorn app.main:app --reload
```

```bash
cd frontend
npm install
npm run dev
```

## Qualité
```bash
cd backend
black . && ruff check . && mypy app && PYTHONPATH=. pytest --cov=app --cov-report=term-missing
cd ../frontend
npm run build
```

## Notes sécurité
MD5 et SHA1 sont affichés avec avertissement: ils sont conservés pour vérification d'intégrité héritée, pas pour la sécurité moderne.
