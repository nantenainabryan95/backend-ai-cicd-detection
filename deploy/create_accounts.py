"""Exécuter via `docker compose exec -T api python -` et rediriger vers un fichier privé.

N'altère pas les mots de passe des comptes déjà existants.
"""
import json
import secrets
from app import models
from app.auth import hash_password
from app.database import SessionLocal

credentials = {}
with SessionLocal() as db:
    for username, role in (
        ("luckynfinite", models.UserRole.ADMIN),
        ("nantenainabryan95", models.UserRole.TECH_LEAD),
        ("jenkins", models.UserRole.DEVELOPER),
    ):
        if db.query(models.User).filter_by(username=username).first():
            continue
        password = secrets.token_urlsafe(24)
        db.add(models.User(username=username, email=f"{username}@vulnscan.local",
                           password_hash=hash_password(password), role=role))
        credentials[username] = password
    db.commit()
print(json.dumps(credentials, indent=2))
