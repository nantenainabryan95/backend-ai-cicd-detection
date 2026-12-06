# VulnScan project guidance

- Application source is currently on `master`; `main` contains only the initial README. Base deployment work on `master` until the maintainers decide otherwise.
- Backend: FastAPI and PostgreSQL in `app/`; frontend: React, TypeScript and Vite in `frontend/`.
- Keep deployment isolated from other services on the host. Bind application ports to loopback behind the existing Nginx proxy.
- Never commit credentials, production environment files, database contents or private keys.
- Run backend tests with `python -m pytest`; validate frontend with `npm ci`, `npm run lint` and `npm run build`.
- Validate Compose configuration and deployment scripts when changing operations files. Prove authenticated API access and the security gate before claiming deployment works.
- No versioning or release artifact convention is established. Classify changes in the handoff; do not invent version bumps.
- Keep one implementation writer. Read-only specialists may audit independent areas.
- Commit and push require explicit user approval. Preserve the owner's authorship and use a reviewable branch for collaboration.
