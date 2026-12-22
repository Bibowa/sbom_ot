FROM node:22-alpine AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# English -> Italian model of services/translate.py: OPUS-MT en-it (Helsinki-NLP, CC-BY 4.0) made small (int8, ~90 MB)
FROM python:3.12-slim AS mt
ADD --checksum=sha256:71089b560928313b2177cfcdd8c9ffe7d4087621d02dd89c4dee1d20c4a8ae30 https://object.pouta.csc.fi/OPUS-MT-models/en-it/opus-2019-12-04.zip /mt.zip
RUN pip install --no-cache-dir "ctranslate2==4.9.*" \
 && python -m zipfile -e /mt.zip /src \
 && ct2-opus-mt-converter --model_dir /src --output_dir /model --quantization int8 \
 && cp /src/source.spm /src/target.spm /src/LICENSE /model/ && rm -r /src

FROM python:3.12-slim
WORKDIR /app
# pg_dump/pg_restore/psql 17 (same major as the server) for backup and restore
RUN apt-get update && apt-get install -y --no-install-recommends postgresql-common ca-certificates \
 && /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y \
 && apt-get install -y --no-install-recommends postgresql-client-17 \
 && rm -rf /var/lib/apt/lists/*
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/app ./app
COPY backend/alembic.ini ./
COPY backend/migrations ./migrations
COPY --from=ui /ui/dist ./static
COPY --from=mt /model ./model
ENV TRANSLATE_DIR=/app/model
ARG APP_VERSION=dev
ENV APP_VERSION=$APP_VERSION
LABEL org.opencontainers.image.source=https://github.com/Bibowa/sbom_ot
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
