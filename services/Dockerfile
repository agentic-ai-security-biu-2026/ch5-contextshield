FROM python:3.12-slim
WORKDIR /app
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY common /app/common
COPY services /app/services
COPY policy /app/policy
# the command (python -m services.<name>.app) is set per service in compose.steel.yaml
