FROM python:3.12-slim
WORKDIR /app
COPY warden warden
COPY pyproject.toml README.md LICENSE SECURITY.md ./
ENV WARDEN_DB=/data/warden.db WARDEN_HOST=0.0.0.0 WARDEN_PORT=8080 PYTHONPATH=/app
EXPOSE 8080
VOLUME ["/data"]
CMD ["python", "-m", "warden.app"]
