FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --no-create-home app
USER app
EXPOSE 8000
CMD ["uvicorn", "promptguard.api:app", "--host", "0.0.0.0", "--port", "8000"]
