FROM python:3.11.9-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends git gh ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r -g 1000 sentinel && useradd -m -r -u 1000 -g sentinel sentinel

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY sentinel_audit ./sentinel_audit
COPY pyproject.toml README.md ./

RUN pip install --no-cache-dir --no-deps -e . \
    && mkdir -p /app /workspace /home/sentinel/.cache/sentinel_github_cache \
    && chown -R sentinel:sentinel /app /workspace /home/sentinel

USER 1000

ENTRYPOINT ["python3", "-m", "sentinel_audit"]
CMD ["--help"]
