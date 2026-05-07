FROM python:3.12-slim

LABEL org.opencontainers.image.title="WebScanner"
LABEL org.opencontainers.image.description="Web 安全漏洞扫描器 — 108 POC 模块，异步引擎"
LABEL org.opencontainers.image.source="https://github.com/light0921/webscanner"

WORKDIR /app

# Install system deps for lxml
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    libxml2 libxslt1.1 && \
    rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source code
COPY . .

# Default entry point
ENTRYPOINT ["python", "scanner.py"]
CMD ["--help"]
