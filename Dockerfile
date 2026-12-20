FROM python:3.11-slim

# Avoid interactive prompts and keep Python output unbuffered
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install system dependencies required by python-nmap and Scapy
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    libpcap-dev \
    tcpdump \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies first for better layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source scripts
COPY scanner.py traffic_analyser.py ./

# Create a directory for exported reports
RUN mkdir -p /app/reports

ENTRYPOINT ["python3"]
CMD ["scanner.py", "--help"]