FROM python:3.12-slim

# iproute2: tc/netem and ip for network emulation; ethtool: offload control
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 ethtool \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt constraints.txt ./
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt

CMD ["python", "--version"]
