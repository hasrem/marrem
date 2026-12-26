FROM python:3.12-slim
WORKDIR /app
COPY waf.py stateful.py campaign.py replay.py api_guard.py anomaly.py proxy.py ./
RUN useradd -m shield && chown shield /app
USER shield
EXPOSE 8080
HEALTHCHECK CMD python3 -c "import socket; socket.create_connection(('127.0.0.1',8080),2)"
CMD ["python3", "proxy.py"]

ENV HOST=0.0.0.0
