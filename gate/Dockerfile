FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY gate.py oidc.py ./
RUN useradd --system --no-create-home --uid 10001 gate
USER gate
EXPOSE 8080 3128
CMD ["python", "/app/gate.py"]
