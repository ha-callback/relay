FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY relay.py .
USER nobody
ENV PORT=8080
EXPOSE 8080
CMD ["python", "relay.py"]
