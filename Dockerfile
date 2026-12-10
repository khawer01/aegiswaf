FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8080
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
# train the AI model inside the image (matches the installed scikit-learn version)
RUN python -m waf.ml.train

EXPOSE 8080
CMD gunicorn -w 1 --threads 16 --timeout 60 -b 0.0.0.0:${PORT} wsgi:app
