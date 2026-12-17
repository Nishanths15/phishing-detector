FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# Trains on any CSV in data/ (or the synthetic demo set) so the image ships with a model
RUN python train_model.py
EXPOSE 5000
CMD gunicorn --bind 0.0.0.0:${PORT:-5000} --workers 2 app:app
