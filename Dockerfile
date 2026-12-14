FROM python:3.11-slim

# Cấu hình chuẩn cho Hugging Face Spaces (chạy non-root UID 1000 trên cổng 7860) và Docker Cloud
RUN useradd -m -u 1000 lunauser
WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY --chown=lunauser:lunauser . /app

USER lunauser
ENV PYTHONUNBUFFERED=1
ENV PORT=7860
EXPOSE 7860

CMD ["python", "web_app.py", "--no-browser", "--host", "0.0.0.0"]
