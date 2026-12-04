FROM python:3.12-slim
WORKDIR /app
RUN useradd -r -u 10001 soc
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY soc_lab soc_lab
COPY detections detections
USER soc
EXPOSE 8000
CMD ["python", "-m", "soc_lab", "--host", "0.0.0.0", "--port", "8000"]
