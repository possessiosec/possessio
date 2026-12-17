FROM python:3.13-alpine@sha256:8451adc2cf05f2fb0c76ef80e3a9f9b6866b1d20137f6d39e9dc955c41cb7f56
RUN pip install --no-cache-dir flask==3.* gunicorn==23.*
COPY app.py /app/app.py
WORKDIR /app
CMD ["gunicorn", "-w", "3", "-b", "0.0.0.0:8080", "--limit-request-line", "0", "--limit-request-field_size", "0", "--keep-alive", "60", "app:app"]
