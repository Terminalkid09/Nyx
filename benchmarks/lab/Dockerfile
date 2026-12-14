FROM python:3.12-slim

WORKDIR /app
RUN mkdir -p /app/files && printf 'nyx lab file\n' > /app/files/readme.txt
COPY target.py /app/target.py

EXPOSE 8099
HEALTHCHECK --interval=2s --timeout=2s --retries=20 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8099/health', timeout=1)"

CMD ["python", "/app/target.py"]
