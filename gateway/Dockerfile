FROM python:3.12-alpine
WORKDIR /app
COPY app.py login.html /app/
ENV UI_DIR=/ui
USER nobody
CMD ["python", "-u", "app.py"]