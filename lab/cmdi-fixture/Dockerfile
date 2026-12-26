# Disposable CMDi verification fixture (Phase 20). Pinned base; non-root.
FROM python:3.12-alpine
WORKDIR /app
COPY app.py /app/app.py
RUN adduser -D -u 10001 fixture
USER 10001
EXPOSE 8000
CMD ["python3", "/app/app.py"]
