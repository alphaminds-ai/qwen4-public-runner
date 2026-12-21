# Qwen all-in-one frontend container: backend proxy + profile (soul/memory/
# agents/skill/task/curriculum) + contract checker + priority queue + PentAGI
# internal bridge route. The model (llama.cpp GPU) and PentAGI itself stay
# separate containers: graphics device and Docker-socket safety boundaries.
FROM python:3.12-slim
RUN useradd -u 10001 -m qwen && mkdir -p /app/profile /data && chown -R qwen:qwen /app /data
COPY backend/app.py /app/app.py
COPY checker/check.py /app/check.py
COPY policy.json /app/policy.json
COPY ADMIN-PLAN.md /app/ADMIN-PLAN.md
COPY admin/ /app/admin/
COPY fixtures/profile/ /app/profile/
USER 10001
ENV QWEN_PROFILE_DIR=/app/profile HISTORY_DB=/data/history.db QWEN_TOKEN_AUTH_ENABLED=false
EXPOSE 8081
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python3 -c "import urllib.request,json;print(json.load(urllib.request.urlopen('http://127.0.0.1:8081/internet/health',timeout=4))['ok'])"
CMD ["python3","/app/app.py"]
