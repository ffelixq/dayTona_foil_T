# SafeRun web server. The server never runs submitted code itself: every check runs
# in a Daytona sandbox. Keep SAFERUN_LOCAL_DEMOS unset in any hosted deployment.
FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY saferun ./saferun
COPY web ./web
COPY demo ./demo
COPY replays ./replays
COPY extension ./extension
COPY claude-plugin/scripts ./claude-plugin/scripts
ENV PYTHONUNBUFFERED=1 SAFERUN_LIVE=true SAFERUN_MAX_RUNNING=2 SAFERUN_PER_IP_PER_HOUR=4 SAFERUN_PER_DAY=25 SAFERUN_LOCAL_DEMOS=false
EXPOSE 8000
USER nobody
CMD ["sh", "-c", "uvicorn saferun.app:app --host 0.0.0.0 --port ${PORT:-8000} --timeout-graceful-shutdown 10"]
