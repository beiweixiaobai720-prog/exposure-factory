FROM python:3.12-slim

# Standard library only: no runtime dependencies, no outbound network needed at run time.
# The dashboard is fully inline HTML/CSS/JS served by the service itself.
WORKDIR /app
COPY app/ /app/app/

RUN mkdir -p /data
ENV PORT=8080 \
    EXPOSURE_DB=/data/exposure.db \
    EXPOSURE_PLANNER=smart \
    PYTHONUNBUFFERED=1

VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8080')+'/health', timeout=2)"

CMD ["python", "-m", "app.server"]
