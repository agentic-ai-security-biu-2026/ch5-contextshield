# Garak (NVIDIA's LLM vulnerability scanner), pinned, CPU-only torch so the image stays small.
FROM python:3.12-slim
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu \
 && pip install --no-cache-dir garak==0.18.0
WORKDIR /work
ENTRYPOINT ["python", "-m", "garak"]
