# syntax=docker/dockerfile:1.7
FROM ghcr.io/astral-sh/uv:latest AS tools
FROM python:3.12-slim
COPY --from=tools /uv /usr/local/bin/
COPY --chmod=0644 inventory.py /opt/heming/
ENV UV_TOOL_DIR=/opt/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin
RUN --mount=from=release,source=/,target=/opt/release,ro \
    package="$(python -I /opt/heming/inventory.py release /opt/release)" \
    && uv tool install --python /usr/local/bin/python --no-index --find-links /opt/release "$package" \
    && chmod 0755 /opt/heming && chmod -R a+rX /opt/uv-tools \
    && /opt/uv-tools/heming-task-report/bin/python -I /opt/heming/inventory.py installed /opt/release > /opt/heming/inventory.json
ENV PATH="/opt/uv-tools/heming-task-report/bin:${PATH}"
USER 20001:20001
ENTRYPOINT ["/usr/local/bin/heming-report-service"]
