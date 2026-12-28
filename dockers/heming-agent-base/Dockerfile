# syntax=docker/dockerfile:1.7
# Base CPU agent runtime image for Heming fleets.
# Layer domain or hardware extensions (such as GPU/CUDA runtimes or task evaluators)
# in downstream images with `FROM heming-agent-base`.
ARG PIXI_IMAGE=ghcr.io/prefix-dev/pixi:0.85.0@sha256:ca499ee4b996de4b22d1a6a269d2093a310f9bd0a1806cc73ba1086ebc097ff6
ARG UV_IMAGE=ghcr.io/astral-sh/uv:latest
ARG BASE_IMAGE=ubuntu:24.04
ARG NODE_VERSION=26.13.1
FROM ${PIXI_IMAGE} AS pixi-bin
FROM ${UV_IMAGE} AS uv-bin

FROM ${BASE_IMAGE} AS base
ARG NODE_VERSION
ENV DEBIAN_FRONTEND=noninteractive \
    UV_PYTHON_INSTALL_DIR=/opt/uv-python \
    UV_PYTHON_PREFERENCE=only-managed \
    UV_TOOL_DIR=/opt/uv-tools \
    UV_TOOL_BIN_DIR=/usr/local/bin \
    UV_LINK_MODE=copy \
    NODE_PATH=/opt/node-tools/lib/node_modules/@deepseek-ai/dsh/node_modules \
    PATH="/opt/node-tools/bin:/opt/node/bin:/usr/local/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        libatomic1 \
        openssh-client \
        python3 \
        python-is-python3 \
        socat \
        util-linux \
        tmux \
        xz-utils \
    && rm -rf /var/lib/apt/lists/*

COPY --from=pixi-bin /usr/local/bin/pixi /usr/local/bin/pixi
COPY --from=uv-bin /uv /uvx /usr/local/bin/

RUN arch="$(dpkg --print-architecture)" \
    && case "${arch}" in \
        amd64) node_arch="x64" ;; \
        arm64) node_arch="arm64" ;; \
        *) echo "Unsupported architecture: ${arch}" >&2; exit 1 ;; \
    esac \
    && mkdir -p /opt/node /opt/node-tools \
    && curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${node_arch}.tar.xz" \
        | tar -xJ --strip-components=1 -C /opt/node \
    && npm install --global --prefix /opt/node-tools \
        @deepseek-ai/dsh@0.2.2-rc.3 \
        @openai/codex@0.172.0 \
    && chmod -R a+rX /opt/node /opt/node-tools

COPY --chmod=0644 inventory.py /opt/heming/
RUN --mount=from=release,source=/,target=/opt/release,ro \
    python3 -I /opt/heming/inventory.py release /opt/release >/opt/heming/wheels.json \
    && uv python install 3.12 \
    && uv tool install --python 3.12 --no-index --find-links /opt/release heming-run-mgr \
    && uv tool install --python 3.12 --no-index --find-links /opt/release heming-fleet-mgr

COPY --from=verification /houmao_tool.py /opt/heming/
ARG HOUMAO_VERSION
RUN test -n "$HOUMAO_VERSION" && uv tool install --python 3.12 --upgrade houmao \
    && chmod -R a+rX "${UV_PYTHON_INSTALL_DIR}" "${UV_TOOL_DIR}" \
    && uv --version \
    && pixi --version \
    && houmao-mgr --version \
    && dsh --version | grep -qE '[0-9]+\.[0-9]+' \
    && heming-fleet-mgr --help >/dev/null \
    && heming-run-mgr --help >/dev/null

RUN chmod 0755 /opt/heming \
    && ln -s /opt/node/bin/node /usr/local/bin/node \
    && ln -s /opt/node-tools/bin/codex /usr/local/bin/codex \
    && ln -s /opt/node-tools/bin/dsh /usr/local/bin/dsh

WORKDIR /
RUN groupadd --gid 20002 heming-worker && groupadd --gid 20001 heming-service \
    && useradd --uid 20002 --gid 20002 --create-home --shell /bin/bash heming-worker \
    && useradd --uid 20001 --gid 20001 --groups heming-worker --create-home --shell /usr/sbin/nologin heming-service \
    && chmod 700 /home/heming-worker /home/heming-service \
    && install -d -m 0700 -o 20001 -g 20001 /run/heming \
    && install -d -m 0750 -o 20001 -g 20002 /run/worker \
    && install -d -m 0755 /opt/heming/config \
    && setpriv --reuid=20002 --regid=20002 --clear-groups env HOME=/home/heming-worker python3 -I /opt/heming/houmao_tool.py verify "$HOUMAO_VERSION" >/opt/heming/houmao.json \
    && python3 -I /opt/heming/inventory.py accounts >/opt/heming/accounts.json \
    && /opt/uv-tools/heming-run-mgr/bin/python -I /opt/heming/inventory.py inventory >/opt/heming/inventory.json \
    && setpriv --reuid=20001 --regid=20001 --init-groups /opt/uv-tools/heming-run-mgr/bin/python -I /opt/heming/inventory.py service \
    && setpriv --reuid=20002 --regid=20002 --clear-groups python3 -I /opt/heming/inventory.py worker

ENTRYPOINT ["/opt/uv-tools/heming-run-mgr/bin/python", "-I", "-m", "heming_run_mgr.init", "--config", "/opt/heming/config/init.json"]
