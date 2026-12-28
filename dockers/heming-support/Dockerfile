# syntax=docker/dockerfile:1.7
# Build with ./build.sh to resolve the current stable Houmao release.
ARG PIXI_IMAGE=ghcr.io/prefix-dev/pixi:0.85.0@sha256:ca499ee4b996de4b22d1a6a269d2093a310f9bd0a1806cc73ba1086ebc097ff6
ARG FORGEJO_IMAGE=codeberg.org/forgejo/forgejo:15.0.12@sha256:9a95f97ccfdf374472c96d958f6e3788d54076e0349fdce7af56ba8541d066b2
ARG STALWART_IMAGE=ghcr.io/stalwartlabs/stalwart:v1.2.0@sha256:79ea09d25baad7e074d8df53db474571c5dc62621298e35e09e9cfd764333ed8
ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

FROM ${PIXI_IMAGE} AS tools
FROM ${FORGEJO_IMAGE} AS git
FROM ${STALWART_IMAGE} AS mail
FROM ${DEBIAN_IMAGE}
RUN export DEBIAN_FRONTEND=noninteractive && \
    mkdir -p /etc/postgresql-common && echo 'create_main_cluster = false' >/etc/postgresql-common/createcluster.conf && \
    apt-get update && apt-get install -y --no-install-recommends \
        postgresql-17 python3 openssl nginx libnginx-mod-stream git ca-certificates curl xz-utils libstdc++6 && \
    rm -rf /var/lib/apt/lists/* && \
    for name in forgejo cccc stalwart observer; do \
        useradd --system -M -d "/var/lib/heming/$name" -s /usr/sbin/nologin "$name"; \
    done
RUN set -eu; cd /tmp; \
    for archive in noarch x86_64; do \
        curl --retry 4 -fsSLO "https://github.com/just-containers/s6-overlay/releases/download/v3.2.1.0/s6-overlay-$archive.tar.xz"; \
    done; \
    echo '42e038a9a00fc0fef70bf0bc42f625a9c14f8ecdfe77d4ad93281edf717e10c5  s6-overlay-noarch.tar.xz' | sha256sum -c -; \
    echo '8bcbc2cada58426f976b159dcc4e06cbb1454d5f39252b3bb0c778ccf71c9435  s6-overlay-x86_64.tar.xz' | sha256sum -c -; \
    tar -C / -Jxf s6-overlay-noarch.tar.xz; tar -C / -Jxf s6-overlay-x86_64.tar.xz; \
    curl --retry 4 -fsSLO https://github.com/astral-sh/uv/releases/download/0.10.12/uv-x86_64-unknown-linux-gnu.tar.gz; \
    echo 'ec72570c9d1f33021aa80b176d7baba390de2cfeb1abcbefca346d563bf17484  uv-x86_64-unknown-linux-gnu.tar.gz' | sha256sum -c -; \
    tar -C /usr/local/bin -zxf uv-x86_64-unknown-linux-gnu.tar.gz --strip-components=1; \
    rm s6-overlay-*.tar.xz uv-x86_64-unknown-linux-gnu.tar.gz
COPY --from=git /app/gitea/gitea /usr/local/bin/forgejo
COPY --from=mail /usr/local/bin/stalwart /usr/local/bin/
COPY --from=tools /usr/local/bin/pixi /usr/local/bin/
ENV S6_READ_ONLY_ROOT=1 S6_SERVICES_GRACETIME=30000 S6_KILL_GRACETIME=5000 \
    PATH="/usr/lib/postgresql/17/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/opt/heming/admin-env/.pixi/envs/default/bin" \
    UV_TOOL_DIR=/opt/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin UV_PYTHON_INSTALL_DIR=/opt/uv-python \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /opt/heming
COPY cccc.json stock.py ./
ARG CCCC_ARCHIVE_URL
RUN python3 -I stock.py
COPY houmao_tool.py ./
ARG HOUMAO_VERSION
RUN test -n "$HOUMAO_VERSION" && \
    uv tool install --python 3.12 --upgrade houmao && \
    chmod -R a+rX /opt/uv-tools /opt/uv-python && \
    runuser -u cccc -- env HOME=/tmp python3 -I /opt/heming/houmao_tool.py verify "$HOUMAO_VERSION" >/opt/heming/houmao.json
COPY inventory.py bootstrap.py ./
RUN python3 -I inventory.py >inventory.json && cat inventory.json
ENTRYPOINT ["/init"]
CMD ["python3", "-I", "/opt/heming/bootstrap.py"]
