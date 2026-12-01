# Sandbox for the compatibility matrix: third-party MCP servers run only in here, never on the host.
# Build: docker build -t firebreak-compat tests/compat
FROM node:20-bookworm@sha256:8f693eaa7e0a8e71560c9a82b55fd54c2ae920a2ba5d2cde28bac7d1c01c9ba5
COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /uvx /usr/local/bin/
# Firebreak runs on Node 20 (its floor); the reference servers declare engines.node >=24 and get their own.
COPY --from=node:24-bookworm@sha256:cc20f01f0ea153efb1ec65804424f45637920784bba93874171d228c386fcb5f /usr/local/bin/node /opt/node24/bin/node
ENV SERVER_NODE=/opt/node24/bin/node
RUN git config --system user.email compat@firebreak.test && git config --system user.name compat \
  && git config --system init.defaultBranch main
# A managed Python baked into the image, so the PyPI servers start without network (bookworm ships 3.11.2).
ENV UV_PYTHON_INSTALL_DIR=/opt/uv-python UV_PYTHON_PREFERENCE=only-managed UV_CACHE_DIR=/opt/uv-cache
RUN uv python install 3.12
WORKDIR /work
