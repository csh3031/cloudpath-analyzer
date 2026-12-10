FROM python:3.12-slim-trixie@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217 AS deps
COPY requirements-runtime.lock /build/
COPY wheels/ /build/wheels/
RUN python -m venv /opt/cloudpath-env \
    && /opt/cloudpath-env/bin/python -m pip install --no-index --find-links=/build/wheels --require-hashes -r /build/requirements-runtime.lock \
    && /opt/cloudpath-env/bin/python -m pip check \
    && /opt/cloudpath-env/bin/python -m pip uninstall -y pip

FROM python:3.12-slim-trixie@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN --mount=type=bind,source=security-debs,target=/packages,readonly \
    cd /packages \
    && sha256sum --strict -c SHA256SUMS \
    && dpkg -i ./*.deb \
    && test -z "$(dpkg --audit)" \
    && python -m pip uninstall -y pip \
    && rm -rf /usr/local/lib/python3.12/ensurepip/_bundled
COPY --from=deps /opt/cloudpath-env /opt/cloudpath-env
COPY app/ /app/
COPY runtime-source.json requirements-runtime.lock debian-security.lock.json /usr/share/cloudpath/
WORKDIR /app
USER 10001:10001
CMD ["/opt/cloudpath-env/bin/python", "scripts/serve_cloudpath.py", "--port", "8000"]
