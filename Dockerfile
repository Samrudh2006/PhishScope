# PhishScope in a container: the CLI over a directory of reported mail.
#
#   docker build -t phishscope .
#   docker run --rm -v "$PWD/mail:/data:ro" phishscope scan message.eml
#   docker run --rm -v "$PWD/mail:/data:ro" -v "$PWD/out:/out" \
#     phishscope scan message.eml --report /out/report.md
#   docker run --rm -v "$PWD/mail:/data:ro" phishscope scan-dir /data
#
# Writing into a mounted directory needs it writable by uid 10001; run with
# `--user "$(id -u):$(id -g)"` or chown the mount on the host. The same trap caught
# BeaconHunter's first container run in CI.
#
# The fitted weights are inside the package (phishscope/weights.json), so the image
# scores exactly what the published package scores - there is no model file to mount
# and nothing to download at run time. `--dns` is the only thing that reaches the
# network, and it is off by default.
FROM python:3.12-slim

LABEL org.opencontainers.image.title="PhishScope" \
      org.opencontainers.image.description="Phishing triage: authentication, links, attachments, a scored verdict and the analyst paragraph" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/Samrudh2006/PhishScope"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY phishscope ./phishscope
RUN python -m pip install --no-cache-dir --no-input . \
 && useradd --uid 10001 --create-home --shell /usr/sbin/nologin analyst \
 && mkdir -p /data /out \
 && chown 10001 /data /out

WORKDIR /data
USER 10001
ENTRYPOINT ["phishscope"]
CMD ["demo"]
