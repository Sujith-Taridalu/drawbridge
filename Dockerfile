# syntax=docker/dockerfile:1
#
# drawbridge-api container image. Base images are pinned by digest: a tag
# such as golang:1.27 moves, and an image built twice from the same commit
# should be built from the same parts. Dependabot proposes digest updates.

# --- build stage -----------------------------------------------------------
FROM golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src

# Dependencies first, so a source change does not invalidate this layer.
# go mod verify checks the downloads against go.sum.
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY cmd ./cmd
COPY internal ./internal
# CGO_ENABLED=0 gives a static binary that needs no libc in the final image.
# -trimpath keeps the build machine's paths out of the binary.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/drawbridge-api ./cmd/drawbridge-api && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/drawbridge-webhook ./cmd/drawbridge-webhook && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/drawbridge-inventory ./cmd/drawbridge-inventory

# --- final stage -----------------------------------------------------------
# distroless/static: CA certificates, tzdata and /etc/passwd, nothing else.
# No shell and no package manager, so a compromised process has no tools.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

LABEL org.opencontainers.image.source="https://github.com/Sujith-Taridalu/drawbridge" \
      org.opencontainers.image.description="Drawbridge findings API, deploy gate webhook and inventory reporter" \
      org.opencontainers.image.licenses="NOASSERTION"

# The binaries ship in one image: one build, one scan, one signature. The
# image runs the API; the webhook's and the inventory reporter's
# Deployments name /drawbridge-webhook and /drawbridge-inventory.
COPY --from=build /out/drawbridge-api /drawbridge-api
COPY --from=build /out/drawbridge-webhook /drawbridge-webhook
COPY --from=build /out/drawbridge-inventory /drawbridge-inventory

# The nonroot image already runs as 65532. Saying so numerically lets
# Kubernetes' runAsNonRoot check it without reading /etc/passwd.
USER 65532:65532

# The server still listens on 127.0.0.1 unless DRAWBRIDGE_ADDR says
# otherwise: opening it up is the operator's decision, made at run time
# (for example -e DRAWBRIDGE_ADDR=0.0.0.0:8443). It speaks only mutual TLS,
# with the SVID the DRAWBRIDGE_SVID_* variables name; the healthcheck uses
# the same identity.
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/drawbridge-api", "healthcheck"]
ENTRYPOINT ["/drawbridge-api"]
