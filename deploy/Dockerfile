# Build from the repository root:
#   docker build -f deploy/Dockerfile --build-arg VERSION="$(git rev-parse HEAD)" -t scopexd .
ARG GO_IMAGE=golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/scopexd ./cmd/scopexd
COPY internal ./internal
COPY web ./web
# The sources come without Git data, so the commit has to be passed in.
ARG VERSION=unknown
RUN CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -trimpath -ldflags="-s -w -X github.com/magrathean-uk/scopex/internal/version.linked=$VERSION" \
    -o /scopexd ./cmd/scopexd
RUN mkdir -p /state/data && chmod 0700 /state/data

FROM scratch
ARG VERSION=unknown
LABEL org.opencontainers.image.source="https://github.com/magrathean-uk/scopex" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.revision="$VERSION"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY LICENSE NOTICE THIRD_PARTY_LICENSES /licenses/
# A new named volume takes its owner from this folder.
COPY --from=build --chown=65532:65532 /state/ /
COPY --from=build /scopexd /scopexd
USER 65532:65532
ENV SCOPEXD_LISTEN=:8080 SCOPEXD_DATABASE=/data/scopexd.sqlite
EXPOSE 8080
ENTRYPOINT ["/scopexd"]
