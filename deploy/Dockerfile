ARG GO_IMAGE=golang:1.27
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/scopexd ./cmd/scopexd
COPY internal ./internal
COPY web ./web
RUN CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -trimpath -ldflags="-s -w" -o /scopexd ./cmd/scopexd

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /scopexd /scopexd
USER 65532:65532
ENV SCOPEXD_LISTEN=:8080 SCOPEXD_DATABASE=/data/scopexd.sqlite
EXPOSE 8080
ENTRYPOINT ["/scopexd"]
