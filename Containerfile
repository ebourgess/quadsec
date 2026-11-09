FROM docker.io/library/golang:1.24 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w \
      -X github.com/ebourgess/quadsec/internal/cli.version=${VERSION} \
      -X github.com/ebourgess/quadsec/internal/cli.commit=${COMMIT} \
      -X github.com/ebourgess/quadsec/internal/cli.date=${DATE}" \
    -o /quadsec ./cmd/quadsec

FROM gcr.io/distroless/static:nonroot
COPY --from=build /quadsec /quadsec
ENTRYPOINT ["/quadsec"]
