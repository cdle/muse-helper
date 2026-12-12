FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY docs/licenses ./docs/licenses
COPY THIRD_PARTY_NOTICES.md ./
RUN mkdir -p /out/licenses && \
    cp /usr/local/go/LICENSE /out/licenses/Go-LICENSE && \
    cp docs/licenses/* THIRD_PARTY_NOTICES.md /out/licenses/ && \
    go list -deps -f '{{if .Module}}{{if not .Module.Main}}{{.Module.Dir}}{{end}}{{end}}' ./cmd/muse-helper | sort -u > /out/modules.txt && \
    while IFS= read -r module; do \
      if [ -z "$module" ]; then continue; fi; \
      name=$(printf '%s' "${module#/go/pkg/mod/}" | tr '/' '_'); \
      found=0; \
      for license in "$module"/LICENSE* "$module"/COPYING* "$module"/NOTICE* "$module"/AUTHORS* "$module"/COPYRIGHT*; do \
        if [ -f "$license" ]; then cp "$license" "/out/licenses/$name-${license##*/}"; found=1; fi; \
      done; \
      test "$found" = 1 || exit 1; \
    done < /out/modules.txt
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /out/muse-helper ./cmd/muse-helper
FROM debian:bookworm-slim
RUN apt-get update && \
    apt-get install -y --no-install-recommends bash ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 65532 muse-helper && \
    useradd --uid 65532 --gid 65532 --no-create-home --home-dir /state --shell /bin/bash muse-helper
COPY --from=build /out/muse-helper /muse-helper
COPY --from=build /out/licenses /licenses
USER 65532:65532
VOLUME /state
EXPOSE 8787
ENTRYPOINT ["/muse-helper"]
CMD ["serve", "--listen", "127.0.0.1:8787", "--data-dir", "/state", "--no-open"]
