# The three gRPC adapters, and the control plane of the Compose files with its dev
# tools. Build from the repository root:
#   docker build -f examples/Dockerfile --target kubernetes -t ate-mesh-kubernetes-adapter .
FROM --platform=$BUILDPLATFORM golang:1.27-bookworm AS adapters
RUN apt-get update && apt-get install -y --no-install-recommends protobuf-compiler libprotobuf-dev \
    && rm -rf /var/lib/apt/lists/*
RUN go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12 \
    && go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY proto/mesh/v1/*.proto proto/mesh/v1/
COPY proto/substrate/ateapi/v1/*.proto proto/substrate/ateapi/v1/
RUN protoc -I proto --go_out=paths=source_relative:proto \
        --go-grpc_out=paths=source_relative:proto \
        proto/mesh/v1/*.proto proto/substrate/ateapi/v1/*.proto
COPY adapters/substrate/ adapters/substrate/
COPY adapters/kubernetes/ adapters/kubernetes/
COPY adapters/meter/ adapters/meter/
ARG TARGETOS TARGETARCH
ENV CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH
RUN go build -trimpath -o /bin/substrate-adapter ./adapters/substrate \
    && go build -trimpath -o /bin/kubernetes-adapter ./adapters/kubernetes \
    && go build -trimpath -o /bin/meter-adapter ./adapters/meter

# The system CA roots, for adapters that call an API without a private CA.
FROM scratch AS adapter
COPY --from=adapters /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
USER 65532:65532

FROM adapter AS substrate
COPY --from=adapters /bin/substrate-adapter /
ENTRYPOINT ["/substrate-adapter"]

FROM adapter AS kubernetes
COPY --from=adapters /bin/kubernetes-adapter /
ENTRYPOINT ["/kubernetes-adapter"]

FROM adapter AS meter
COPY --from=adapters /bin/meter-adapter /
ENTRYPOINT ["/meter-adapter"]

FROM elixir:1.18.4-otp-27 AS control
RUN apt-get update && apt-get install -y --no-install-recommends protobuf-compiler libprotobuf-dev curl \
    && rm -rf /var/lib/apt/lists/* \
    && mix local.hex --force && mix local.rebar --force
WORKDIR /src/control
COPY control/mix.exs control/mix.lock ./
RUN mix deps.get --check-locked && mix deps.compile
COPY proto/mesh/v1/*.proto ../proto/mesh/v1/
COPY control/config/ config/
COPY control/lib/ lib/
RUN mix escript.build
COPY examples/local.exs examples/coordination.exs ../examples/
COPY benchmarks/ingress_load_bench.exs ../benchmarks/
CMD ["mix", "run", "--no-start", "--no-halt", "../examples/local.exs"]
