# The control plane image, ghcr.io/jomcgi-org/ate-mesh. Build from the repository root:
#   docker build -t ate-mesh .
# Both stages use Debian bookworm, because the release carries the ERTS of the first.
FROM elixir:1.18.4-otp-27@sha256:a89eddfaaca9abc52bbc9025fc5220e23b082e7e2cacc8baaf5f39afb9b36941 AS build
RUN apt-get update && apt-get install -y --no-install-recommends protobuf-compiler libprotobuf-dev \
    && rm -rf /var/lib/apt/lists/* \
    && mix local.hex --force && mix local.rebar --force
ENV MIX_ENV=prod MIX_INCLUDE_ERTS=true
WORKDIR /src/control
COPY control/mix.exs control/mix.lock ./
RUN mix deps.get --check-locked && mix deps.compile
COPY proto/mesh/v1/*.proto ../proto/mesh/v1/
COPY control/config/ config/
COPY control/lib/ lib/
RUN mix release session_mesh --path /opt/session_mesh

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
# The BEAM links libstdc++, libtinfo and libz, and its crypto application links libcrypto.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates libssl3 libstdc++6 libtinfo6 zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 nonroot \
    && useradd --uid 65532 --gid 65532 --create-home --shell /usr/sbin/nologin nonroot
COPY --from=build /opt/session_mesh /opt/session_mesh
# The release cookie is in this public image, so distribution is off unless the
# deployment turns it on and supplies its own RELEASE_COOKIE, as the chart does.
ENV LANG=C.UTF-8 \
    ERL_CRASH_DUMP_BYTES=0 \
    RELEASE_TMP=/tmp/reltmp \
    RELEASE_DISTRIBUTION=none
WORKDIR /opt/session_mesh
USER 65532:65532
EXPOSE 4000
ENTRYPOINT ["/opt/session_mesh/bin/session_mesh", "start"]
