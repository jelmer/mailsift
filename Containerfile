FROM docker.io/library/rust:1-trixie AS build
RUN apt-get update && \
    apt-get install -y --no-install-recommends libclang-dev libkrb5-dev && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --locked --all-features

FROM docker.io/library/debian:trixie-slim
# Python and pypdf are for the extractors, which are mounted at runtime.
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates libgssapi-krb5-2 python3 python3-pypdf tini tzdata && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --uid 1000 --create-home mailsift && \
    install -d -o mailsift -g mailsift /var/lib/mailsift
COPY --from=build /src/target/release/mailsift /usr/local/bin/mailsift
ENV XDG_CONFIG_HOME=/etc XDG_STATE_HOME=/var/lib
USER mailsift
VOLUME /var/lib/mailsift
# Only SIGINT triggers a clean shutdown.
STOPSIGNAL SIGINT
ENTRYPOINT ["tini", "--", "mailsift"]
CMD ["--help"]
