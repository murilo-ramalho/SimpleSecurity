# The runner resolves the base tag to an immutable digest before building.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
RUN pacman -Syu --noconfirm --needed rust && pacman -Scc --noconfirm
RUN useradd --create-home --uid 10001 developer
WORKDIR /workspace
COPY --chown=10001:10001 . .
USER 10001:10001
ENV HOME=/home/developer \
    CARGO_HOME=/home/developer/.cargo \
    CARGO_TARGET_DIR=/tmp/target \
    XDG_CONFIG_HOME=/tmp/config \
    XDG_STATE_HOME=/tmp/state \
    XDG_CACHE_HOME=/tmp/cache
# Downloads happen only during image preparation. Lockfile required once code exists.
RUN if [ -f Cargo.toml ]; then test -f Cargo.lock && cargo fetch --locked; fi
ENTRYPOINT ["bash", "/workspace/docker/entrypoint.sh"]
CMD ["smoke"]
