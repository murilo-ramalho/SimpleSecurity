# The runner resolves the base tag to an immutable digest before building.
ARG BASE_IMAGE=archlinux@sha256:77c25013573c376b92eb96021aa0e2920d7430c0cb81c44dcfe98838d4b05b4a
FROM ${BASE_IMAGE}
RUN pacman -Syu --noconfirm --needed rust clamav && pacman -Scc --noconfirm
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
RUN if [ -f Cargo.toml ]; then if [ ! -f Cargo.lock ]; then cargo generate-lockfile; fi && cargo fetch --locked; fi
ENTRYPOINT ["bash", "/workspace/docker/entrypoint.sh"]
CMD ["smoke"]
