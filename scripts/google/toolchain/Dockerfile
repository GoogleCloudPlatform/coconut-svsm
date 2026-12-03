# marketplace.gcr.io is publicly accessible but requires a login. There is a
# copy on docker.io. To use it, pass the following as BASE_IMAGE to the docker
# build:
# Upstream image: docker.io/library/debian:bookworm-20260518
ARG BASE_IMAGE=marketplace.gcr.io/google/debian12@sha256:68ee3f5240288510871945e1a5c20ef56b1337c9747144002655460d07bb9940
FROM ${BASE_IMAGE}

WORKDIR /usr/src/svsm

# Install packages from the snapshot.debian.org archive that the base image was
# built from, so that package versions are fixed by the base image. Each entry
# in debian.sources has a commented-out snapshot URL above its deb.debian.org
# URL; replace the latter with the former.
# After replacement, run grep to ensure that the sed replacement was successful.
# Snapshot metadata may be past its Valid-Until date, so tell apt not to check it.
RUN sources=/etc/apt/sources.list.d/debian.sources \
    && sed -i \
        -e '\|^URIs: http://deb.debian.org/|d' \
        -e 's|^# \(http://snapshot.debian.org/\)|URIs: \1|' \
        "$sources" \
    && grep -q '^URIs: http://snapshot.debian.org/' "$sources" \
    && echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99snapshot

# See Documentation/docs/installation/INSTALL.md
# That file lists SUSE deps, so you may need to find Debian equivalents.
RUN apt-get update && apt-get install -y \
        build-essential \
        clang \
        cmake \
        curl \
        git \
        perl

# Add our snapshot of https://sh.rustup.rs from 2026-08-12
ADD rustup/rustup_install.sh /tmp/rustup_install.sh

# Install rust 1.88.0 toolchain to be used by default.
RUN /tmp/rustup_install.sh -y --default-toolchain 1.88.0-x86_64-unknown-linux-gnu \
    -t x86_64-unknown-none

RUN rm /tmp/rustup_install.sh

# Update the PATH to include the installed rust components.
ENV PATH="/root/.cargo/bin:$PATH"

# Install nightly toolchain to only be used for test builds.
RUN rustup +nightly target add x86_64-unknown-none
