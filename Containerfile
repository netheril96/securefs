# Stage 1: builder
FROM alpine:3.20 AS builder

RUN apk add --no-cache \
    curl \
    git \
    cmake \
    ninja-build \
    meson \
    fuse3 \
    libtool \
    python3 \
    py3-pip \
    build-base \
    zip \
    linux-headers \
    autoconf \
    automake \
    autoconf-archive \
    sudo \
    pkgconf \
    bash

# Ensure ninja is available in PATH before building libfuse3 with meson
ENV PATH="/usr/lib/ninja-build/bin:$PATH"
RUN ln -sf /usr/lib/ninja-build/bin/ninja /usr/bin/ninja

# Build static libfuse 3.17.4 with LTO
ARG LIBFUSE_VERSION=3.17.4
RUN curl -fsSL "https://github.com/libfuse/libfuse/releases/download/fuse-${LIBFUSE_VERSION}/fuse-${LIBFUSE_VERSION}.tar.gz" -o /tmp/fuse.tar.gz && \
    tar -xzf /tmp/fuse.tar.gz -C /tmp && \
    cd "/tmp/fuse-${LIBFUSE_VERSION}" && \
    meson setup build --prefix=/usr --libdir=lib --default-library=static \
        -Dutils=false -Dexamples=false -Dtests=false \
        -Dc_args="-O3 -flto -fno-fat-lto-objects" && \
    ninja -C build install && \
    rm -rf /tmp/fuse*

# musl / mimalloc compatibility workaround
RUN echo | tee /usr/include/linux/prctl.h

ENV VCPKG_FORCE_SYSTEM_BINARIES=1
ENV VCPKG_DEFAULT_BINARY_CACHE=/root/.cache/vcpkg

RUN mkdir -p /root/.cache/vcpkg

# Install Python xattr for integration test support
RUN pip install --break-system-packages xattr

# Fetch vcpkg at pinned baseline commit and bootstrap
RUN git clone https://github.com/microsoft/vcpkg.git /opt/vcpkg && \
    cd /opt/vcpkg && \
    git checkout cd61e1e26a038e82d6550a3ebbe0fbbfe7da78e3 && \
    ./bootstrap-vcpkg.sh -disableMetrics

# Pre-cache dependencies using vcpkg manifest
WORKDIR /src
COPY vcpkg.json /src/
COPY overlay_triplets /src/overlay_triplets
RUN /opt/vcpkg/vcpkg install \
    --x-manifest-root=/src \
    --x-install-root=/build/vcpkg_installed \
    --overlay-triplets=/src/overlay_triplets \
    --x-feature=mimalloc

# Copy source tree and compile securefs
COPY . /src
WORKDIR /build
RUN python3 /src/build.py \
    --lto \
    --enable_unit_test \
    --vcpkg_root=/opt/vcpkg \
    --build_root=/build \
    --cmake_defines VCPKG_MANIFEST_FEATURES=mimalloc SECUREFS_ENABLE_MIMALLOC=ON CMAKE_INSTALL_PREFIX=/usr/local "CMAKE_EXE_LINKER_FLAGS=-static -Wl,--gc-sections" && \
    cmake --install /build

# Stage 2: runtime
FROM alpine:3.20 AS runtime

RUN apk add --no-cache fuse3

COPY --from=builder /usr/local/bin/securefs /usr/local/bin/securefs

ENTRYPOINT ["/usr/local/bin/securefs"]

# Stage 3: binary
FROM scratch AS binary

COPY --from=builder /usr/local/bin/securefs /securefs
