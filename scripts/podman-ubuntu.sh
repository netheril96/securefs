#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Detect container engine: honor CONTAINER_TOOL if set, otherwise prefer podman then docker
detect_container_tool() {
    if [ -n "${CONTAINER_TOOL:-}" ]; then
        CONTAINER_TOOL_NAME="$(basename "$CONTAINER_TOOL")"
        return
    fi
    if command -v podman >/dev/null 2>&1; then
        CONTAINER_TOOL="podman"
        CONTAINER_TOOL_NAME="podman"
    elif command -v docker >/dev/null 2>&1; then
        CONTAINER_TOOL="docker"
        CONTAINER_TOOL_NAME="docker"
    else
        echo "Error: Neither podman nor docker was found in PATH." >&2
        echo "Please install Podman or Docker, or set CONTAINER_TOOL." >&2
        exit 1
    fi
}

detect_container_tool

UBUNTU_BASE="${UBUNTU_BASE:-docker.io/library/ubuntu:22.04}"
IMAGE_TAG="${SECUREFS_UBUNTU_IMAGE:-securefs:ubuntu-builder}"
CACHE_VOLUME="${SECUREFS_VCPKG_CACHE_VOLUME:-}"

# Volume mount arguments for build commands.
# Note: 'podman build -v' only accepts absolute host directory paths.
BUILD_VOLUME_ARGS=()
case "$CACHE_VOLUME" in
    /*)
        mkdir -p "$CACHE_VOLUME"
        BUILD_VOLUME_ARGS=(-v "${CACHE_VOLUME}:/root/.cache/vcpkg:Z")
        ;;
esac

# Disable seccomp confinement (container is used for reproducible builds/tests, not sandboxing).
# Docker BuildKit rejects --security-opt on `docker build`, so pass it to `build` only for podman.
BUILD_SECURITY_ARGS=()
if [ "$CONTAINER_TOOL_NAME" = "podman" ]; then
    BUILD_SECURITY_ARGS=(--security-opt seccomp=unconfined)
fi
RUN_SECURITY_ARGS=(--security-opt seccomp=unconfined)

build_image() {
    echo "==> Building Ubuntu release image '${IMAGE_TAG}' from '${UBUNTU_BASE}'..."
    "$CONTAINER_TOOL" build \
        "${BUILD_SECURITY_ARGS[@]}" \
        --build-arg "UBUNTU_BASE=${UBUNTU_BASE}" \
        -f "${REPO_ROOT}/Containerfile.ubuntu" \
        --target builder \
        -t "$IMAGE_TAG" \
        "${BUILD_VOLUME_ARGS[@]}" \
        "$@" \
        "$REPO_ROOT"
}

ensure_image() {
    if ! "$CONTAINER_TOOL" image inspect "$IMAGE_TAG" >/dev/null 2>&1; then
        echo "Image '${IMAGE_TAG}' not found locally. Building it first..."
        build_image
    fi
}

extract_binary() {
    local dest_dir="${1:-${REPO_ROOT}/build}"
    case "$dest_dir" in
        /*) ;;
        *) dest_dir="$(pwd)/${dest_dir}" ;;
    esac
    mkdir -p "$dest_dir"
    ensure_image

    echo "==> Extracting release binary to '${dest_dir}/securefs'..."
    local cid
    cid="$("$CONTAINER_TOOL" create "$IMAGE_TAG")"
    local rc=0
    "$CONTAINER_TOOL" cp "${cid}:/usr/local/bin/securefs" "${dest_dir}/securefs" || rc=$?
    "$CONTAINER_TOOL" rm -f "$cid" >/dev/null 2>&1 || true
    if [ "$rc" -ne 0 ]; then
        exit "$rc"
    fi

    if [ -f "${dest_dir}/securefs" ]; then
        chmod +x "${dest_dir}/securefs"
        echo "==> Extracted release binary: ${dest_dir}/securefs"
    else
        echo "Error: Failed to find extracted binary at ${dest_dir}/securefs" >&2
        exit 1
    fi
}

run_unit_tests() {
    ensure_image
    echo "==> Running unit tests (sec_test) in '${IMAGE_TAG}'..."
    "$CONTAINER_TOOL" run --rm \
        "${RUN_SECURITY_ARGS[@]}" \
        -w /build \
        "$IMAGE_TAG" \
        ctest --test-dir /build -R '^sec_test$' --output-on-failure "$@"
}

run_integration_tests() {
    ensure_image
    if [ ! -e /dev/fuse ]; then
        echo "Warning: /dev/fuse device was not detected on the host." >&2
    fi

    local fuse_security_args=(
        --security-opt seccomp=unconfined
        --security-opt label=disable
        --security-opt apparmor=unconfined
    )

    # Run from /tmp so temporary mount points live under /tmp/tmp/..., which is
    # permitted by Ubuntu 25.04+/26.04 host AppArmor fusermount profiles.
    echo "==> Running FUSE integration tests (simple_test) in '${IMAGE_TAG}'..."
    "$CONTAINER_TOOL" run --rm \
        "${fuse_security_args[@]}" \
        --device /dev/fuse \
        --cap-add SYS_ADMIN \
        -e SECUREFS_TEST_FORCE_XATTR="${SECUREFS_TEST_FORCE_XATTR:-1}" \
        -w /tmp \
        "$IMAGE_TAG" \
        env SECUREFS_BINARY=/usr/local/bin/securefs python3 /src/test/simple_test.py "$@"
}

show_help() {
    cat <<EOF
Usage: $(basename "$0") <subcommand> [args...]

Build, extract, and test Ubuntu 22.04 (old glibc) release binaries using Podman/Docker.
Detected container engine: $CONTAINER_TOOL_NAME
Base image: $UBUNTU_BASE (tag: $IMAGE_TAG)

Subcommands:
  build                      Build Containerfile.ubuntu (${IMAGE_TAG})
  extract [DEST]             Extract /usr/local/bin/securefs to DEST (default: ./build/securefs)
  test [CTEST_ARGS...]       Run unit tests (sec_test) via ctest in /build
  test-integration [ARGS...] Run FUSE integration tests (simple_test.py) from /tmp
                             with /dev/fuse, SYS_ADMIN, and SECUREFS_TEST_FORCE_XATTR=1
  test-all                   Run build, test, and test-integration in sequence
  shell [CMD...]             Open interactive bash shell (or execute CMD) in ${IMAGE_TAG}
  help, --help, -h           Show this help message

Environment variables:
  CONTAINER_TOOL             Container runtime to use (podman or docker)
  UBUNTU_BASE                Ubuntu base image (default: docker.io/library/ubuntu:22.04)
  SECUREFS_UBUNTU_IMAGE      Override local image tag (default: ${IMAGE_TAG})
  SECUREFS_VCPKG_CACHE_VOLUME
                             Absolute host directory path to mount as /root/.cache/vcpkg during build
  SECUREFS_TEST_FORCE_XATTR  Require xattr tests in test-integration (default: 1)
EOF
}

COMMAND="${1:-help}"
shift || true

case "$COMMAND" in
    build)
        build_image "$@"
        ;;
    extract)
        extract_binary "${1:-}"
        ;;
    test)
        run_unit_tests "$@"
        ;;
    test-integration)
        run_integration_tests "$@"
        ;;
    test-all)
        build_image
        run_unit_tests
        run_integration_tests
        ;;
    shell)
        ensure_image
        if [ $# -gt 0 ]; then
            exec "$CONTAINER_TOOL" run -it --rm \
                "${RUN_SECURITY_ARGS[@]}" \
                -w /build \
                "$IMAGE_TAG" "$@"
        else
            exec "$CONTAINER_TOOL" run -it --rm \
                "${RUN_SECURITY_ARGS[@]}" \
                -w /build \
                "$IMAGE_TAG" bash
        fi
        ;;
    help|--help|-h)
        show_help
        ;;
    *)
        echo "Error: Unknown subcommand '$COMMAND'" >&2
        show_help >&2
        exit 1
        ;;
esac
