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

DEBIAN_BASE="${DEBIAN_BASE:-docker.io/library/debian:sid-slim}"

derive_image_tag() {
    local base="$1"
    base="${base%@*}"
    base="${base##*/}"
    base="$(printf '%s' "$base" | tr -c 'A-Za-z0-9._-' '-' | sed 's/^[.-]*//;s/-*$//')"
    base="${base:0:128}"
    if [ -z "$base" ]; then
        base="debian"
    fi
    printf 'securefs:%s\n' "$base"
}

IMAGE_TAG="${SECUREFS_DEBIAN_IMAGE:-$(derive_image_tag "$DEBIAN_BASE")}"

# Disable seccomp confinement (container is used for reproducible builds/tests, not sandboxing).
# Docker BuildKit rejects --security-opt on `docker build`, so pass it to `build` only for podman.
BUILD_SECURITY_ARGS=()
if [ "$CONTAINER_TOOL_NAME" = "podman" ]; then
    BUILD_SECURITY_ARGS=(--security-opt seccomp=unconfined)
fi
RUN_SECURITY_ARGS=(--security-opt seccomp=unconfined)

build_image() {
    echo "==> Building Debian apt image '${IMAGE_TAG}' from '${DEBIAN_BASE}'..."
    "$CONTAINER_TOOL" build \
        "${BUILD_SECURITY_ARGS[@]}" \
        --build-arg "DEBIAN_BASE=${DEBIAN_BASE}" \
        -f "${REPO_ROOT}/Containerfile.debian" \
        -t "$IMAGE_TAG" \
        "$REPO_ROOT"
}

ensure_image() {
    if ! "$CONTAINER_TOOL" image inspect "$IMAGE_TAG" >/dev/null 2>&1; then
        echo "Image '${IMAGE_TAG}' not found locally. Building it first..."
        build_image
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
    # permitted by Ubuntu 25.04+/26.04 host AppArmor /etc/apparmor.d/fusermount3
    # profiles (path-based profiles attach on exec of /usr/bin/fusermount3 even
    # inside an apparmor=unconfined container and deny non-standard prefixes like /build).
    echo "==> Running FUSE 3 integration tests (simple_test) in '${IMAGE_TAG}'..."
    "$CONTAINER_TOOL" run --rm \
        "${fuse_security_args[@]}" \
        --device /dev/fuse \
        --cap-add SYS_ADMIN \
        -e SECUREFS_TEST_FORCE_XATTR="${SECUREFS_TEST_FORCE_XATTR:-1}" \
        -w /tmp \
        "$IMAGE_TAG" \
        env SECUREFS_BINARY=/build/securefs python3 /src/test/simple_test.py "$@"
}

show_help() {
    cat <<EOF
Usage: $(basename "$0") <subcommand> [args...]

Build and test securefs against system Debian apt packages (zero vcpkg, ICU backend).
Detected container engine: $CONTAINER_TOOL_NAME
Base image: $DEBIAN_BASE (tag: $IMAGE_TAG)

Subcommands:
  build                      Build Containerfile.debian (${IMAGE_TAG})
  test [CTEST_ARGS...]       Run unit tests (sec_test) via ctest in /build
  test-integration [PYTEST/UNITTEST_ARGS...]
                             Run FUSE 3 integration tests (simple_test.py) from /tmp
                             with /dev/fuse, SYS_ADMIN, and SECUREFS_TEST_FORCE_XATTR=1
  test-all                   Run build, test, and test-integration in sequence
  shell [CMD...]             Open interactive bash shell (or execute CMD) in ${IMAGE_TAG}
  help, --help, -h           Show this help message

Environment variables:
  CONTAINER_TOOL             Container runtime to use (podman or docker)
  DEBIAN_BASE                Debian base image (default: docker.io/library/debian:sid-slim;
                             also tested with docker.io/library/debian:testing-slim)
  SECUREFS_DEBIAN_IMAGE      Override derived local image tag (default: ${IMAGE_TAG})
  SECUREFS_TEST_FORCE_XATTR  Require xattr tests in test-integration (default: 1)
EOF
}

COMMAND="${1:-help}"
shift || true

case "$COMMAND" in
    build)
        build_image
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
