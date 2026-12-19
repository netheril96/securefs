#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PODMAN="${PODMAN:-podman}"

DEV_IMAGE="${SECUREFS_DEV_IMAGE:-ghcr.io/netheril96/securefs-dev:latest}"
FORMAT_IMAGE="${SECUREFS_FORMAT_IMAGE:-ghcr.io/netheril96/securefs-dev:format}"
CONTAINER_NAME="${SECUREFS_DEV_CONTAINER:-securefs-dev}"
CCACHE_VOLUME="${SECUREFS_DEV_CCACHE_VOLUME:-securefs_dev_ccache}"
VCPKG_CACHE_VOLUME="${SECUREFS_DEV_VCPKG_CACHE_VOLUME:-securefs_dev_vcpkg_cache}"

if ! command -v "$PODMAN" >/dev/null 2>&1; then
    echo "Error: '$PODMAN' not found in PATH. Please install Podman." >&2
    exit 1
fi

host_arch() {
    case "$(uname -m)" in
        x86_64|amd64) echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        *)
            echo "Error: Unsupported host architecture '$(uname -m)'." >&2
            exit 1
            ;;
    esac
}

default_preset() {
    case "$(uname -m)" in
        x86_64|amd64) echo "dev-debug-asan" ;;
        *) echo "dev-debug" ;;
    esac
}

ensure_volume() {
    local vol="$1"
    if ! "$PODMAN" volume inspect "$vol" >/dev/null 2>&1; then
        echo "Creating Podman volume '$vol'..."
        "$PODMAN" volume create "$vol" >/dev/null
    fi
}

build_format_image() {
    echo "==> Building target 'format' (${FORMAT_IMAGE}) from Containerfile.dev..."
    "$PODMAN" build \
        --security-opt seccomp=unconfined \
        --target format \
        --build-arg TARGETARCH="$(host_arch)" \
        -f "${REPO_ROOT}/Containerfile.dev" \
        -t "$FORMAT_IMAGE" \
        "$REPO_ROOT"
}

build_dev_image() {
    echo "==> Building target 'dev' (${DEV_IMAGE}) from Containerfile.dev..."
    "$PODMAN" build \
        --security-opt seccomp=unconfined \
        --target dev \
        --build-arg TARGETARCH="$(host_arch)" \
        -f "${REPO_ROOT}/Containerfile.dev" \
        -t "$DEV_IMAGE" \
        "$REPO_ROOT"
}

ensure_format_image() {
    if ! "$PODMAN" image inspect "$FORMAT_IMAGE" >/dev/null 2>&1; then
        echo "==> Image '${FORMAT_IMAGE}' not found locally; attempting to pull..."
        if ! "$PODMAN" pull "$FORMAT_IMAGE"; then
            echo "==> Pull failed; falling back to building locally from Containerfile.dev..."
            build_format_image
        fi
    fi
}

ensure_dev_image() {
    if ! "$PODMAN" image inspect "$DEV_IMAGE" >/dev/null 2>&1; then
        echo "==> Image '${DEV_IMAGE}' not found locally; attempting to pull..."
        if ! "$PODMAN" pull "$DEV_IMAGE"; then
            echo "==> Pull failed; falling back to building locally from Containerfile.dev..."
            build_dev_image
        fi
    fi
}

is_container_running() {
    [ "$("$PODMAN" inspect -f '{{.State.Running}}' "$CONTAINER_NAME" 2>/dev/null || echo false)" = "true" ]
}

container_exists() {
    "$PODMAN" container exists "$CONTAINER_NAME" 2>/dev/null
}

ensure_container_up() {
    if is_container_running; then
        return 0
    fi
    if container_exists; then
        echo "==> Starting existing dev container '${CONTAINER_NAME}'..."
        "$PODMAN" start "$CONTAINER_NAME" >/dev/null
        return 0
    fi

    ensure_dev_image
    ensure_volume "$CCACHE_VOLUME"
    ensure_volume "$VCPKG_CACHE_VOLUME"

    local fuse_args=()
    if [ -e /dev/fuse ]; then
        fuse_args=(--device /dev/fuse)
    else
        echo "Warning: /dev/fuse not found on host; FUSE integration tests will be unavailable." >&2
    fi

    echo "==> Starting persistent dev container '${CONTAINER_NAME}' (UID 1000 mapped via --userns=keep-id)..."
    "$PODMAN" run -d \
        --name "$CONTAINER_NAME" \
        --userns=keep-id:uid=1000,gid=1000 \
        --user 1000:1000 \
        --cap-add SYS_ADMIN \
        --cap-add SYS_PTRACE \
        --security-opt seccomp=unconfined \
        --security-opt label=disable \
        "${fuse_args[@]}" \
        -v "${REPO_ROOT}:${REPO_ROOT}" \
        -v "${CCACHE_VOLUME}:/home/dev/.cache/ccache" \
        -v "${VCPKG_CACHE_VOLUME}:/home/dev/.cache/vcpkg" \
        -w "$REPO_ROOT" \
        "$DEV_IMAGE" \
        sleep infinity >/dev/null
}

run_in_dev() {
    ensure_container_up
    local tty_args=()
    if [ -t 0 ] && [ -t 1 ]; then
        tty_args=(-it)
    fi
    "$PODMAN" exec "${tty_args[@]}" -w "$REPO_ROOT" "$CONTAINER_NAME" "$@"
}

preset_binary_dir() {
    case "$1" in
        dev-debug-asan) echo "${REPO_ROOT}/build-dev/debug-asan" ;;
        dev-debug) echo "${REPO_ROOT}/build-dev/debug" ;;
        dev-release) echo "${REPO_ROOT}/build-dev/release" ;;
        *) echo "" ;;
    esac
}

FORMAT_CMD='clang-format -i sources/*.h sources/*.cpp test/*.h test/*.cpp protos/*.proto && cmake-format -i CMakeLists.txt'

show_help() {
    cat <<EOF
Usage: $(basename "$0") <subcommand> [args...]

Local iterative development helper using Podman (--userns=keep-id:uid=1000,gid=1000)
and Containerfile.dev (Debian 13 trixie-slim + Clang/lld/Ninja/ccache + vcpkg).

Subcommands:
  pull                  Pull the latest prebuilt dev image (${DEV_IMAGE})
  build                 Build the full dev image (${DEV_IMAGE})
  build-format          Build only the minimal format image (${FORMAT_IMAGE})
  up                    Start the persistent dev container (${CONTAINER_NAME})
  down                  Stop and remove ${CONTAINER_NAME} (keeps caches and build-dev/)
  status                Show dev container status
  shell                 Open an interactive bash shell in ${CONTAINER_NAME}
  exec <CMD...>         Run a command inside ${CONTAINER_NAME} (TTY-aware)
  configure [PRESET]    Run 'cmake --preset PRESET' (default: $(default_preset))
  compile [PRESET]      Configure (if needed) and build PRESET
  test [PRESET]         Compile and run all tests via 'ctest --preset PRESET'
  test-unit [PRESET]    Compile and run unit tests only (PRESET-unit)
  format                Format C++/proto/CMake files using the same image as CI
  help, --help, -h      Show this help message

Environment variables:
  PODMAN                        Podman binary to use (default: podman)
  SECUREFS_DEV_IMAGE            Dev image tag (default: ghcr.io/netheril96/securefs-dev:latest)
  SECUREFS_FORMAT_IMAGE         Format image tag (default: ghcr.io/netheril96/securefs-dev:format)
  SECUREFS_DEV_CONTAINER        Persistent container name (default: securefs-dev)
  SECUREFS_DEV_CCACHE_VOLUME    Named volume for ccache (default: securefs_dev_ccache)
  SECUREFS_DEV_VCPKG_CACHE_VOLUME
                                Named volume for vcpkg cache (default: securefs_dev_vcpkg_cache)
EOF
}

COMMAND="${1:-help}"
shift || true

case "$COMMAND" in
    pull)
        echo "==> Pulling '${DEV_IMAGE}'..."
        "$PODMAN" pull "$DEV_IMAGE"
        if container_exists; then
            echo "==> Note: '${CONTAINER_NAME}' already exists. Run '$(basename "$0") down' to recreate it from the updated image."
        fi
        ;;
    build)
        build_dev_image
        ;;
    build-format)
        build_format_image
        ;;
    up)
        ensure_container_up
        echo "==> Container '${CONTAINER_NAME}' is running."
        ;;
    down)
        if container_exists; then
            echo "==> Stopping and removing '${CONTAINER_NAME}'..."
            "$PODMAN" rm -f "$CONTAINER_NAME" >/dev/null
        else
            echo "Container '${CONTAINER_NAME}' does not exist."
        fi
        ;;
    status)
        if container_exists; then
            "$PODMAN" ps -a --filter "name=^${CONTAINER_NAME}$"
        else
            echo "Container '${CONTAINER_NAME}' is not created."
        fi
        ;;
    shell)
        ensure_container_up
        exec "$PODMAN" exec -it -w "$REPO_ROOT" "$CONTAINER_NAME" bash
        ;;
    exec)
        if [ $# -eq 0 ]; then
            echo "Error: 'exec' requires a command." >&2
            exit 1
        fi
        run_in_dev "$@"
        ;;
    configure)
        PRESET="${1:-$(default_preset)}"
        shift || true
        run_in_dev cmake --preset "$PRESET" "$@"
        ;;
    compile)
        PRESET="${1:-$(default_preset)}"
        shift || true
        BDIR="$(preset_binary_dir "$PRESET")"
        if [ -n "$BDIR" ] && [ ! -f "${BDIR}/build.ninja" ]; then
            run_in_dev cmake --preset "$PRESET"
        fi
        run_in_dev cmake --build --preset "$PRESET" "$@"
        ;;
    test)
        PRESET="${1:-$(default_preset)}"
        shift || true
        BDIR="$(preset_binary_dir "$PRESET")"
        if [ -n "$BDIR" ] && [ ! -f "${BDIR}/build.ninja" ]; then
            run_in_dev cmake --preset "$PRESET"
        fi
        run_in_dev cmake --build --preset "$PRESET"
        run_in_dev ctest --preset "$PRESET" --output-on-failure "$@"
        ;;
    test-unit)
        PRESET="${1:-$(default_preset)}"
        shift || true
        BDIR="$(preset_binary_dir "$PRESET")"
        if [ -n "$BDIR" ] && [ ! -f "${BDIR}/build.ninja" ]; then
            run_in_dev cmake --preset "$PRESET"
        fi
        run_in_dev cmake --build --preset "$PRESET"
        run_in_dev ctest --preset "${PRESET}-unit" --output-on-failure "$@"
        ;;
    format)
        if is_container_running; then
            run_in_dev bash -c "$FORMAT_CMD"
        else
            ensure_format_image
            "$PODMAN" run --rm \
                --userns=keep-id:uid=1000,gid=1000 \
                --user 1000:1000 \
                --security-opt label=disable \
                -v "${REPO_ROOT}:${REPO_ROOT}" \
                -w "$REPO_ROOT" \
                "$FORMAT_IMAGE" \
                bash -c "$FORMAT_CMD"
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
