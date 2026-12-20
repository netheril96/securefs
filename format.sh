#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
clang-format -i --style=File sources/*.h sources/*.cpp test/*.h test/*.cpp protos/*.proto
