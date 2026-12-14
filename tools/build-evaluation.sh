#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
build_dir="${1:-${repo_root}/.run/evaluation-build}"
if [[ "$(uname -s)" != "Linux" ]]; then
  echo "build-evaluation: run this from the verified Apple Containers Linux guest; do not build evaluation artifacts on macOS." >&2
  exit 1
fi
for command in cmake cargo clang clang++ git nproc; do
  if ! command -v "${command}" >/dev/null 2>&1; then
    echo "build-evaluation: missing required command '${command}'. Run this from the already-entered verified Linux development guest; prodigy_dev_test_cluster.sh launches test sessions and does not open a contributor shell." >&2
    exit 1
  fi
done
if [[ ! -f "${repo_root}/prodigy/dev/CMakeLists.txt" ]]; then
  echo "build-evaluation: this must run from a complete Prodigy checkout." >&2
  exit 1
fi
boundary_launcher="${repo_root}/prodigy/dev/tests/prodigy_dev_test_cluster.sh"
if ! bash "${boundary_launcher}" --check-boundary; then
  echo "build-evaluation: no verified Linux guest boundary is active. Use the documented Apple Containers development guest, then rerun this command there." >&2
  exit 1
fi
# Configure builds Depos from PRODIGY_DEPOS_GIT_BRANCH (main) and stops unless
# the tracked .depos.cmake equals that commit's helper. Offline or air-gapped,
# export PRODIGY_DEPOS_GIT_URL as a mirror, local clone or git bundle.
if [[ ! -f "${repo_root}/.depos.cmake" ]]; then
  echo "build-evaluation: the tracked .depos.cmake is missing from this checkout." >&2
  exit 1
fi
depos_source_args=()
[[ -n "${PRODIGY_DEPOS_GIT_URL:-}" ]] && depos_source_args+=("-DPRODIGY_DEPOS_GIT_URL=${PRODIGY_DEPOS_GIT_URL}")
[[ -n "${PRODIGY_DEPOS_GIT_BRANCH:-}" ]] && depos_source_args+=("-DPRODIGY_DEPOS_GIT_BRANCH=${PRODIGY_DEPOS_GIT_BRANCH}")
jobs="${PRODIGY_EVALUATION_JOBS:-$(nproc)}"
[[ "${jobs}" =~ ^[1-9][0-9]*$ ]] || { echo "build-evaluation: PRODIGY_EVALUATION_JOBS must be a positive integer." >&2; exit 1; }
(( jobs > 4 )) && jobs=4
mkdir -p "${build_dir}"
if [[ -f "${build_dir}/CMakeCache.txt" ]]; then
  cmake -S "${repo_root}/prodigy/dev" -B "${build_dir}" "${depos_source_args[@]}"
else
  cmake -S "${repo_root}/prodigy/dev" -B "${build_dir}" -DPRODIGY_DEV_BASICS_SOURCE_MODE=RELEASE -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER="$(command -v clang)" -DCMAKE_CXX_COMPILER="$(command -v clang++)" "${depos_source_args[@]}"
fi
cmake --build "${build_dir}" --parallel "${jobs}" --target prodigy_bundle hello_prodigy_artifacts
echo "evaluation build ready: ${build_dir}"
