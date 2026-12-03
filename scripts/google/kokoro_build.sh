#!/bin/bash

# Set -e to fail on any error.
# Set -x to print all commands and their arguments.
set -ex

SRC="${KOKORO_ARTIFACTS_DIR}/git/gob-coconut-svsm"

cd "${SRC}"

# Ask the build to not download missing dependencies.
export OFFLINE=1

# Set a time to use for build timestamps, to increase build reproducibility.
# See https://reproducible-builds.org/specs/source-date-epoch/
# Avoid using 0 since perl may treat that as falsy i.e. not set.
export SOURCE_DATE_EPOCH=1
# Kokoro built the firmware MPM in blaze before running this script and put the
# result in the firmware_build directory.
export FW_FILE="${KOKORO_ARTIFACTS_DIR}/mpm/firmware_build/ovmf_x64_csm_debug.fd"

# The dev-signer signs builds with development keys for testing. These paths
# are not available when building releases, which are signed by a different
# system.
readonly DEVSIGN_PATH="${KOKORO_ARTIFACTS_DIR}/mpm/devsign_kit_build"
readonly SIGNER="${DEVSIGN_PATH}/gcetcb.test"
readonly BUCKET_ROOT="${DEVSIGN_PATH}/bucket_root"
readonly KEY_DIR="${DEVSIGN_PATH}/key_dir"

BASE_OUT_DIR="${KOKORO_ARTIFACTS_DIR}/output"
mkdir -p "${BASE_OUT_DIR}"

# If being excuted from louhi, put the files under a directory with the louhi
# execution ID so that louhi can find the files after the build is finished.
# Louhi executes this kokoro job with store_artifact_in_root_dir: true, meaning
# that the artifacts dir is the same for all invocations. Putting it under the
# louhi execution ID ensures that simultaneous builds won't overwrite output
# artifacts while ensuring that louhi can still find them.
# TODO(b/365604465): Remove unnecessary subdirectory once
# store_artifact_in_root_dir is no longer necessary.
if [[ -n "${_LOUHI_EXECUTION_ID}" ]]; then
  OUT_DIR="${BASE_OUT_DIR}/${_LOUHI_EXECUTION_ID}"
else
  # If not using louhi, use a timestamped directory. Also create a symlink
  # called "latest" that points to the latest build. When using
  # store_artifact_in_root_dir, the timestamped directories won't be
  # overwritten, but the "latest" symlink will be.
  # The timestamped directores will get cleaned up via their ttl.
  TIME_DIR_NAME="$(date +"%Y-%m-%d-%T")"
  OUT_DIR="${BASE_OUT_DIR}/${TIME_DIR_NAME}"
  ln -sf "${TIME_DIR_NAME}" "${BASE_OUT_DIR}/latest"
fi

mkdir -p "${OUT_DIR}"

echo "Placing build artifacts in ${OUT_DIR}"

echo "Running unit tests"
make test

# Compile main binary
echo "Compiling coconut-vanadium.igvm"
make bin/coconut-vanadium.igvm
cp "${SRC}/bin/coconut-vanadium.igvm" "${OUT_DIR}/coconut-vanadium.igvm"

# Compile the selftest build
echo "Compiling coconut-test-vanadium.igvm"
make bin/coconut-test-vanadium.igvm
cp "${SRC}/bin/coconut-test-vanadium.igvm" "${OUT_DIR}/coconut-test-vanadium.igvm"

make bin/igvmbld bin/igvmmeasure

bin/igvmmeasure --check-kvm --native-zero "${OUT_DIR}/coconut-vanadium.igvm" measure --bare \
  > "${OUT_DIR}/coconut-vanadium-measurement.txt"

if [[ -x "${SIGNER}" ]]; then
 "${SIGNER}" endorse \
  --uefi "${FW_FILE}" \
  --bucket_root="${BUCKET_ROOT}" \
  --key_dir="${KEY_DIR}" \
  --add_snp \
  --add_tdx \
  --root_path=root.crt \
  --out_dir="${OUT_DIR}" \
  --svsm_path="${OUT_DIR}/coconut-vanadium.igvm" \
  --svsm_snp_measurement_path="${OUT_DIR}/coconut-vanadium-measurement.txt" \
  --snapshot_dir="${OUT_DIR}"
else
  echo "Could not find test signer, skipping signing"
fi

# Print measurements for various parts of the build for debugging reproducibility issues.
sha256sum                                                       \
  "${FW_FILE}"                                                  \
  bin/stage1-trampoline                                         \
  bin/svsm                                                      \
  bin/stage2                                                    \
  bin/svsm-fs.bin                                               \
  bin/coconut-vanadium.igvm                                     \
  bin/igvmbld                                                   \
  bin/igvmmeasure                                               \
  target/*/*/build/libtcgtpm*/out/libtcgtpm.a                   \
  target/*/*/build/libtcgtpm*/out/libcrt-build/libcrt.a         \
  target/*/*/build/libtcgtpm*/out/openssl-build/libcrypto.a     \
  || true

# Print what went in to the output directory
ls -la "${OUT_DIR}"

echo "SVSM build successful"
