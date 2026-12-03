# Reproducibly Building Coconut-SVSM

## Purpose

This repository contains versions of Coconut-SVSM that are used in Google
Compute Engine (GCE). For maximum transparency, it is intended that the source
code in this repository can be used to build a binary identical to the one used
in GCE. However, this is provided on a best-effort basis, and exact
reproducibility cannot be guaranteed.

## Downloading the correct versions

First, you will need to download the sources that match your GCE VM. Follow
[Verify a Confidential VM instance's
firmware](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/verify-firmware#retrieve)
(using the AMD SEV-SNP instructions with your own tools) to retrieve your
VM's 384-bit measurement (in lowercase hex), then download the JSON file
`gs://gce_tcb_integrity/ovmf_x64_csm/svsm/<384_bit_measurement>.igvm.json`.
This contains the `github_git_hash` field, which can be used to check out the
correct version of this repository. Additionally, use [Verify a Confidential VM
instance's UEFI
binary](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/verify-firmware#verify-binary)
to download the UEFI binary (not available in source form) and save it as
`ovmf_x64_csm_debug.fd` in any directory.

## Building

The build is done inside a Docker container. To build the container, run:

```sh
docker build scripts/google/toolchain -t google-svsm-toolchain
```

If you do not have access to `marketplace.gcr.io` (which requires a Google
login), run the following command to use the `docker.io` base image mirror:

```sh
docker build \
    --build-arg="BASE_IMAGE=$(sed -n 's/# Upstream image: //p' scripts/google/toolchain/Dockerfile)" \
    scripts/google/toolchain \
    -t google-svsm-toolchain
```

Configure the required directory paths:

```sh
SVSM_DIR=<directory containing SVSM repository>
OUT_DIR=<directory to store results: must already exist>
FW_DIR=<directory containing ovmf_x64_csm_debug.fd>
```

Run the following to build:

```sh
docker run --network none -e KOKORO_ARTIFACTS_DIR=/b/f/w/src \
  --mount type=bind,target=/b/f/w/src/git/gob-coconut-svsm,source=${SVSM_DIR:?} \
  --mount type=bind,target=/b/f/w/src/output,source=${OUT_DIR:?} \
  --mount type=bind,target=/b/f/w/src/mpm/firmware_build,source=${FW_DIR:?} \
  google-svsm-toolchain:latest \
  /b/f/w/src/git/gob-coconut-svsm/scripts/google/kokoro_build.sh
```

This generates the following files:

* `$OUT_DIR/latest/coconut-vanadium.igvm`: The built binary.
* `$OUT_DIR/latest/coconut-vanadium-measurement.txt`: Its expected launch
  measurement in uppercase hex, which should match the measurement obtained
  from the VM.
* `$OUT_DIR/latest/coconut-test-vanadium.igvm`: A binary used for internal
  testing (not used in production VMs).
