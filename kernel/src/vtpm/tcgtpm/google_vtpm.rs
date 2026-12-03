// SPDX-License-Identifier: MIT
//
// Copyright (C) Coconut-SVSM authors
//

extern crate alloc;

use alloc::vec::Vec;
use crate::protocols::errors::SvsmReqError;
use crate::vtpm::{
    tcgtpm::tss,
    SvsmVTpmError,
    TcgTpmSimulatorInterface,
    VtpmInterface,
};
use super::TcgTpm;

#[derive(Debug, Clone, Default)]
pub struct InjectedKeyTemplates {
    pub rsa_template: Option<Vec<u8>>,
    pub ecc_template: Option<Vec<u8>>,
}

impl InjectedKeyTemplates {
    pub const fn new() -> Self {
        Self {
            rsa_template: None,
            ecc_template: None,
        }
    }
}

/// TPM_RC_2 + TPM_RC_FMT1 + TPM_RC_HANDLE, expected from NV_UndefineSpace for undefined index.
pub const TPM_RC2_RC_HANDLE: u32 = 0x28B;

fn extend_empty_auth(buf: &mut Vec<u8>) {
    // TPM_RS_PW(4) + nonce(2) + attributes(1) + pw(2)
    buf.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x09, // Size
        // TPM_RS_PW
        0x40, 0x00, 0x00, 0x09, // nonce == empty buffer
        0x00, 0x00, // session attributes = continueSession = 0x01
        0x01, // password = empty buffer
        0x00, 0x00,
    ]);
}

/// Runs NV_Write to write an NV data buffer to a given NV index at offset 0.
pub fn write_nv<T: TcgTpmSimulatorInterface>(
    vtpm: &T,
    nvindex: u32,
    nv_buffer: &[u8],
) -> Result<(), SvsmVTpmError> {
    let mut cmd = Vec::with_capacity(33 + nv_buffer.len());
    cmd.extend_from_slice(&[
        0x80, 0x02, // TPM_ST_SESSIONS
        0x00, 0x00, 0x00, 0x00, // Placeholder for command size
        0x00, 0x00, 0x01, 0x37, // TPM_CC_NV_WRITE
        0x40, 0x00, 0x00, 0x0C, // TPM2_RH_PLATFORM
    ]);
    cmd.extend_from_slice(&nvindex.to_be_bytes()); // 4 bytes
    extend_empty_auth(&mut cmd); // 11 bytes
    let size: u16 = nv_buffer
        .len()
        .try_into()
        .map_err(|_| SvsmVTpmError::ReqError(SvsmReqError::invalid_request()))?;
    cmd.extend_from_slice(&size.to_be_bytes());
    cmd.extend_from_slice(nv_buffer);
    cmd.extend_from_slice(&[0x00, 0x00]); // offset 0
    tss::checked_send(vtpm, &mut cmd, /*set_len=*/ true)?;
    Ok(())
}

/// Runs NV_DefineSpace to prepare an NV index for use.
pub fn define_nv_space<T: TcgTpmSimulatorInterface>(
    vtpm: &T,
    nv_public: &[u8],
) -> Result<(), SvsmVTpmError> {
    let mut cmd = Vec::with_capacity(27 + nv_public.len());
    cmd.extend_from_slice(&[
        0x80, 0x02, // TPM_ST_SESSIONS
        0x00, 0x00, 0x00, 0x00, // Placeholder for command size
        0x00, 0x00, 0x01, 0x2A, // TPM_CC_NV_DefineSpace
        0x40, 0x00, 0x00, 0x0C, // TPM2_RH_PLATFORM
    ]);
    extend_empty_auth(&mut cmd); // 11 bytes
    cmd.extend_from_slice(&[0x00, 0x00]); // Empty authorization value for the index.
    cmd.extend_from_slice(nv_public);
    tss::checked_send(vtpm, &mut cmd, /*set_len=*/ true)?;
    Ok(())
}

/// Runs NV_UndefineSpace to remove an NV index.
pub fn undefine_nv_space<T: TcgTpmSimulatorInterface>(
    vtpm: &T,
    nvindex: u32,
) -> Result<(), SvsmVTpmError> {
    let mut cmd = Vec::with_capacity(29);
    cmd.extend_from_slice(&[
        0x80, 0x02, // TPM_ST_SESSIONS
        0x00, 0x00, 0x00, 0x00, // Placeholder for command size
        0x00, 0x00, 0x01, 0x22, // TPM_CC_NV_UndefineSpace
        0x40, 0x00, 0x00, 0x0C, // TPM2_RH_PLATFORM
    ]);
    cmd.extend_from_slice(&nvindex.to_be_bytes()); // 4 bytes
    extend_empty_auth(&mut cmd); // 11 bytes
    tss::checked_send(vtpm, &mut cmd, /*set_len=*/ true)?;
    Ok(())
}

pub trait Rand {
    fn fill_bytes(&mut self, buf: &mut [u8]) -> Result<(), SvsmReqError>;
}

#[derive(Debug)]
pub struct HardwareRand;

impl Rand for HardwareRand {
    fn fill_bytes(&mut self, buf: &mut [u8]) -> Result<(), SvsmReqError> {
        let mut i = 0;
        while i < buf.len() {
            let mut val = 0u64;
            let mut retries = 0;
            // SAFETY: safe intrinsic call on x86_64.
            while unsafe { core::arch::x86_64::_rdrand64_step(&mut val) } == 0 {
                retries += 1;
                if retries > 10 {
                    panic!("RDRAND failed to generate random bytes after retrying 10 times");
                }
            }
            let bytes = val.to_ne_bytes();
            let take = core::cmp::min(buf.len() - i, 8);
            buf[i..i + take].copy_from_slice(&bytes[..take]);
            i += take;
        }
        Ok(())
    }
}

const GOOGLE_RSA_SIGNING_TEMPLATE: [u8; 22] = [
    0x00, 0x01, // type TPM_ALG_RSA
    0x00, 0x0B, // nameAlg TPM_ALG_SHA256
    0x00, 0x05, // objectAttributes { restricted, signEncrypt,
    0x00, 0x72, //  fixedTpm, fixedParent, sensitiveDataOrigin, userWithAuth }
    0x00, 0x00, // authPolicy empty
    // RSA parameters
    0x00, 0x10, // symmetric {algorithm TPM_ALG_NULL}
    0x00, 0x14, 0x00, 0x0B, // scheme { scheme TPM_ALG_RSASSA, details TPM_ALG_SHA256 }
    0x08, 0x00, // keybits { 2048 }
    0x00, 0x00, 0x00, 0x00, // exponent { 0 }
];

const GOOGLE_ECC_SIGNING_TEMPLATE: [u8; 20] = [
    0x00, 0x23, // type TPM_ALG_ECC
    0x00, 0x0B, // nameAlg TPM_ALG_SHA256
    0x00, 0x05, // objectAttributes { restricted, signEncrypt,
    0x00, 0x72, //   fixedTpm, fixedParent, sensitiveDataOrigin, userWithAuth }
    0x00, 0x00, // authPolicy empty
    // ECC parameters
    0x00, 0x10, //  symmetric { algorithm TPM_ALG_NULL }
    0x00, 0x18, 0x00, 0x0B, // scheme { ecc scheme TPM_ALG_ECDSA, asym scheme TPM_ALG_SHA256}
    0x00, 0x03, // curveID { TPM_ECC_NIST_P256 }
    0x00, 0x10, // kdf { scheme TPM_ALG_NULL }
];

pub fn extend_rand_point<R: Rand>(
    rand: &mut R,
    size: u16,
    v: &mut Vec<u8>,
) -> Result<(), SvsmReqError> {
    v.extend_from_slice(&size.to_be_bytes());
    let cur_len: usize = v.len();
    let usize_size: usize = size.try_into().unwrap();
    v.resize(cur_len + usize_size, 0);
    rand.fill_bytes(&mut v[cur_len..])
}

pub fn google_rsa_signing_template<R: Rand>(rand: &mut R) -> Result<Vec<u8>, SvsmReqError> {
    // The below additional sizes correspond to the 'unique' field (TPM2B_PUBLIC_KEY_RSA) defined in TCG TPM 2.0 Library Spec
    // - 2 bytes size header for the modulus
    // - 256 bytes (0x100) value field representing the RSA-2048 public key modulus N
    let mut result = Vec::with_capacity(GOOGLE_RSA_SIGNING_TEMPLATE.len() + 2 + 256);
    result.extend_from_slice(&GOOGLE_RSA_SIGNING_TEMPLATE[..]);
    extend_rand_point(rand, 256, &mut result)?;
    Ok(result)
}

pub fn google_ecc_signing_template<R: Rand>(rand: &mut R) -> Result<Vec<u8>, SvsmReqError> {
    // The below additional sizes correspond to TPMS_ECC_POINT defined in TCG TPM 2.0 Library Spec
    // TPMS_ECC_POINT contains two fields both of type TPM2B_ECC_PARAMETER which has size and value fields
    // - 2 bytes size header for the X coordinate
    // - 32 bytes (0x20) value field for the X coordinate
    // - 2 bytes size header for the Y coordinate
    // - 32 bytes (0x20) value field for the Y coordinate
    let mut result = Vec::with_capacity(GOOGLE_ECC_SIGNING_TEMPLATE.len() + 2 + 32 + 2 + 32);
    result.extend_from_slice(&GOOGLE_ECC_SIGNING_TEMPLATE[..]);
    extend_rand_point(rand, 32, &mut result)?;
    extend_rand_point(rand, 32, &mut result)?;
    Ok(result)
}

// Returns a TPM2B_NV_PUBLIC.
fn init_nv_public(nvindex: u32, len: usize) -> Result<Vec<u8>, SvsmReqError> {
    let size: u16 = len
        .try_into()
        .map_err(|_| SvsmReqError::invalid_request())?;
    let mut result = Vec::with_capacity(16);
    result.extend_from_slice(&[0x00, 0x0E]); // Size of TPMS_NV_PUBLIC that follows.
    result.extend_from_slice(&nvindex.to_be_bytes()); // nvIndex
    result.extend_from_slice(&[
        0x00, 0x0B, // nameAlg TPM_ALG_SHA256
        0x42, // attributes { TPMA_NV_PLATFORMCREATE, TPMA_NV_NO_DA |
        0x07, //              {TPMA_NV_AUTHREAD | TPMA_NV_OWNERREAD | TPMA_NV_PPREAD} |
        0x20, //              TPMA_NV_WRITEDEFINE |
        0x01, //              TPMA_NV_PPWRITE }
        0x00, 0x00, // authPolicy
    ]);
    result.extend_from_slice(&size.to_be_bytes()); // dataSize
    Ok(result)
}

fn set_nv<T: TcgTpmSimulatorInterface>(
    vtpm: &T,
    nvindex: u32,
    public_area: &[u8],
) -> Result<(), SvsmReqError> {
    match undefine_nv_space(vtpm, nvindex) {
        Ok(_) => (),
        Err(SvsmVTpmError::CommandError(rc)) => {
            // If we receive TPM_RC_HANDLE for undefined NV index, UndefineSpace was not necessary.
            if rc != TPM_RC2_RC_HANDLE {
                return Err(SvsmReqError::invalid_request());
            }
        }
        Err(SvsmVTpmError::ReqError(e)) => return Err(e),
    }
    define_nv_space(vtpm, init_nv_public(nvindex, public_area.len())?.as_slice())?;
    write_nv(vtpm, nvindex, public_area)?;
    Ok(())
}

pub fn populate_google_nv_indices(
    vtpm: &mut TcgTpm,
) -> Result<(), SvsmReqError> {
    let mut rand = HardwareRand;

    let rsa_template = google_rsa_signing_template(&mut rand)?;
    let ecc_template = google_ecc_signing_template(&mut rand)?;

    // Google Component OEM signing keys templates
    // see https://github.com/google/go-tpm-tools/blob/05abd54ea3ed4ee0520d3d1c668b3fb0f754e6d3/client/handles.go#L39
    // Note that we're not populating the cert indices, just the template ones.
    set_nv(vtpm, 0x01c1_0001, rsa_template.as_slice())?;
    set_nv(vtpm, 0x01c1_0003, ecc_template.as_slice())?;

    vtpm.injected_key_templates.rsa_template = Some(rsa_template);
    vtpm.injected_key_templates.ecc_template = Some(ecc_template);

    Ok(())
}

impl TcgTpm {
    pub fn get_google_rsa_akpub(&mut self) -> Result<Vec<u8>, SvsmReqError> {
        if self.rsa_akpub.is_none() {
            let template = self.injected_key_templates.rsa_template.clone().ok_or_else(SvsmReqError::invalid_request)?;
            self.rsa_akpub = Some(tss::create_endorsement_primary(self, &template[..])?);
        }
        self.rsa_akpub.clone().ok_or_else(SvsmReqError::invalid_request)
    }

    pub fn get_google_manifest_v1(&mut self) -> Result<Vec<u8>, SvsmReqError> {
        let mut manifest = Vec::new();

        // Version
        let manifest_version: u32 = 1;
        manifest.extend_from_slice(&manifest_version.to_be_bytes());

        // Count of TPM2B_PUBLIC structures
        let tpm2b_public_count: u32 = 4;
        manifest.extend_from_slice(&tpm2b_public_count.to_be_bytes());

        // RSA EK
        let rsa_ek = self.get_rsa_ekpub()?;
        let size = rsa_ek.len() as u16;
        manifest.extend_from_slice(&size.to_be_bytes());
        manifest.extend_from_slice(&rsa_ek);

        // ECC EK
        let ecc_ek = tss::create_endorsement_primary(self, &super::key_templates::DEFAULT_EK_TEMPLATE_ECC[..])?;
        let size = ecc_ek.len() as u16;
        manifest.extend_from_slice(&size.to_be_bytes());
        manifest.extend_from_slice(&ecc_ek);

        // RSA AK
        let rsa_ak = self.get_rsa_akpub()?;
        let size = rsa_ak.len() as u16;
        manifest.extend_from_slice(&size.to_be_bytes());
        manifest.extend_from_slice(&rsa_ak);

        // ECC AK
        let google_ecc_template = self.injected_key_templates.ecc_template.clone().ok_or_else(SvsmReqError::invalid_request)?;
        let ecc_ak = tss::create_endorsement_primary(self, &google_ecc_template[..])?;
        let size = ecc_ak.len() as u16;
        manifest.extend_from_slice(&size.to_be_bytes());
        manifest.extend_from_slice(&ecc_ak);

        Ok(manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct MockRand {
        val: u8,
    }

    impl Rand for MockRand {
        fn fill_bytes(&mut self, buf: &mut [u8]) -> Result<(), SvsmReqError> {
            buf.fill(self.val);
            Ok(())
        }
    }

    #[test]
    fn test_mock_rand() {
        let mut rand = MockRand { val: 0x7F };
        let mut buf = [0u8; 10];
        rand.fill_bytes(&mut buf).unwrap();
        assert_eq!(buf, [0x7F; 10]);
    }

    #[test]
    fn test_google_rsa_signing_template() {
        let mut rand = MockRand { val: 0x5A };
        let template = google_rsa_signing_template(&mut rand).unwrap();

        // Expected size: GOOGLE_RSA_SIGNING_TEMPLATE (22) + unique size field (2) + unique data (256) = 280
        assert_eq!(template.len(), 280);
        // Unique size should be 0x0100 in big-endian
        assert_eq!(template[22], 0x01);
        assert_eq!(template[23], 0x00);
        // Modulus unique bytes should all be 0x5A (from MockRand)
        for i in 24..280 {
            assert_eq!(template[i], 0x5A);
        }
    }

    #[test]
    fn test_google_ecc_signing_template() {
        let mut rand = MockRand { val: 0x3C };
        let template = google_ecc_signing_template(&mut rand).unwrap();

        // Expected size: GOOGLE_ECC_SIGNING_TEMPLATE (20)
        //   + X size (2) + X data (32)
        //   + Y size (2) + Y data (32) = 88
        assert_eq!(template.len(), 88);
        // X coord size: 32 (0x0020)
        assert_eq!(template[20], 0x00);
        assert_eq!(template[21], 0x20);
        // Y coord size: 32 (0x0020) at offset 20 + 2 + 32 = 54
        assert_eq!(template[54], 0x00);
        assert_eq!(template[55], 0x20);
        // Coordinates should be populated with 0x3C
        for i in 22..54 {
            assert_eq!(template[i], 0x3C);
        }
        for i in 56..88 {
            assert_eq!(template[i], 0x3C);
        }
    }
}
