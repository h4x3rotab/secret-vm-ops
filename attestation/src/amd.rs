use crate::{AttestationData, AttestationProvider}; //, utils::prepare_report_data};
// use std::fs::File;
// use std::os::unix::io::AsRawFd;
use svm_common::SvmResult;

pub struct AmdSevProvider;

/*
const SNP_GET_REPORT: u64 = 0xc0405300;
const DEVICE_PATH: &str = "/dev/sev";

#[repr(C, packed)]
struct SnpReportReq {
    user_data: [u8; 64],
    vmpl: u32,
    rsvd: [u8; 28],
}

#[repr(C, packed)]
struct SnpReportResp {
    data: [u8; 4000],
    len: u32,
    rsvd: [u8; 28],
}

#[repr(C, packed)]
struct SnpGuestRequestIoctl {
    msg_version: u8,
    req_type: u8,
    rsvd: [u8; 6],
    req_data: u64,
    resp_data: u64,
    fw_err: u64,
}

*/
impl AttestationProvider for AmdSevProvider {
    fn get_attestation(&self, report_data: &[u8]) -> SvmResult<AttestationData> {
        /*
                let file = File::open(DEVICE_PATH)?;
                let fd = file.as_raw_fd();

                let mut data_array = prepare_report_data(report_data);

                #[repr(C)]
                struct SnpGuestRequest {
                    req_msg_type: u8,
                    rsp_msg_type: u8,
                    msg_version: u8,
                    request_len: u16,
                    response_len: u16,
                    request_paddr: u64,
                    response_paddr: u64,
                    error: u32,
                }

        */
        Ok(AttestationData::AmdSev {
            report: vec![0u8; 1184],
        })
    }
}
