use crate::{AttestationData, AttestationProvider, utils::prepare_report_data};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use reqwest::blocking::Client;
use serde_json::json;
use std::ptr;
use std::slice;
use svm_common::{SvmError, SvmResult};

#[allow(non_upper_case_globals)]
#[allow(non_camel_case_types)]
#[allow(non_snake_case)]
#[allow(dead_code)]
mod ffi {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

const PCCS_URL: &str = "https://pccs.scrtlabs.com/dcap-tools/quote-parse";

pub struct IntelTdxProvider;

impl AttestationProvider for IntelTdxProvider {
    fn get_attestation(&self, report_data: &[u8]) -> SvmResult<AttestationData> {
        let report_data_array = prepare_report_data(report_data);
        let tdx_report_data = ffi::tdx_report_data_t {
            d: report_data_array,
        };

        let mut selected_id = ffi::tdx_uuid_t { d: [0; 16] };
        let mut p_quote: *mut u8 = ptr::null_mut();
        let mut quote_size: u32 = 0;

        let ret = unsafe {
            ffi::tdx_att_get_quote(
                &tdx_report_data,
                ptr::null(),
                0,
                &mut selected_id,
                &mut p_quote,
                &mut quote_size,
                0,
            )
        };

        if ret != 0 {
            return Err(SvmError::Attestation(format!(
                "tdx_att_get_quote failed with error code: {}",
                ret
            )));
        }

        if p_quote.is_null() || quote_size == 0 {
            return Err(SvmError::Attestation(
                "tdx_att_get_quote returned success but quote was empty".to_string(),
            ));
        }

        let quote_vec = unsafe { slice::from_raw_parts(p_quote, quote_size as usize).to_vec() };

        unsafe {
            ffi::tdx_att_free_quote(p_quote);
        }

        let quote_b64 = BASE64.encode(&quote_vec);
        let client = Client::new();
        let res = client
            .post(PCCS_URL)
            .header("Content-Type", "application/json")
            .json(&json!({
                "quote": quote_b64
            }))
            .send()
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        let response_json: serde_json::Value = res
            .json()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;

        let collateral = response_json["collateral"]
            .as_str()
            .map(|s| s.as_bytes().to_vec());

        Ok(AttestationData::IntelTdx {
            quote: quote_vec,
            collateral,
        })
    }
}
