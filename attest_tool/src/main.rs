use std::env;
use std::fs;
use std::path::Path;

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let mut clean_s = s.trim().to_string();

    if clean_s.starts_with("0x") || clean_s.starts_with("0X") {
        clean_s = clean_s[2..].to_string();
    }

    clean_s.retain(|c| c.is_ascii_hexdigit());

    if !clean_s.len().is_multiple_of(2) {
        clean_s.insert(0, '0');
    }

    (0..clean_s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean_s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn pad_right(mut data: Vec<u8>, target_len: usize) -> Vec<u8> {
    if data.len() < target_len {
        data.resize(target_len, 0);
    } else {
        data.truncate(target_len); // If it's too long, truncate it
    }
    data
}

fn print_hex(name: &str, data: &[u8]) {
    if !name.is_empty() {
        print!("{:<10}: ", name);
    }
    for b in data {
        print!("{:02x}", b);
    }
    println!();
}

fn get_quote(report_data: &[u8]) -> Result<Vec<u8>, String> {
    let tsm_dir = "/sys/kernel/config/tsm/report/attest_tool";

    if Path::new(tsm_dir).exists() {
        let _ = fs::remove_dir(tsm_dir);
    }
    fs::create_dir(tsm_dir).map_err(|e| format!("Failed to create TSM dir: {}", e))?;

    fs::write(format!("{}/inblob", tsm_dir), report_data)
        .map_err(|e| format!("Failed to write inblob: {}", e))?;

    let outblob = fs::read(format!("{}/outblob", tsm_dir))
        .map_err(|e| format!("Failed to read outblob: {}", e))?;

    let _ = fs::remove_dir(tsm_dir);

    Ok(outblob)
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() < 2 {
        println!("Usage:");
        println!("  {} report", args[0]);
        println!("  {} extendrt <rtmr_index> <hexdata>", args[0]);
        println!("  {} attest <reportData_hex>", args[0]);
        return;
    }

    match args[1].as_str() {
        "report" => {
            let empty_data = vec![0u8; 64];
            let quote = get_quote(&empty_data).expect("Failed to get report");

            if quote.len() < 960 {
                eprintln!(
                    "Quote is too short to parse (Length: {} bytes)",
                    quote.len()
                );
                return;
            }

            print_hex("TCB_SVN", &quote[48..64]);
            print_hex("MRSEAM", &quote[64..112]);
            print_hex("MRTD", &quote[184..232]);
            print_hex("RTMR0", &quote[376..424]);
            print_hex("RTMR1", &quote[424..472]);
            print_hex("RTMR2", &quote[472..520]);
            print_hex("RTMR3", &quote[520..568]);
        }

        "extendrt" => {
            if args.len() < 4 {
                println!("Usage: {} extendrt <rtmr_index> <hex_data>", args[0]);
                return;
            }
            let rtmr_idx = &args[2];
            let hex_data = args[3].trim();

            let raw_bytes = decode_hex(hex_data).expect("Invalid hex string");
            let padded_data = pad_right(raw_bytes, 48);

            let rtmr_path = format!(
                "/sys/class/misc/tdx_guest/measurements/rtmr{}:sha384",
                rtmr_idx
            );

            match fs::write(&rtmr_path, &padded_data) {
                Ok(_) => println!("Successfully extended RTMR{} with 48 bytes.", rtmr_idx),
                Err(e) => eprintln!("Failed to extend {}: {}", rtmr_path, e),
            }
        }

        "attest" => {
            if args.len() < 3 {
                println!("Usage: {} attest <report_data_hex>", args[0]);
                return;
            }
            let hex_data = args[2].trim();

            let raw_bytes = decode_hex(hex_data).expect("Invalid hex string");
            let padded_data = pad_right(raw_bytes, 64);

            let quote = get_quote(&padded_data).expect("Failed to get quote");

            print_hex("", &quote);
        }

        _ => {
            println!("Unknown command: {}", args[1]);
        }
    }
}
