pub fn prepare_report_data(input: &[u8]) -> [u8; 64] {
    let mut data = [0u8; 64];
    let len = input.len().min(64);
    data[..len].copy_from_slice(&input[..len]);
    data
}
