pub const DEFAULT_CONFIG_PATH: &str = "/mnt/config/secret-vm.json";

pub const TDX_DEVICE_PATH: &str = "/dev/tdx_guest";
pub const SEV_DEVICE_PATH: &str = "/dev/sev_guest";

pub const NVIDIA_CTK_CONFIG: &str = "/etc/nvidia-container-runtime/config.toml";
pub const NVIDIA_SMI_CMD: &str = "nvidia-smi";
pub const NVIDIA_CTK_CMD: &str = "nvidia-ctk";
pub const DOCKER_CMD: &str = "docker";

pub const FS_MOUNT_POINT: &str = "/mnt/secure";
pub const DOCKER_WORKDIR: &str = "/mnt/secure/docker_wd";
pub const CERT_DIR: &str = "/mnt/secure/cert";
pub const DOCKER_CONFIG_PATH: &str = "/etc/docker/daemon.json";
pub const DEFAULT_DNS_PRIMARY: &str = "8.8.8.8";
pub const DEFAULT_DNS_SECONDARY: &str = "1.1.1.1";

pub const TDX_ATTEST_PORT: u16 = 4050;

