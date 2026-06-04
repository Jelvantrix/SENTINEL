use serde::{Deserialize, Serialize};

/// Fingerprint protection configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintProtection {
    pub canvas_noise: bool,
    pub webgl_masking: bool,
    pub font_enumeration_block: bool,
    pub audio_context_noise: bool,
    pub screen_resolution_spoof: bool,
    pub timezone_masking: bool,
    pub language_normalization: bool,
    pub plugin_enumeration_block: bool,
    pub battery_api_block: bool,
    pub bluetooth_api_block: bool,
    pub usb_api_block: bool,
    pub gamepad_api_block: bool,
    pub speech_api_block: bool,
    pub media_devices_block: bool,
    pub hardware_concurrency_spoof: bool,
    pub device_memory_spoof: bool,
}

impl Default for FingerprintProtection {
    fn default() -> Self {
        Self {
            canvas_noise: true,
            webgl_masking: true,
            font_enumeration_block: true,
            audio_context_noise: true,
            screen_resolution_spoof: true,
            timezone_masking: true,
            language_normalization: true,
            plugin_enumeration_block: true,
            battery_api_block: true,
            bluetooth_api_block: true,
            usb_api_block: true,
            gamepad_api_block: true,
            speech_api_block: true,
            media_devices_block: true,
            hardware_concurrency_spoof: true,
            device_memory_spoof: true,
        }
    }
}

impl FingerprintProtection {
    pub fn protections_enabled(&self) -> usize {
        let checks: Vec<bool> = vec![
            self.canvas_noise, self.webgl_masking, self.font_enumeration_block,
            self.audio_context_noise, self.screen_resolution_spoof, self.timezone_masking,
            self.language_normalization, self.plugin_enumeration_block, self.battery_api_block,
            self.bluetooth_api_block, self.usb_api_block, self.gamepad_api_block,
            self.speech_api_block, self.media_devices_block, self.hardware_concurrency_spoof,
            self.device_memory_spoof,
        ];
        checks.into_iter().filter(|&c| c).count()
    }
}

/// User agent rotation pool
pub const USER_AGENT_POOL: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
];

pub fn random_user_agent() -> &'static str {
    USER_AGENT_POOL[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_protection() {
        let fp = FingerprintProtection::default();
        assert_eq!(fp.protections_enabled(), 16);
    }

    #[test]
    fn test_user_agent_pool() {
        assert!(USER_AGENT_POOL.len() >= 8);
        assert!(random_user_agent().contains("Mozilla"));
    }
}
