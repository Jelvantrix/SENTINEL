//! USB/removable device forensics — reconstructs device connection history.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbDeviceRecord {
    pub vendor_id: String,
    pub product_id: String,
    pub serial_number: Option<String>,
    pub device_name: String,
    pub device_class: UsbDeviceClass,
    pub first_connected: Option<DateTime<Utc>>,
    pub last_connected: Option<DateTime<Utc>>,
    pub drive_letter: Option<String>,
    pub mount_point: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UsbDeviceClass {
    MassStorage, HumanInterface, Audio, Video, Wireless, Printer, Hub, Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewDeviceAlert {
    pub device: UsbDeviceRecord,
    pub alert_type: UsbAlertType,
    pub confidence: f64,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UsbAlertType {
    NewDevice, AfterHours, MassStorageOnHardened, UnknownVendor,
}

pub struct UsbForensics;

impl UsbForensics {
    pub fn new() -> Self { Self }

    /// Detect new devices not in baseline.
    pub fn detect_new_devices(
        &self,
        baseline: &[UsbDeviceRecord],
        current: &[UsbDeviceRecord],
    ) -> Vec<NewDeviceAlert> {
        let baseline_serials: std::collections::HashSet<Option<&str>> = baseline.iter()
            .map(|d| d.serial_number.as_deref())
            .collect();

        current.iter()
            .filter(|d| !baseline_serials.contains(&d.serial_number.as_deref()))
            .map(|d| NewDeviceAlert {
                device: d.clone(),
                alert_type: UsbAlertType::NewDevice,
                confidence: 0.7,
                description: format!("New USB device detected: {} ({}:{})",
                    d.device_name, d.vendor_id, d.product_id),
            })
            .collect()
    }

    /// Parse Linux syslog USB entries.
    pub fn parse_syslog_usb(&self, line: &str) -> Option<UsbDeviceRecord> {
        if !line.contains("usb") || !line.contains("New USB device found") {
            return None;
        }
        let vid = extract_field(line, "idVendor=");
        let pid = extract_field(line, "idProduct=");

        Some(UsbDeviceRecord {
            vendor_id: vid.unwrap_or_default(),
            product_id: pid.unwrap_or_default(),
            serial_number: extract_field(line, "SerialNumber:"),
            device_name: extract_field(line, "Product:").unwrap_or_else(|| "Unknown".to_string()),
            device_class: UsbDeviceClass::Unknown,
            first_connected: None,
            last_connected: None,
            drive_letter: None,
            mount_point: None,
        })
    }
}

impl Default for UsbForensics {
    fn default() -> Self { Self::new() }
}

fn extract_field(line: &str, prefix: &str) -> Option<String> {
    line.find(prefix).map(|pos| {
        let start = pos + prefix.len();
        let rest = &line[start..];
        let end = rest.find(|c: char| c == ',' || c == ' ' || c == '\n').unwrap_or(rest.len());
        rest[..end].trim().to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_new_devices() {
        let forensics = UsbForensics::new();
        let baseline = vec![UsbDeviceRecord {
            vendor_id: "0781".to_string(), product_id: "5567".to_string(),
            serial_number: Some("ABC123".to_string()),
            device_name: "Cruzer".to_string(),
            device_class: UsbDeviceClass::MassStorage,
            first_connected: None, last_connected: None,
            drive_letter: None, mount_point: None,
        }];
        let current = vec![
            baseline[0].clone(),
            UsbDeviceRecord {
                vendor_id: "0bda".to_string(), product_id: "8153".to_string(),
                serial_number: Some("DEF456".to_string()),
                device_name: "USB Ethernet".to_string(),
                device_class: UsbDeviceClass::Unknown,
                first_connected: None, last_connected: None,
                drive_letter: None, mount_point: None,
            },
        ];
        let alerts = forensics.detect_new_devices(&baseline, &current);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].alert_type, UsbAlertType::NewDevice);
    }
}
