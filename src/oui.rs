/// Offline IEEE MAC OUI vendor lookup & randomized/private MAC detection.
/// Zero external dependencies, zero network calls.

pub fn is_randomized_mac(mac: &str) -> bool {
    let first = match mac.split(':').next().and_then(|h| u8::from_str_radix(h, 16).ok()) {
        Some(v) => v,
        None => return false,
    };
    // Locally administered bit (bit 1 of first octet) and unicast (bit 0 == 0)
    (first & 0x02) != 0 && (first & 0x01) == 0
}

pub fn lookup_vendor(mac: &str) -> String {
    let norm = mac.trim().to_ascii_lowercase();
    let prefix: String = norm
        .split(':')
        .take(3)
        .collect::<Vec<_>>()
        .join(":");
    if prefix.len() != 8 {
        return String::new();
    }

    if let Some(v) = oui_table(&prefix) {
        return v.to_string();
    }
    if is_randomized_mac(&norm) {
        return "Private / Randomized MAC".to_string();
    }
    String::new()
}

/// Infer a sensible default device category from hostname + vendor when no manual tag is set.
pub fn infer_category(hostname: &str, vendor: &str) -> &'static str {
    let h = hostname.to_ascii_lowercase();
    let v = vendor.to_ascii_lowercase();
    if h.contains("router") || h.contains("ap") || h.contains("switch") || v.contains("gl.inet") || v.contains("ubiquiti") {
        return "infra";
    }
    if h.contains("xbox") || h.contains("playstation") || h.contains("ps5") || h.contains("nintendo") || h.contains("switch") {
        return "console";
    }
    if h.contains("iphone") || h.contains("pixel") || h.contains("galaxy") || h.contains("android") || h.contains("ipad") {
        return "phone";
    }
    if h.contains("macbook") || h.contains("laptop") || h.contains("lowkast") || h.contains("desktop") || h.contains("win-") || h.contains("pc") {
        return "computer";
    }
    if h.contains("media") || h.contains("roku") || h.contains("appletv") || h.contains("chromecast") || h.contains("tv") || h.contains("sonos") {
        return "media";
    }
    if h.contains("nest") || h.contains("thermostat") || h.contains("refrigerator") || h.contains("google-home")
        || h.contains("ring") || h.contains("brw") || h.contains("printer") || h.contains("cam")
        || h.contains("plug") || h.contains("bulb") || h.contains("esp") || h.contains("wlan0")
        || v.contains("tuya") || v.contains("espressif") || v.contains("brother") || v.contains("nest")
    {
        return "iot";
    }
    "other"
}

fn oui_table(prefix: &str) -> Option<&'static str> {
    match prefix {
        // Networking / Infra
        "94:83:c4" => Some("GL.iNet"),
        "f0:72:ea" | "3c:8d:20" | "1c:f2:9a" | "cc:f4:11" | "e4:f0:42" | "44:bb:3b" | "54:60:09" | "f4:f5:d8" | "d8:eb:46" => Some("Google / Nest"),
        "1c:53:f9" | "3c:31:74" | "18:b4:30" | "64:16:66" => Some("Google Nest"),
        "dc:a6:32" | "e4:5f:01" | "28:cd:c1" | "b8:27:eb" | "2c:cf:67" => Some("Raspberry Pi"),
        "78:8a:20" | "fc:ec:da" | "24:5a:4c" | "e0:63:da" | "68:d7:9a" => Some("Ubiquiti"),
        "50:c7:bf" | "b0:be:76" | "98:da:c4" | "1c:61:b4" | "e8:48:b8" => Some("TP-Link"),
        "c0:e3:50" | "00:e0:4c" | "52:54:00" => Some("Linux / PC NIC"),
        // Computers / NICs
        "70:08:10" | "98:59:7a" | "8c:c6:81" | "a4:5e:60" | "3c:22:fb" | "48:2c:a0" | "7c:2a:31" | "d4:3d:7e" => Some("Intel"),
        "b8:f8:62" | "a4:83:e7" | "f0:18:98" | "38:f9:d3" | "ac:de:48" | "d0:81:7a" | "88:66:5a" | "60:f8:1d" => Some("Apple"),
        // Phones / Appliances / TVs
        "bc:45:5b" | "40:ca:63" | "cc:07:ab" | "84:25:db" | "f4:42:8f" | "a0:cc:2b" | "34:14:5f" => Some("Samsung"),
        "a8:8c:3e" | "98:5f:d3" | "28:18:78" | "7c:1e:52" | "c8:3f:26" | "00:50:f2" => Some("Microsoft / Xbox"),
        // IoT / Printers / Smart Home
        "5c:e7:53" => Some("Smart Home / IoT"),
        "10:5a:17" | "d8:f1:5b" | "7c:f6:66" | "50:8a:06" | "a0:92:08" => Some("Tuya / SmartLife"),
        "60:6d:c7" | "00:1b:a9" | "30:05:5c" | "b4:22:00" => Some("Brother"),
        "40:d1:33" | "24:6f:28" | "30:ae:a4" | "84:cc:a8" | "a4:cf:12" | "cc:50:e3" | "ec:62:60" => Some("Espressif / IoT"),
        "34:d2:70" | "fc:65:de" | "68:54:fd" | "44:65:0d" | "74:c2:46" => Some("Amazon / Ring"),
        "b8:3e:59" | "d8:31:34" | "ac:3a:7a" | "c8:3a:6b" => Some("Roku"),
        "5c:aa:fd" | "b8:e9:37" | "94:9f:3e" | "34:7e:5c" => Some("Sonos"),
        "00:04:4b" | "48:b0:2d" => Some("NVIDIA"),
        "bc:60:a7" | "70:9e:29" | "f8:46:1c" => Some("Sony"),
        "a8:23:fe" | "64:bc:0c" | "c4:36:6c" => Some("LG"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_oui_and_randomized() {
        assert_eq!(lookup_vendor("94:83:c4:ef:08:6e"), "GL.iNet");
        assert!(!is_randomized_mac("94:83:c4:ef:08:6e"));
        assert!(is_randomized_mac("c6:89:d1:37:7c:c0"));
        assert!(is_randomized_mac("f2:b3:3d:50:05:27"));
        assert_eq!(lookup_vendor("f2:b3:3d:50:05:27"), "Private / Randomized MAC");
        assert_eq!(infer_category("XBOX", "Microsoft / Xbox"), "console");
        assert_eq!(infer_category("Samsung-Refrigerator", "Samsung"), "iot");
    }
}
