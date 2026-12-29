use super::read;
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read},
    net::Ipv6Addr,
    path::Path,
};

const LABEL_BYTES: usize = 128;

#[derive(Default)]
pub(super) struct HardwareLabels {
    identifiers: BTreeSet<String>,
}

impl HardwareLabels {
    pub(super) fn local() -> Self {
        let mut labels = Self::default();
        labels.remember_dmi(Path::new("/sys/class/dmi/id"));
        for path in ["/proc/sys/kernel/hostname", "/etc/machine-id"] {
            if let Ok(value) = read(path, LABEL_BYTES + 2) {
                labels.remember(&value);
            }
        }
        if let Ok(entries) = fs::read_dir("/sys/class/net") {
            for entry in entries.take(128).flatten() {
                if let Ok(value) = read(entry.path().join("address"), LABEL_BYTES + 2) {
                    labels.remember(&value);
                }
            }
        }
        labels
    }

    fn remember_dmi(&mut self, path: &Path) {
        let read_field = |name| read(path.join(name), LABEL_BYTES + 2).ok();
        for name in [
            "product_serial",
            "product_uuid",
            "board_serial",
            "chassis_serial",
        ] {
            if let Some(value) = read_field(name) {
                self.remember(&value);
            }
        }

        let vendor = read_field("sys_vendor");
        let product = read_field("product_name");
        for name in ["board_asset_tag", "chassis_asset_tag"] {
            if let Some(value) = read_field(name)
                && let Some(tag) = printable(&value)
                && ![vendor.as_deref(), product.as_deref()]
                    .into_iter()
                    .flatten()
                    .filter_map(printable)
                    .any(|label| label.eq_ignore_ascii_case(tag))
            {
                self.remember(tag);
            }
        }
    }

    pub(super) fn remember(&mut self, value: &str) {
        if let Some(value) = printable(value) {
            self.identifiers.insert(value.to_ascii_lowercase());
        }
    }

    pub(super) fn read_visible(&self, path: impl AsRef<Path>) -> io::Result<Option<String>> {
        read_label(path, |raw| self.visible(raw))
    }

    pub(super) fn read_kernel(&self, path: impl AsRef<Path>) -> io::Result<Option<String>> {
        read_label(path, |raw| self.kernel(raw))
    }

    pub(super) fn visible<'a>(&self, raw: &'a str) -> Option<&'a str> {
        let value = printable(raw)?;
        (!address_like(value.as_bytes()) && !self.contains_identifier(value)).then_some(value)
    }

    fn kernel<'a>(&self, raw: &'a str) -> Option<&'a str> {
        let value = printable(raw)?;
        let Some(flavour) = kernel_flavour(value) else {
            return self.visible(value);
        };
        if self.contains_identifier(value)
            || flavour.is_some_and(|name| self.visible(name).is_none())
        {
            return None;
        }
        Some(value)
    }

    fn contains_identifier(&self, value: &str) -> bool {
        let lower = value.to_ascii_lowercase();
        self.identifiers.iter().any(|identity| {
            lower == *identity
                || (identity.len() >= 6
                    && lower.match_indices(identity).any(|(offset, _)| {
                        let left = byte_before(lower.as_bytes(), offset);
                        let right = lower.as_bytes().get(offset + identity.len()).copied();
                        left.is_none_or(|b| !b.is_ascii_alphanumeric())
                            && right.is_none_or(|b| !b.is_ascii_alphanumeric())
                    }))
        })
    }
}

fn read_label(
    path: impl AsRef<Path>,
    visible: impl FnOnce(&str) -> Option<&str>,
) -> io::Result<Option<String>> {
    const SOURCE_BYTES: usize = 4096;
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(SOURCE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > SOURCE_BYTES {
        return Ok(None);
    }
    Ok(std::str::from_utf8(&bytes)
        .ok()
        .and_then(visible)
        .map(str::to_owned))
}

// Linux distributors commonly use N.N.N-ABI[-flavour]. Only the numeric
// prefix is exempt from the address check, and only in the kernel field.
fn kernel_flavour(value: &str) -> Option<Option<&str>> {
    let mut parts = value.splitn(3, '-');
    let mut release = parts.next()?.split('.');
    let abi = parts.next()?;
    let number = |part: &str, max| {
        !part.is_empty() && part.len() <= max && part.bytes().all(|b| b.is_ascii_digit())
    };
    if (0..3).all(|_| release.next().is_some_and(|part| number(part, 3)))
        && release.next().is_none()
        && number(abi, 5)
    {
        Some(parts.next())
    } else {
        None
    }
}

fn printable(raw: &str) -> Option<&str> {
    // Sysfs and procfs append a newline. Reject control characters within the value.
    let raw = raw.strip_suffix('\n').unwrap_or(raw);
    let value = raw.trim_matches(' ');
    (!value.is_empty()
        && value.len() <= LABEL_BYTES
        && value.bytes().all(|b| (b' '..=b'~').contains(&b)))
    .then_some(value)
}

fn byte_before(bytes: &[u8], offset: usize) -> Option<u8> {
    bytes.get(offset.checked_sub(1)?).copied()
}

fn separator(b: u8) -> bool {
    b".-_: ".contains(&b)
}

fn address_like(bytes: &[u8]) -> bool {
    bytes
        .windows(12)
        .any(|window| window.iter().all(u8::is_ascii_hexdigit))
        || grouped_mac(bytes, 6, 2)
        || grouped_mac(bytes, 3, 4)
        || ipv4_like(bytes)
        || ipv6_like(bytes)
}

fn grouped_mac(bytes: &[u8], groups: usize, width: usize) -> bool {
    bytes.windows(groups * (width + 1) - 1).any(|window| {
        window.chunks(width + 1).all(|group| {
            group[..width].iter().all(u8::is_ascii_hexdigit)
                && group
                    .get(width)
                    .is_none_or(|&delimiter| separator(delimiter))
        })
    })
}

fn ipv4_like(bytes: &[u8]) -> bool {
    let mut runs = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if !bytes[at].is_ascii_digit() {
            at += 1;
            continue;
        }
        let start = at;
        while at < bytes.len() && bytes[at].is_ascii_digit() {
            at += 1;
        }
        let run = &bytes[start..at];
        let bounded = byte_before(bytes, start).is_none_or(|b| !b.is_ascii_alphanumeric())
            && bytes.get(at).is_none_or(|b| !b.is_ascii_alphanumeric());
        let before = &bytes[..start];
        let before = if before.last().is_some_and(|&byte| separator(byte)) {
            &before[..before.len() - 1]
        } else {
            before
        };
        let ip_prefix = before.len() >= 2
            && before[before.len() - 2..].eq_ignore_ascii_case(b"ip")
            && byte_before(before, before.len() - 2).is_none_or(|b| !b.is_ascii_alphanumeric());
        // Short packed numbers are also common model and kernel build numbers.
        let minimum = if ip_prefix {
            4
        } else if bounded {
            6
        } else {
            7
        };
        if run.len() >= minimum && packed_ipv4(run, 4) {
            return true;
        }
        runs.push((start, at));
    }
    runs.windows(4).any(|parts| {
        parts.iter().all(|&(start, end)| octet(&bytes[start..end]))
            && parts.windows(2).all(|pair| {
                let gap = &bytes[pair[0].1..pair[1].0];
                gap.len() == 1 && separator(gap[0])
            })
    })
}

fn octet(bytes: &[u8]) -> bool {
    (1..=3).contains(&bytes.len())
        && std::str::from_utf8(bytes).is_ok_and(|text| text.parse::<u8>().is_ok())
}

fn packed_ipv4(bytes: &[u8], remaining: usize) -> bool {
    if remaining == 0 {
        return bytes.is_empty();
    }
    if !(remaining..=remaining * 3).contains(&bytes.len()) {
        return false;
    }
    (1..=bytes.len().min(3))
        .any(|width| octet(&bytes[..width]) && packed_ipv4(&bytes[width..], remaining - 1))
}

fn ipv6_like(bytes: &[u8]) -> bool {
    let mut normalized = [0; 39]; // Eight groups with seven separators.
    for start in 0..bytes.len() {
        let mut separators = 0;
        let mut hex = false;
        for (index, &b) in bytes[start..].iter().take(normalized.len()).enumerate() {
            if separator(b) {
                if let Some(previous) = index.checked_sub(1).map(|at| bytes[start + at])
                    && separator(previous)
                    && (previous == b' ') != (b == b' ')
                    && (!hex
                        || !bytes
                            .get(start + index + 1)
                            .is_some_and(u8::is_ascii_hexdigit))
                {
                    // Mixed whitespace and punctuation need a group on
                    // either side to count as an IPv6 compression marker.
                    break;
                }
                normalized[index] = b':';
                separators += 1;
            } else if b.is_ascii_hexdigit() {
                normalized[index] = b;
                hex = true;
            } else {
                break;
            }
            if hex
                && separators >= 2
                && std::str::from_utf8(&normalized[..=index])
                    .is_ok_and(|value| value.parse::<Ipv6Addr>().is_ok())
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assessment::names::generated_addresses;

    #[test]
    fn manufacturer_model_and_release_labels_are_preserved() {
        let labels = HardwareLabels::default();
        let hardware_models = [
            "Intel(R) Xeon(R) Platinum 8488C",
            "Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz",
            "Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz",
            "Intel(R) Xeon(R) CPU E5-2697 v4 @ 2.30GHz",
            "Intel(R) Core(TM) i9-14900K",
            "AMD EPYC 9654 96-Core Processor",
            "AMD EPYC 7543 32-Core Processor",
            "AMD EPYC 7713 64-Core Processor",
            "AMD EPYC 9374F 32-Core Processor",
            "AMD Ryzen 9 7950X 16-Core Processor",
            "Dell PowerEdge R760",
            "PowerEdge R650",
            "PowerEdge R660",
            "PowerEdge R740xd",
            "PowerEdge R750",
            "HPE ProLiant DL380 Gen10 Plus",
            "ProLiant DL360 Gen11",
            "Lenovo ThinkSystem SR650 V3",
            "ThinkSystem SR630 V2",
            "Cisco UCS C240 M6",
            "Fujitsu PRIMERGY RX2540 M6",
            "MZQL23T8HCLS-00A07",
            "SAMSUNG MZ7L3960HCJR-00A07",
            "SAMSUNG MZVL21T0HCLR-00A00",
            "Micron 7450 PRO",
            "Micron 7300 PRO",
            "INTEL SSDPF2KX076TZ01",
            "INTEL SSDSC2KB038TZ01",
            "KIOXIA KCDY1RUG3T84",
            "KIOXIA KCM61RUL3T84",
            "TOSHIBA MG09ACA18TE",
            "SEAGATE ST18000NM000J",
            "HGST HUS726060AL5210",
            "AS -1114S-WN10RT",
            "AS -2124US-TNRP",
            "ThinkSystem SR650 -[7X06CTO1WW]-",
            "System x3650 M5 -[5462AC1]-",
        ];
        assert!(hardware_models.len() >= 25);
        for model in hardware_models {
            assert_eq!(labels.visible(model), Some(model), "{model}");
        }
        for label in [
            "GenuineIntel",
            "AuthenticAMD",
            "Dell Inc.",
            "Hewlett Packard Enterprise",
            "6.8.0-1021-aws",
            "8.0.0-1021",
            "ubuntu",
            "24.04",
            "debian",
            "13.0",
        ] {
            assert_eq!(labels.visible(label), Some(label), "{label}");
        }
        assert_eq!(
            labels.visible("  PowerEdge R760  \n"),
            Some("PowerEdge R760")
        );
        assert_eq!(labels.visible(&"Z".repeat(128)).map(str::len), Some(128));
    }

    #[test]
    fn hostile_hardware_labels_are_refused_as_a_whole() {
        let labels = HardwareLabels::default();
        for raw in [
            "PowerEdge R760\nextra",
            "PowerEdge\tR760",
            "PowerEdge étiquette",
            "\x1b[31mPowerEdge R760",
            "CPU at 192.0.2.10",
            "Model-192_0_2_10",
            "Factory-192-0-2-10",
            "192.0.2-10",
            "address 2001:db8::1",
            "address 2001-db8--1",
            "address 2001_db8--1",
            "address 2001 db8  1",
            "address 2001- db8",
            "address 2001: db8",
            "address --1",
            "MAC prefix_02_11_22_33_44_55_suffix",
            "MAC prefix-0211.2233.4455-suffix",
            "MAC prefix021122334455suffix",
            "model-ip1920210",
            "model-iP-10005",
            "",
        ] {
            assert_eq!(labels.visible(raw), None, "{raw:?}");
        }
        assert_eq!(labels.visible(&"Z".repeat(129)), None);
    }

    #[test]
    fn distribution_kernel_releases_keep_the_safe_abi_and_flavour() {
        let mut labels = HardwareLabels::default();
        labels.remember("fixture-hostname");
        labels.remember("node");
        let cases = [
            "6.8.0-45-generic",
            "6.8.0-90-generic",
            "6.14.0-37-generic",
            "6.1.0-28-amd64",
            "6.8.12-4-pve",
            "6.8.0-1021-aws",
            "8.0.0-1021",
            "6.8.0-45",
            "6.8.0+",
        ];
        let temp = tempfile::tempdir().unwrap();
        let release = temp.path().join("osrelease");
        for text in cases {
            fs::write(&release, format!("{text}\n")).unwrap();
            assert_eq!(labels.read_kernel(&release).unwrap().as_deref(), Some(text));
        }
        for text in [
            "6.8.0-45-fixture-hostname",
            "6.8.0-45-generic-fixture-hostname",
            "6.8.0-45-node",
            "6.8.0-45-192.0.2.10",
            "6.8.0-45-192.0.2-10",
            "6.8.0-45-2001_db8--1",
            "6.8.0-45-::1",
            "6.8.0-45-02-11-22-33-44-55",
            "6.8.0-45-generic\nmalicious",
        ] {
            assert_eq!(labels.kernel(text), None, "{text:?}");
        }
        assert_eq!(labels.visible("6.8.0-45-generic"), None);
    }

    #[test]
    fn asset_tags_equal_to_the_dmi_vendor_or_product_are_ignored() {
        let fixture = tempfile::tempdir().unwrap();
        for (file, contents) in [
            ("sys_vendor", "Amazon EC2\n"),
            ("product_name", "Fixture Server\n"),
            ("board_asset_tag", " amazon EC2 \n"),
            ("chassis_asset_tag", "Fixture Server\n"),
        ] {
            fs::write(fixture.path().join(file), contents).unwrap();
        }
        let mut labels = HardwareLabels::default();
        labels.remember_dmi(fixture.path());
        assert_eq!(labels.visible("Amazon EC2"), Some("Amazon EC2"));
        assert_eq!(labels.visible("Fixture Server"), Some("Fixture Server"));

        fs::write(
            fixture.path().join("board_asset_tag"),
            "private fixture tag\n",
        )
        .unwrap();
        fs::write(fixture.path().join("product_serial"), "Amazon EC2\n").unwrap();
        labels.remember_dmi(fixture.path());
        assert_eq!(labels.visible("Amazon EC2"), None);
        assert_eq!(labels.visible("Model private fixture tag"), None);
        labels.remember("Fixture Server");
        assert_eq!(labels.visible("Fixture Server"), None);
    }

    #[test]
    fn unreadable_label_bytes_are_refused_without_a_file_read_error() {
        let labels = HardwareLabels::default();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("label");
        fs::write(&path, b"Vendor \xff").unwrap();
        assert_eq!(labels.read_visible(&path).unwrap(), None);
        fs::write(&path, "Z".repeat(4096)).unwrap();
        assert_eq!(labels.read_visible(&path).unwrap(), None);
        fs::write(&path, "Dell Inc.\n").unwrap();
        assert_eq!(
            labels.read_visible(&path).unwrap().as_deref(),
            Some("Dell Inc.")
        );
        fs::remove_file(&path).unwrap();
        assert_eq!(
            labels.read_visible(&path).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn local_identity_labels_are_refused_without_disclosing_their_values() {
        let mut labels = HardwareLabels::default();
        for id in [
            "fixtureSerial",
            "fixtureAsset",
            "fixture-hostname",
            "fixture-uuid",
        ] {
            labels.remember(id);
            assert_eq!(labels.visible(&id.to_ascii_uppercase()), None);
            assert_eq!(labels.visible(&format!("PowerEdge {id}")), None);
        }
        labels.remember("   ");
        assert_eq!(labels.visible("PowerEdge R760"), Some("PowerEdge R760"));
    }

    #[test]
    fn generated_address_forms_are_refused_inside_hardware_labels() {
        let mut entropy = 0x95a4_28cd_4afe_2e13_u64;
        for _ in 0..128 {
            entropy = entropy.wrapping_mul(6364136223846793005).wrapping_add(1);
            for address in generated_addresses(entropy) {
                let label = format!("Model {address} Series");
                assert_eq!(HardwareLabels::default().visible(&label), None, "{label}");
            }
        }
    }
}
