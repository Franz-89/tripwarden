//! Turns NT device paths (`\Device\HarddiskVolume3\...`) into drive-letter paths.

/// Known drive letters by device name.
#[derive(Debug, Default)]
pub(crate) struct DeviceMap {
    /// Pairs of device name (`\Device\HarddiskVolume3`) and drive (`C:`).
    drives: Vec<(String, String)>,
}

impl DeviceMap {
    /// The drive-letter form of `nt_path`, or `None` when its device has no drive letter.
    /// `query` returns the current mappings and is called only for an unknown device.
    pub(crate) fn drive_path(
        &mut self,
        nt_path: &str,
        query: impl FnOnce() -> Vec<(String, String)>,
    ) -> Option<String> {
        if !starts_with_ignore_case(nt_path, r"\Device\") {
            return None;
        }
        self.lookup(nt_path).or_else(|| {
            self.drives = query();
            self.lookup(nt_path)
        })
    }

    fn lookup(&self, nt_path: &str) -> Option<String> {
        self.drives.iter().find_map(|(device, drive)| {
            if !starts_with_ignore_case(nt_path, device) {
                return None;
            }
            // The separator check keeps `HarddiskVolume1` from matching `HarddiskVolume10`.
            let rest = &nt_path[device.len()..];
            rest.starts_with('\\').then(|| format!("{drive}{rest}"))
        })
    }
}

fn starts_with_ignore_case(text: &str, prefix: &str) -> bool {
    text.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|(device, drive)| ((*device).to_owned(), (*drive).to_owned()))
            .collect()
    }

    #[test]
    fn maps_whole_device_names_only() {
        let mut map = DeviceMap::default();
        let drives = || {
            table(&[
                (r"\Device\HarddiskVolume1", "D:"),
                (r"\Device\HarddiskVolume10", "C:"),
            ])
        };
        assert_eq!(
            map.drive_path(r"\Device\HarddiskVolume10\Windows\cmd.exe", drives),
            Some(r"C:\Windows\cmd.exe".to_owned())
        );
        assert_eq!(
            map.drive_path(r"\device\harddiskvolume1\a.exe", || panic!("already known")),
            Some(r"D:\a.exe".to_owned())
        );
    }

    #[test]
    fn unmapped_device_is_unknown() {
        let mut map = DeviceMap::default();
        let drives = || table(&[(r"\Device\HarddiskVolume1", "C:")]);
        for path in [
            r"\Device\Mup\server\share\a.exe",
            r"\Device\HarddiskVolume2\a.exe",
            r"\Device\HarddiskVolume1",
            "Registry",
            "",
        ] {
            assert_eq!(map.drive_path(path, drives), None, "{path}");
        }
    }

    #[test]
    fn refreshes_when_a_device_is_unknown() {
        let mut map = DeviceMap::default();
        let path = r"\Device\HarddiskVolume7\tool.exe";
        assert_eq!(map.drive_path(path, Vec::new), None);
        assert_eq!(
            map.drive_path(path, || table(&[(r"\Device\HarddiskVolume7", "E:")])),
            Some(r"E:\tool.exe".to_owned())
        );
    }
}
