use maxminddb::{geoip2, Reader};
use serde::{Deserialize, Serialize};
use std::{fs, net::IpAddr, path::PathBuf};

const SELECTION_FILE: &str = ".loglens-geolocation.json";
const LEGACY_DATABASE_FILE: &str = "GeoLite2-City.mmdb";

pub enum DatabaseState {
    NotConfigured,
    Ready {
        reader: Reader<Vec<u8>>,
        path: PathBuf,
    },
    Unavailable {
        error: String,
        path: Option<PathBuf>,
    },
}

#[derive(Deserialize, Serialize)]
struct DatabaseSelection {
    database_file: Option<String>,
}

#[derive(Serialize)]
pub struct IpLocation {
    pub ip: String,
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub accuracy_radius_km: Option<u16>,
}

pub fn load_database(data_dir: &std::path::Path) -> DatabaseState {
    let selection_path = data_dir.join(SELECTION_FILE);
    let database_path = if selection_path.exists() {
        let selection = match fs::read_to_string(&selection_path)
            .map_err(|error| format!("Could not read the GeoLite2 selection: {error}"))
            .and_then(|contents| {
                serde_json::from_str::<DatabaseSelection>(&contents)
                    .map_err(|error| format!("Invalid GeoLite2 selection: {error}"))
            }) {
            Ok(selection) => selection,
            Err(error) => {
                return DatabaseState::Unavailable { error, path: None };
            }
        };
        let Some(file_name) = selection.database_file else {
            return DatabaseState::NotConfigured;
        };
        if !is_database_filename(&file_name) {
            return DatabaseState::Unavailable {
                error: "GeoLite2 selection contains an invalid database filename.".into(),
                path: None,
            };
        }
        data_dir.join(file_name)
    } else {
        let legacy_path = data_dir.join(LEGACY_DATABASE_FILE);
        if !legacy_path.exists() {
            return DatabaseState::NotConfigured;
        }
        legacy_path
    };

    match open_reader(&database_path) {
        Ok(reader) => DatabaseState::Ready {
            reader,
            path: database_path,
        },
        Err(error) => DatabaseState::Unavailable {
            error,
            path: Some(database_path),
        },
    }
}

pub fn open_reader(path: &std::path::Path) -> Result<Reader<Vec<u8>>, String> {
    let reader = Reader::open_readfile(path)
        .map_err(|error| format!("Could not read the GeoLite2 database: {error}"))?;
    let database_type = &reader.metadata().database_type;
    if !is_city_database_type(database_type) {
        return Err(format!(
            "Expected a MaxMind City database, but the file is {database_type}."
        ));
    }
    Ok(reader)
}

pub fn save_database_selection(
    data_dir: &std::path::Path,
    file_name: Option<&str>,
    operation_id: u64,
) -> Result<Option<String>, String> {
    if file_name.is_some_and(|name| !is_database_filename(name)) {
        return Err("Invalid GeoLite2 database filename.".into());
    }
    let selection = DatabaseSelection {
        database_file: file_name.map(str::to_owned),
    };
    let contents = serde_json::to_vec(&selection)
        .map_err(|error| format!("Could not encode GeoLite2 selection: {error}"))?;
    let selection_path = data_dir.join(SELECTION_FILE);
    let staged = data_dir.join(format!(
        ".loglens-geolocation-{}-{operation_id}.tmp",
        std::process::id()
    ));
    let backup = data_dir.join(format!(
        ".loglens-geolocation-{}-{operation_id}.bak",
        std::process::id()
    ));
    fs::write(&staged, contents)
        .map_err(|error| format!("Could not stage GeoLite2 selection: {error}"))?;

    let had_selection = selection_path.exists();
    if had_selection {
        if let Err(error) = fs::rename(&selection_path, &backup) {
            let cleanup = remove_file(&staged);
            return Err(format!(
                "Could not preserve the current GeoLite2 selection: {error}.{cleanup}"
            ));
        }
    }
    if let Err(error) = fs::rename(&staged, &selection_path) {
        let restore_error = if had_selection {
            fs::rename(&backup, &selection_path)
                .err()
                .map(|restore| format!(" Could not restore the previous selection: {restore}"))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let cleanup = remove_file(&staged);
        return Err(format!(
            "Could not activate GeoLite2 selection: {error}.{restore_error}{cleanup}"
        ));
    }
    if had_selection {
        if let Err(error) = fs::remove_file(&backup) {
            return Ok(Some(format!(
                "The selection is active, but the previous selection backup could not be removed: {error}"
            )));
        }
    }
    Ok(None)
}

pub fn lookup(reader: &Reader<Vec<u8>>, ips: &[String]) -> Result<Vec<IpLocation>, String> {
    let mut locations = Vec::new();
    for value in ips {
        let ip = value.trim();
        let Some(address) = public_address(ip) else {
            continue;
        };
        let result = reader
            .lookup(address)
            .map_err(|error| format!("Could not read a GeoLite2 record: {error}"))?;
        let Some(record) = result
            .decode::<geoip2::City>()
            .map_err(|error| format!("Could not decode a GeoLite2 record: {error}"))?
        else {
            continue;
        };

        let latitude = record
            .location
            .latitude
            .filter(|value| (-90.0..=90.0).contains(value));
        let longitude = record
            .location
            .longitude
            .filter(|value| (-180.0..=180.0).contains(value));
        let location = IpLocation {
            ip: ip.to_string(),
            city: record.city.names.english.map(str::to_owned),
            region: record
                .subdivisions
                .first()
                .and_then(|subdivision| subdivision.names.english)
                .map(str::to_owned),
            country: record.country.names.english.map(str::to_owned),
            country_code: record.country.iso_code.map(str::to_owned),
            latitude: latitude.zip(longitude).map(|(latitude, _)| latitude),
            longitude: latitude.zip(longitude).map(|(_, longitude)| longitude),
            accuracy_radius_km: record.location.accuracy_radius,
        };
        if location.city.is_some()
            || location.region.is_some()
            || location.country.is_some()
            || location.latitude.is_some()
        {
            locations.push(location);
        }
    }
    Ok(locations)
}

fn is_city_database_type(database_type: &str) -> bool {
    database_type.contains("City")
}

fn is_database_filename(file_name: &str) -> bool {
    file_name.starts_with("GeoLite2-City-")
        && file_name.ends_with(".mmdb")
        && file_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
}

fn remove_file(path: &std::path::Path) -> String {
    match fs::remove_file(path) {
        Ok(()) => String::new(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => format!(
            " Could not remove temporary file {}: {error}",
            path.display()
        ),
    }
}

fn public_address(value: &str) -> Option<IpAddr> {
    let address = value.trim().parse::<IpAddr>().ok()?;
    let address = match address {
        IpAddr::V6(ipv6) => ipv6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(address),
        ipv4 => ipv4,
    };
    if !crate::intel::is_public_ip(address) {
        return None;
    }
    Some(address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT_TEST_FILE: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn rejects_non_maxmind_uploads() {
        let file = std::env::temp_dir().join(format!(
            "loglens-geolite-test-{}-{}.mmdb",
            std::process::id(),
            NEXT_TEST_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&file, b"not a MaxMind database").unwrap();
        let error = open_reader(&file).unwrap_err();
        fs::remove_file(&file).unwrap();
        assert!(error.contains("Could not read the GeoLite2 database"));
    }

    #[test]
    fn rejects_non_city_maxmind_databases() {
        assert!(!is_city_database_type("GeoLite2-Country"));
        assert!(is_city_database_type("GeoLite2-City"));
    }

    #[test]
    fn only_looks_up_public_ip_addresses() {
        assert_eq!(
            public_address(" 8.8.8.8 "),
            Some("8.8.8.8".parse().unwrap())
        );
        assert_eq!(public_address("192.168.1.1"), None);
        assert_eq!(public_address("not-an-ip"), None);
        assert_eq!(
            public_address("::ffff:8.8.8.8"),
            Some("8.8.8.8".parse().unwrap())
        );
    }

    #[test]
    fn database_selection_switches_without_replacing_database_files() {
        let data_dir = std::env::temp_dir().join(format!(
            "loglens-geolite-selection-{}-{}",
            std::process::id(),
            NEXT_TEST_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&data_dir).unwrap();
        let database_file = "GeoLite2-City-123-456-0.mmdb";

        assert!(matches!(
            load_database(&data_dir),
            DatabaseState::NotConfigured
        ));
        save_database_selection(&data_dir, Some(database_file), 0).unwrap();
        match load_database(&data_dir) {
            DatabaseState::Unavailable {
                path: Some(path), ..
            } => {
                assert_eq!(path, data_dir.join(database_file));
            }
            _ => panic!("missing selected database should report its configured path"),
        }
        save_database_selection(&data_dir, None, 1).unwrap();
        assert!(matches!(
            load_database(&data_dir),
            DatabaseState::NotConfigured
        ));

        fs::remove_dir_all(&data_dir).unwrap();
    }

    #[test]
    fn rejects_database_selection_path_traversal() {
        let data_dir = std::env::temp_dir().join(format!(
            "loglens-geolite-selection-{}-{}",
            std::process::id(),
            NEXT_TEST_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&data_dir).unwrap();

        let error = save_database_selection(&data_dir, Some("../outside.mmdb"), 0).unwrap_err();
        assert!(error.contains("Invalid GeoLite2 database filename"));

        fs::remove_dir_all(&data_dir).unwrap();
    }
}
