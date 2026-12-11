//! Prototype of `cargo adkos`: makes a publisher key, packs a built program
//! into a signed package and checks a package as a machine would before
//! installing it.
//!
//! ```text
//! cargo adkos keygen <dir>
//! cargo adkos pack <program> <id> <major.minor.patch> <build> <seed> <out>
//! cargo adkos verify <package dir> <public key>
//! ```
//!
//! A package directory holds `package.signed` and `pieces/<sha512>`, every
//! record and file by its hash.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::Path;
use std::process::ExitCode;

use adkos_package::build::{self, File, Pieces};
use adkos_package::envelope::{self, Kind};
use adkos_proto::capsule::{
    Capsule, Kind as CapsuleKind, Lifecycle, Native, Restart, Runtime, Start,
};
use adkos_proto::package::{Arch, Package, Version};
use adkos_wire::Text;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

const SIGNED: &str = "package.signed";
const PIECES: &str = "pieces";
const USAGE: &str = "usage: cargo adkos keygen <dir>
       cargo adkos pack <program> <id> <major.minor.patch> <build> <seed> <out>
       cargo adkos verify <package dir> <public key>";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|first| first == "adkos") {
        args.remove(0);
    }
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match words.as_slice() {
        ["keygen", dir] => keygen(Path::new(dir)),
        ["pack", program, id, version, build, seed, out] => pack(
            Path::new(program),
            id,
            version,
            build,
            Path::new(seed),
            Path::new(out),
        ),
        ["verify", dir, public] => verify(Path::new(dir), Path::new(public)),
        _ => Err(USAGE.into()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("cargo adkos: {error}");
            ExitCode::FAILURE
        }
    }
}

fn keygen(dir: &Path) -> Result {
    let mut seed = [0; adkos_sign::SEED];
    fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    fs::create_dir_all(dir)?;
    write_secret(&dir.join("publisher.seed"), &seed)?;
    fs::write(dir.join("publisher.public"), adkos_sign::public_key(&seed))?;
    println!(
        "key id {}",
        hex(&envelope::key_id(&adkos_sign::public_key(&seed)))
    );
    Ok(())
}

/// Writes a new file only its owner can read, never over an existing one.
fn write_secret(path: &Path, bytes: &[u8]) -> Result {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

fn version(text: &str) -> Result<Version<'static>> {
    let parts: Vec<u32> = text
        .split('.')
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()?;
    let [major, minor, patch] = parts.as_slice() else {
        return Err("a version is major.minor.patch".into());
    };
    Ok(Version::default()
        .with_major(*major)
        .with_minor(*minor)
        .with_patch(*patch))
}

/// A first app: started by a person, restarted three times a minute at
/// most, asking for nothing beyond the console every program gets.
fn manifest<'a>(id: &'a str, entry: &'a str) -> Capsule<'a> {
    let restart = Restart::default()
        .with_max(3)
        .with_window_ms(60_000)
        .with_backoff_ms(100)
        .with_backoff_max_ms(5_000);
    Capsule::default()
        .with_id(Text(id))
        .with_kind(CapsuleKind::App)
        .with_runtime(Runtime::Native(Native::default().with_entry(Text(entry))))
        .with_lifecycle(
            Lifecycle::default()
                .with_start(Start::Persistent)
                .with_restart(restart),
        )
}

fn pack(program: &Path, id: &str, text: &str, build: &str, seed: &Path, out: &Path) -> Result {
    let seed: [u8; adkos_sign::SEED] = fs::read(seed)?
        .try_into()
        .map_err(|_| "a seed is 64 bytes")?;
    let elf = fs::read(program)?;
    let name = program
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("program name")?;
    let entry = format!("bin/{name}");
    let template = Package::default()
        .with_id(Text(id))
        .with_version(version(text)?)
        .with_build(build.parse()?)
        .with_arch(Arch::X8664);
    let mut files = [File {
        path: &entry,
        bytes: &elf,
        exec: true,
    }];
    let mut pieces = Pieces::default();
    let root = build::package(template, manifest(id, &entry), &[], &mut files, &mut pieces)
        .map_err(|error| format!("{error:?}"))?;
    let signed = envelope::seal(Kind::Package, &root, &seed).ok_or("signing failed")?;
    write_package(out, &signed, &pieces.0)?;
    println!(
        "packed {id} {text} build {build}: {} pieces, {} bytes signed",
        pieces.0.len(),
        signed.len()
    );
    Ok(())
}

fn write_package(out: &Path, signed: &[u8], pieces: &BTreeMap<[u8; 64], Vec<u8>>) -> Result {
    fs::create_dir_all(out.join(PIECES))?;
    fs::write(out.join(SIGNED), signed)?;
    for (digest, bytes) in pieces {
        fs::write(out.join(PIECES).join(hex(digest)), bytes)?;
    }
    Ok(())
}

fn read_package(dir: &Path) -> Result<(Vec<u8>, Pieces)> {
    let signed = fs::read(dir.join(SIGNED))?;
    let mut pieces = Pieces::default();
    for entry in fs::read_dir(dir.join(PIECES))? {
        let bytes = fs::read(entry?.path())?;
        pieces.0.insert(adkos_sign::sha512(&bytes), bytes);
    }
    Ok((signed, pieces))
}

fn verify(dir: &Path, public: &Path) -> Result {
    let public: [u8; adkos_sign::PUBLIC_KEY] = fs::read(public)?
        .try_into()
        .map_err(|_| "not a public key")?;
    let (signed, pieces) = read_package(dir)?;
    let checked = adkos_package::check(&signed, &public, &pieces)
        .map_err(|error| format!("refused: {error:?}"))?;
    let version = checked.package.version;
    println!(
        "ok {} {}.{}.{} build {} needs={}",
        checked.package.id.0,
        version.major,
        version.minor,
        version.patch,
        checked.package.build,
        checked.needs.len()
    );
    for blob in &checked.blobs {
        println!("  {} {} bytes", blob.path.0, blob.size);
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn keygen_keeps_the_seed_to_its_owner() {
        let dir = std::env::temp_dir().join(format!("adkos-keygen-{}", std::process::id()));
        super::keygen(&dir).unwrap();
        let mode = std::fs::metadata(dir.join("publisher.seed"))
            .unwrap()
            .permissions()
            .mode();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(mode & 0o077, 0, "publisher.seed has mode {mode:o}");
    }
}
