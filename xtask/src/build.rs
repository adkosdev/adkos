use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{Result, run};

pub const HOST_PACKAGES: &[&str] = &[
    "adkos",
    "adkos-abi",
    "adkos-acpi",
    "adkos-bootinfo",
    "adkos-bytes",
    "adkos-console",
    "adkos-crypto",
    "adkos-disk",
    "adkos-elf",
    "adkos-fs",
    "adkos-gpt",
    "adkos-heap",
    "adkos-hid",
    "adkos-initrd",
    "adkos-iommu",
    "adkos-kernel",
    "adkos-keys",
    "adkos-net",
    "adkos-pci",
    "adkos-protocols",
    "adkos-report",
    "adkos-ring",
    "adkos-secure-boot",
    "adkos-serve",
    "adkos-shell",
    "adkos-sign",
    "adkos-tpm",
    "adkos-user",
    "adkos-vault",
    "adkos-wire",
    "xtask",
];
pub const TARGET_PACKAGES: &[(&str, &str)] = &[
    (LOADER.package, LOADER.target),
    (AARCH64_LOADER.package, AARCH64_LOADER.target),
    (KERNEL.package, KERNEL.target),
    (AARCH64_KERNEL.package, AARCH64_KERNEL.target),
    ("adkos", KERNEL.target),
    (USER_PACKAGE, KERNEL.target),
];

const USER_PACKAGE: &str = "adkos-user";
const USER_PROGRAMS: &[&str] = &[
    "hello",
    "fault",
    "ping",
    "pong",
    "display",
    "input",
    "shell",
    "block",
    "nvme",
    "ahci",
    "files",
    "virtio-net",
    "net",
    "echo",
    "xhci",
    "users",
    "shout",
    "fetch",
    "crowd",
    "stress",
    "selftest",
    "install",
    "time",
];
/// The programs of the boot archive: all of them for the boot scenarios,
/// otherwise those an image that ships holds.
fn archived_programs(scenarios: bool) -> impl Iterator<Item = &'static str> {
    USER_PROGRAMS
        .iter()
        .copied()
        .filter(move |name| scenarios || !SCENARIO_PROGRAMS.contains(name))
}

#[test]
fn an_image_that_ships_holds_no_program_only_the_scenarios_run() {
    let shipped: Vec<&str> = archived_programs(false).collect();
    assert!(
        SCENARIO_PROGRAMS
            .iter()
            .all(|name| USER_PROGRAMS.contains(name))
    );
    assert!(SCENARIO_PROGRAMS.iter().all(|name| !shipped.contains(name)));
    assert!(!shipped.contains(&"echo"));
    assert_eq!(archived_programs(true).count(), USER_PROGRAMS.len());
}

/// Programs only the boot scenarios run, left out of an image that ships.
const SCENARIO_PROGRAMS: &[&str] = &["shout", "fetch", "crowd", "echo"];
/// The ciphers and hashes of an image: the kernel saves no vector state.
pub const SOFTWARE_CIPHERS: &str =
    "--cfg chacha20_backend=\"soft\" --cfg sha2_backend=\"soft\" --cfg aes_force_soft";
const USER_FLAGS: &str = "-C relocation-model=pie -C code-model=small -C strip=debuginfo \
    --cfg chacha20_backend=\"soft\" --cfg sha2_backend=\"soft\" --cfg aes_force_soft";

/// The profile of a run of the base, as `llvm-profdata merge` writes it, that
/// `rustc` optimises the kernel and the programs of a release build with.
/// Without the file they are optimised without.
const STORED_PROFILE: &str = "pgo/base.bin";

struct Artifact {
    package: &'static str,
    target: &'static str,
    file: &'static str,
    destination: &'static str,
}

const LOADER: Artifact = Artifact {
    package: "adkos-boot",
    target: "x86_64-unknown-uefi",
    file: "adkos-boot.efi",
    destination: LOADER_PATH,
};

const AARCH64_LOADER: Artifact = Artifact {
    package: "adkos-boot",
    target: "aarch64-unknown-uefi",
    file: "adkos-boot.efi",
    destination: AARCH64_LOADER_PATH,
};

const AARCH64_KERNEL: Artifact = Artifact {
    package: "adkos-core",
    target: "aarch64-unknown-none",
    file: "adkos-core",
    destination: KERNEL_PATH,
};

const KERNEL: Artifact = Artifact {
    package: "adkos-core",
    target: "x86_64-unknown-none",
    file: "adkos-core",
    destination: KERNEL_PATH,
};

/// Where the firmware finds the loader on x86-64: the removable-media path.
pub const LOADER_PATH: &str = "EFI/BOOT/BOOTX64.EFI";
/// Where the firmware finds the loader on `AArch64`.
pub const AARCH64_LOADER_PATH: &str = "EFI/BOOT/BOOTAA64.EFI";
pub const KERNEL_PATH: &str = "adkos/kernel";
pub const COMMAND_LINE_PATH: &str = "adkos/cmdline";
pub const INITRD_PATH: &str = "adkos/initrd";
pub const SIGNATURE_PATH: &str = "adkos/signature";
const SEED_VARIABLE: &str = "ADKOS_SIGNING_SEED";
const ROOT_VARIABLE: &str = "ADKOS_ROOT_SEED";
pub const KEYS_PATH: &str = "adkos/keys";
pub const RELEASE_PATH: &str = "adkos/release";
const BOOT_DOMAIN: &[u8] = b"adkos-boot-3\0";
const BASE_RELEASE: (u64, u64) = (1, 0);
const PROGRAM_DOMAIN: &[u8] = b"adkos-program-1\0";
/// Signing fails only when ML-DSA's rejection sampling gives up, which FIPS
/// 204 makes vanishingly rare.
const SIGNING_FAILED: &str = "ML-DSA signing gave up on this message";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Debug,
    Release,
    /// Release, with the kernel built under KASAN on the nightly toolchain.
    Kasan,
}

impl Profile {
    pub const fn from_flag(release: bool) -> Self {
        if release { Self::Release } else { Self::Debug }
    }

    const fn directory(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Release => "release",
            Self::Kasan => "kasan",
        }
    }

    /// The directory Cargo builds into.
    const fn cargo_directory(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Release | Self::Kasan => "release",
        }
    }
}

/// Outline checks, so the runtime can skip addresses without shadow; stack
/// redzones are poisoned through calls for the same reason. The mapping
/// offset puts the shadow of the kernel half at `0xffff_9000_0000_0000`.
const KASAN_FLAGS: &str = "-C relocation-model=pie -C code-model=kernel -C jump-tables=no --cfg kasan \
    --cfg chacha20_backend=\"soft\" --cfg sha2_backend=\"soft\" --cfg aes_force_soft --cfg no_io_statics \
    -Zsanitizer=kernel-address -Cllvm-args=-asan-instrumentation-with-call-threshold=0 \
    -Cllvm-args=-asan-mapping-offset=0xdfffa00000000000 \
    -Cllvm-args=-asan-max-inline-poisoning-size=0 -Cllvm-args=-asan-use-after-return=never \
    -Cllvm-args=-asan-globals=1 -Cllvm-args=-asan-stack=1 -Cforce-frame-pointers=yes";

/// Clippy over the kernel as KASAN builds it, so code behind `cfg(kasan)`
/// meets the same lints. The pinned toolchain lints it: the unstable
/// `sanitize` attribute only needs to parse, and nothing built here ships.
pub fn kasan_lint() -> Command {
    let mut command = cargo();
    command
        .env("RUSTC_BOOTSTRAP", "1")
        .env(
            "RUSTFLAGS",
            "--cfg kasan --cfg chacha20_backend=\"soft\" --cfg sha2_backend=\"soft\" --cfg aes_force_soft --cfg no_io_statics",
        )
        .args([
            "clippy",
            "--package",
            KERNEL.package,
            "--target",
            KERNEL.target,
        ])
        .arg("--target-dir")
        .arg(target_directory().join("kasan-lint"))
        .args(["--", "-D", "warnings"]);
    command
}

/// The kernel under KASAN: nightly, with `core` and `alloc` instrumented too.
fn kasan_kernel(features: &[&str]) -> Result<Vec<u8>> {
    let toolchain = std::env::var("ADKOS_NIGHTLY").unwrap_or_else(|_| "nightly".into());
    let target = target_directory().join("kasan");
    let _alone = lock_builds(&target)?;
    let mut command = Command::new("rustup");
    command
        .current_dir(workspace())
        .env("ADKOS_PUBLIC_KEY", public_key_path())
        .env("RUSTFLAGS", KASAN_FLAGS)
        .args([
            "run",
            &toolchain,
            "cargo",
            "build",
            "--release",
            "-Zbuild-std=core,alloc",
        ])
        .args(["--package", KERNEL.package, "--target", KERNEL.target])
        .args(features)
        .arg("--target-dir")
        .arg(&target);
    run(&mut command).map_err(|error| {
        format!("{error}\nif a tool is missing, kasan needs: rustup toolchain install {toolchain} --component rust-src")
    })?;
    let built = target.join(KERNEL.target).join("release").join(KERNEL.file);
    crate::compiled_files::check(&workspace(), &built, &public_key_path())?;
    crate::jump_tables::check(&built)?;
    Ok(fs::read(built)?)
}

pub fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(PathBuf::new, Path::to_path_buf)
}

pub fn target_directory() -> PathBuf {
    workspace().join("target")
}

pub fn cargo() -> Command {
    let mut command = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    command
        .current_dir(workspace())
        .env("ADKOS_PUBLIC_KEY", public_key_path());
    command
}

/// The heap a process that runs a mutant may hold on Linux, in KiB. The workspace's builds and tests all pass within it; a mutant that
/// turns a bound into a loop that allocates, or doubles a limit a test
/// fills, stops at this cap and fails alone, instead of filling the runner's
/// memory until the runner is lost and its log with it.
const MUTANT_HEAP_KIB: u64 = 4 * 1024 * 1024;

/// `cargo` with every process it starts held to [`MUTANT_HEAP_KIB`] of heap.
pub fn cargo_with_capped_heap() -> Command {
    let cargo = cargo();
    let mut command = Command::new("sh");
    command
        .current_dir(workspace())
        .envs(
            cargo
                .get_envs()
                .filter_map(|(key, value)| Some((key, value?))),
        )
        .arg("-c")
        .arg(format!("ulimit -d {MUTANT_HEAP_KIB} && exec \"$0\" \"$@\""))
        .arg(cargo.get_program());
    command
}

pub fn public_key_path() -> PathBuf {
    target_directory().join("keys").join("boot.public")
}

fn seed<const LEN: usize>(name: &str, variable: &str) -> Result<[u8; LEN]> {
    let path = std::env::var_os(variable)
        .map_or_else(|| target_directory().join("keys").join(name), PathBuf::from);
    if !path.exists() && std::env::var_os(variable).is_none() {
        let seed = random::<LEN>()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?
            .write_all(&seed)?;
    }
    fs::read(&path)?
        .try_into()
        .map_err(|_| format!("{} must hold {LEN} bytes", path.display()).into())
}

/// `LEN` bytes from the host's random source.
pub fn random<const LEN: usize>() -> Result<[u8; LEN]> {
    let mut bytes = [0; LEN];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn root_seed() -> Result<[u8; adkos_sign::ROOT_SEED]> {
    seed("boot.seed", ROOT_VARIABLE)
}

pub fn signing_seed() -> Result<[u8; adkos_sign::SEED]> {
    seed("signing.seed", SEED_VARIABLE)
}

pub fn write_keys(
    esp: &Path,
    version: u32,
    keys: &[(u8, [u8; adkos_sign::SEED])],
    revoked: &[[u8; adkos_sign::SEED]],
) -> Result {
    let keys: Vec<(u8, adkos_keys::Key)> = keys
        .iter()
        .map(|(purpose, seed)| (*purpose, adkos_sign::public_key(seed)))
        .collect();
    let revoked: Vec<adkos_keys::Key> = revoked.iter().map(adkos_sign::public_key).collect();
    let listed: Vec<(u8, &adkos_keys::Key)> =
        keys.iter().map(|(purpose, key)| (*purpose, key)).collect();
    let gone: Vec<&adkos_keys::Key> = revoked.iter().collect();
    let mut bytes = vec![0; 1 << 16];
    let len = adkos_keys::encode(version, &listed, &gone, &mut bytes).ok_or("too many keys")?;
    bytes.truncate(len);
    let mut signature = vec![0; adkos_sign::ROOT_SIGNATURE];
    let signature = <&mut [u8; adkos_sign::ROOT_SIGNATURE]>::try_from(&mut signature[..])?;
    adkos_sign::root_sign(&root_seed()?, &bytes, signature).ok_or(SIGNING_FAILED)?;
    bytes.extend_from_slice(signature);
    fs::write(esp.join(KEYS_PATH), bytes)?;
    Ok(())
}

pub fn prepare_keys() -> Result {
    let public = adkos_sign::root_public_key(&root_seed()?);
    let path = public_key_path();
    if fs::read(&path).ok().as_deref() != Some(&public[..]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, public)?;
    }
    Ok(())
}

pub fn sign_images(esp: &Path) -> Result {
    sign_images_with(esp, &signing_seed()?)
}

pub fn sign_images_with(esp: &Path, seed: &[u8; adkos_sign::SEED]) -> Result {
    sign_release(esp, seed, BASE_RELEASE)
}

pub fn sign_release(
    esp: &Path,
    seed: &[u8; adkos_sign::SEED],
    (version, floor): (u64, u64),
) -> Result {
    let release = release_record((version, floor));
    fs::write(esp.join(RELEASE_PATH), &release)?;
    let mut message = Vec::from(BOOT_DOMAIN);
    message.extend_from_slice(&release);
    let kernel = fs::read(esp.join(KERNEL_PATH)).unwrap_or_default();
    let initrd = fs::read(esp.join(INITRD_PATH)).unwrap_or_default();
    let loader = fs::read(loader_path(esp)?)?;
    for bytes in [kernel, initrd, loader] {
        message.extend_from_slice(&adkos_sign::sha512(&bytes));
    }
    let signature = adkos_sign::sign(seed, &message).ok_or(SIGNING_FAILED)?;
    fs::write(esp.join(SIGNATURE_PATH), signature)?;
    Ok(())
}

/// The loader of `esp`: the `x86_64` or the `AArch64` one, which must be
/// there alone, since a release covers one loader.
fn loader_path(esp: &Path) -> Result<PathBuf> {
    match [LOADER_PATH, AARCH64_LOADER_PATH].map(|path| esp.join(path)) {
        [x86_64, aarch64] if x86_64.is_file() && !aarch64.exists() => Ok(x86_64),
        [x86_64, aarch64] if aarch64.is_file() && !x86_64.exists() => Ok(aarch64),
        _ => Err(format!("{} holds no loader, or two", esp.display()).into()),
    }
}

/// The release record: the version and the security floor, little-endian.
fn release_record((version, floor): (u64, u64)) -> Vec<u8> {
    let mut release = version.to_le_bytes().to_vec();
    release.extend_from_slice(&floor.to_le_bytes());
    release
}

pub fn sign_program(program: &[u8]) -> Result<[u8; adkos_sign::SIGNATURE]> {
    let mut message = Vec::from(PROGRAM_DOMAIN);
    message.extend_from_slice(&adkos_sign::sha512(program));
    Ok(adkos_sign::sign(&signing_seed()?, &message).ok_or(SIGNING_FAILED)?)
}

/// Builds the system's ESP. With `scenarios`, for boot scenarios and `run`,
/// the kernel takes the test options and makes the serial port a full
/// console outside test mode too; an image that ships is built without it.
pub fn system(profile: Profile, scenarios: bool) -> Result<PathBuf> {
    let esp = target_directory().join("esp").join(profile.directory());
    let features: &[&str] = if scenarios {
        &["--features", "scenarios"]
    } else {
        &[]
    };
    if esp.exists() {
        fs::remove_dir_all(&esp)?;
    }
    let stored = stored_profile().filter(|_| matches!(profile, Profile::Release));
    let optimised = profile_use(stored.as_deref())?;
    for artifact in [LOADER, KERNEL] {
        if matches!(profile, Profile::Kasan) && artifact.package == KERNEL.package {
            let kernel = kasan_kernel(features)?;
            install(&kernel, &esp.join(artifact.destination))?;
            continue;
        }
        let mut command = cargo();
        let mut target = target_directory();
        if matches!(profile, Profile::Kasan) {
            target = target.join("kasan-loader");
            command.env("ADKOS_KASAN", "1");
        }
        let features = if artifact.package == KERNEL.package {
            features
        } else {
            &[]
        };
        if artifact.package == KERNEL.package {
            command.args(rustflags_config(&artifact, &optimised));
        }
        let built = compile(&mut command, &artifact, profile, &target, features)?;
        install(&built, &esp.join(artifact.destination))?;
    }
    let mut command = cargo();
    let flags: Vec<String> = USER_FLAGS
        .split_whitespace()
        .map(str::to_owned)
        .chain(optimised)
        .collect();
    command.env("CARGO_ENCODED_RUSTFLAGS", flags.join("\u{1f}"));
    let programs = target_directory().join("user");
    fs::write(
        esp.join(INITRD_PATH),
        initrd(&mut command, profile, scenarios, &programs)?,
    )?;
    write_keys(
        &esp,
        1,
        &[(adkos_keys::BOOT | adkos_keys::PROGRAMS, signing_seed()?)],
        &[],
    )?;
    sign_images(&esp)?;
    Ok(esp)
}

/// Makes `esp` an `AArch64` system: the `AArch64` loader in the place of the
/// `x86_64` one, `kernel` as its kernel, and the release signed again over
/// both. The loader is built for debugging whatever profile built `esp`, as
/// nothing of KASAN reaches `AArch64` yet.
pub fn use_aarch64(esp: &Path, kernel: &[u8]) -> Result {
    let built = compile(
        &mut cargo(),
        &AARCH64_LOADER,
        Profile::Debug,
        &target_directory(),
        &[],
    )?;
    fs::remove_file(esp.join(LOADER_PATH))?;
    install(&built, &esp.join(AARCH64_LOADER_PATH))?;
    fs::write(esp.join(KERNEL_PATH), kernel)?;
    sign_images(esp)
}

/// Builds the kernel for `AArch64` and puts it, with the loader for `AArch64`, on `esp`, signed.
pub fn use_aarch64_kernel(esp: &Path) -> Result {
    let built = compile(
        &mut cargo(),
        &AARCH64_KERNEL,
        Profile::Debug,
        &target_directory(),
        &[],
    )?;
    use_aarch64(esp, &built)
}

/// Builds the payload of a release into `payload`: the loader, the kernel,
/// the initrd and the release record, unsigned. The loader trusts the root
/// public key in the file `root_public`. The build is the same on any
/// machine: Cargo runs with a clean environment and its own target
/// directory, the paths of the checkout and of Cargo's home are rewritten to
/// `/adkos` and `/cargo`, and the loader is linked with no time stamp and no
/// debug file. `rustc` optimises with the profile in the file `profile`, or
/// with the stored one. It refuses to build from a checkout with changes or
/// with a profile that git does not track, outside
/// git, under a Cargo configuration git does not track, or with a
/// compiler other than the pinned one. Returns the paths of the payload's
/// files, relative to it.
pub fn payload(
    root_public: &Path,
    profile: Option<&Path>,
    payload: &Path,
) -> Result<Vec<&'static str>> {
    if !matches!(commit(), Some((_, "clean"))) {
        return Err("a release builds from a git checkout with no changes to tracked files".into());
    }
    let profile = profile.map(Path::to_owned).or_else(stored_profile);
    if let Some(file) = &profile
        && !tracked(file)?
    {
        return Err(format!(
            "a release takes no profile git does not track: {}",
            file.display()
        )
        .into());
    }
    let optimised = profile_use(profile.as_deref())?;
    let cargo_home = cargo_home()?;
    outside_configs_absent(&cargo_home)?;
    let target = target_directory().join("payload-build");
    let remap = remapped_paths(&cargo_home)?;
    if payload.exists() {
        fs::remove_dir_all(payload)?;
    }
    for artifact in [LOADER, KERNEL] {
        let mut flags = remap.clone();
        if artifact.target == LOADER.target {
            flags.extend(["-Clink-arg=/Brepro".into(), "-Clink-arg=/DEBUG:NONE".into()]);
        } else {
            flags.extend(optimised.clone());
        }
        let mut command = clean_cargo(root_public);
        command.args(rustflags_config(&artifact, &flags));
        let built = compile(&mut command, &artifact, Profile::Release, &target, &[])?;
        install(&built, &payload.join(artifact.destination))?;
    }
    let mut command = clean_cargo(root_public);
    let flags: Vec<String> = USER_FLAGS
        .split_whitespace()
        .map(str::to_owned)
        .chain(remap)
        .chain(optimised)
        .collect();
    command.env("CARGO_ENCODED_RUSTFLAGS", flags.join("\u{1f}"));
    fs::write(
        payload.join(INITRD_PATH),
        initrd(&mut command, Profile::Release, false, &target.join("user"))?,
    )?;
    fs::write(payload.join(RELEASE_PATH), release_record(BASE_RELEASE))?;
    Ok(vec![LOADER_PATH, KERNEL_PATH, INITRD_PATH, RELEASE_PATH])
}

/// The file of the stored profile, if there is one.
fn stored_profile() -> Option<PathBuf> {
    Some(workspace().join(STORED_PROFILE)).filter(|file| file.exists())
}

/// The flag with which `rustc` optimises with the profile in `file`, none
/// without one; fails if an empty crate shows that `rustc` cannot read it,
/// which it only warns of. It writes in a directory of its own, since it leaves files
/// behind when it fails.
fn profile_use(file: Option<&Path>) -> Result<Option<String>> {
    let Some(file) = file else {
        return Ok(None);
    };
    let flag = format!("-Cprofile-use={}", file.display());
    let built = target_directory().join(format!("profile-{}", std::process::id()));
    fs::create_dir_all(&built)?;
    let tried = Command::new("rustc")
        .current_dir(workspace())
        .args(["-O", "--crate-type=lib", "--emit=obj", &flag, "-"])
        .arg("--out-dir")
        .arg(&built)
        .stdin(Stdio::null())
        .output();
    fs::remove_dir_all(&built)?;
    let tried = tried?;
    if !tried.status.success() || !tried.stderr.is_empty() {
        let said = String::from_utf8_lossy(&tried.stderr);
        return Err(format!("rustc cannot use the profile {}:\n{said}", file.display()).into());
    }
    Ok(Some(flag))
}

/// The options with which Cargo adds `flags` to those that
/// `.cargo/config.toml` gives `rustc` for the target of `artifact`.
fn rustflags_config<'a>(
    artifact: &Artifact,
    flags: impl IntoIterator<Item = &'a String>,
) -> [String; 2] {
    let flags: Vec<String> = flags.into_iter().cloned().collect();
    let list = toml_list(&flags);
    [
        "--config".into(),
        format!("target.{}.rustflags={list}", artifact.target),
    ]
}

/// Whether git tracks `file`, a path in the workspace.
fn tracked(file: &Path) -> Result<bool> {
    let listed = Command::new("git")
        .current_dir(workspace())
        .arg("ls-files")
        .arg(file)
        .output()?;
    Ok(listed.status.success() && !listed.stdout.is_empty())
}

/// The environment variables a payload build keeps: what finds the pinned
/// toolchain and Cargo's caches, and nothing that changes what is built.
const KEPT_VARIABLES: &[&str] = &[
    "PATH",
    "HOME",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
];

/// Cargo with only `KEPT_VARIABLES` from the environment, and the root public
/// key that the loader trusts.
fn clean_cargo(root_public: &Path) -> Command {
    let mut command = cargo();
    command.env_clear();
    for name in KEPT_VARIABLES {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command.env("ADKOS_PUBLIC_KEY", root_public);
    command
}

fn cargo_home() -> Result<PathBuf> {
    match std::env::var_os("CARGO_HOME") {
        Some(home) => Ok(PathBuf::from(home)),
        None => Ok(PathBuf::from(
            std::env::var_os("HOME").ok_or("neither CARGO_HOME nor HOME is set")?,
        )
        .join(".cargo")),
    }
}

/// Fails if a Cargo configuration file that is not the checkout's own could
/// change the build.
fn outside_configs_absent(cargo_home: &Path) -> Result {
    match outside_configs(cargo_home, &workspace()).find(|file| file.exists()) {
        Some(file) => Err(format!(
            "{} could change a release build; move it away to build one",
            file.display()
        )
        .into()),
        None => Ok(()),
    }
}

/// Every place where Cargo, run in `workspace`, reads a configuration file,
/// other than the `.cargo/config.toml` git tracks: `cargo_home`, each
/// `.cargo/` above the checkout, and the `.cargo/config` that Cargo prefers
/// to the tracked file.
fn outside_configs(cargo_home: &Path, workspace: &Path) -> impl Iterator<Item = PathBuf> {
    let tracked = workspace.join(".cargo/config.toml");
    let directories = workspace.ancestors().map(|above| above.join(".cargo"));
    std::iter::once(cargo_home.to_path_buf())
        .chain(directories)
        .flat_map(|directory| ["config", "config.toml"].map(|name| directory.join(name)))
        .filter(move |file| *file != tracked)
}

#[test]
fn only_the_tracked_cargo_configuration_is_the_checkouts_own() {
    let files: Vec<PathBuf> = outside_configs(Path::new("/home"), Path::new("/a/b")).collect();
    let expected = [
        "/home/config",
        "/home/config.toml",
        "/a/b/.cargo/config",
        "/a/.cargo/config",
        "/a/.cargo/config.toml",
        "/.cargo/config",
        "/.cargo/config.toml",
    ];
    assert_eq!(files, expected.map(PathBuf::from));
}

/// `--remap-path-prefix` for the paths that differ from one machine to the
/// next: the checkout, Cargo's home and the toolchain's `rust-src`, which
/// becomes the `/rustc/<commit>` the standard library is built with. rustc
/// applies the last prefix that matches, so the longest comes last.
fn remapped_paths(cargo_home: &Path) -> Result<Vec<String>> {
    let (sysroot, commit) = toolchain()?;
    let mut prefixes = [
        (workspace(), "/adkos".to_owned()),
        (cargo_home.to_path_buf(), "/cargo".to_owned()),
        (
            sysroot.join("lib/rustlib/src/rust"),
            format!("/rustc/{commit}"),
        ),
    ];
    prefixes.sort_by_key(|(path, _)| path.as_os_str().len());
    prefixes
        .iter()
        .map(|(path, to)| {
            let path = path
                .to_str()
                .ok_or_else(|| format!("{} is not UTF-8", path.display()))?;
            Ok(format!("--remap-path-prefix={path}={to}"))
        })
        .collect()
}

/// The commit that the `rustc` of the release `rust-toolchain.toml` pins was
/// built from, as `rustc -vV` prints it; it changes with that file. A
/// compiler with the same version number, such as a distribution's or one
/// linked into rustup, can build other bytes.
const RUSTC_COMMIT: &str = "4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25";

/// The pinned toolchain's sysroot and the commit its `rustc` was built from;
/// fails if the `rustc` that Cargo would run is another one.
fn toolchain() -> Result<(PathBuf, String)> {
    let sysroot = PathBuf::from(rustc("--print sysroot")?.trim());
    let commit = pinned_commit(&rustc("-vV")?)?.to_owned();
    Ok((sysroot, commit))
}

/// What `rustc` prints when run in the workspace with `arguments`.
fn rustc(arguments: &str) -> Result<String> {
    let output = Command::new("rustc")
        .current_dir(workspace())
        .args(arguments.split(' '))
        .output()?;
    if !output.status.success() {
        return Err(format!("rustc {arguments} failed with {}", output.status).into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

/// The commit in `version`, the output of `rustc -vV`, if it is
/// [`RUSTC_COMMIT`].
fn pinned_commit(version: &str) -> Result<&str> {
    let commit = version
        .lines()
        .find_map(|line| line.strip_prefix("commit-hash: "))
        .ok_or("rustc -vV names no commit")?;
    if commit != RUSTC_COMMIT {
        return Err(format!(
            "rustc was built from commit {commit}, not {RUSTC_COMMIT}, the release \
             rust-toolchain.toml pins; if that file changed, update RUSTC_COMMIT in \
             xtask/src/build.rs"
        )
        .into());
    }
    Ok(commit)
}

#[test]
fn the_pinned_toolchain_is_the_commit_a_release_needs() {
    pinned_commit(&rustc("-vV").unwrap()).unwrap();
}

#[test]
fn a_rustc_from_another_commit_builds_no_release() {
    let version = |commit: &str| format!("rustc 1.0.0\nbinary: rustc\ncommit-hash: {commit}\n");
    assert!(pinned_commit(&version(RUSTC_COMMIT)).is_ok());
    assert!(pinned_commit(&version("unknown")).is_err());
    assert!(pinned_commit("rustc 1.0.0\n").is_err());
}

/// `values` as a TOML array of strings, for Cargo's `--config`.
fn toml_list(values: &[String]) -> String {
    let quoted: Vec<String> = values
        .iter()
        .map(|value| serde_json::Value::from(value.as_str()).to_string())
        .collect();
    format!("[{}]", quoted.join(","))
}

/// Builds `artifact` with `command`, a Cargo command set up by the caller
/// but given no subcommand yet, and with `features`, into `target`; returns
/// the file built, read before another build can replace it.
fn compile(
    command: &mut Command,
    artifact: &Artifact,
    profile: Profile,
    target: &Path,
    features: &[&str],
) -> Result<Vec<u8>> {
    let _alone = lock_builds(target)?;
    command
        .args([
            "build",
            "--package",
            artifact.package,
            "--target",
            artifact.target,
        ])
        .args(features);
    if !matches!(profile, Profile::Debug) {
        command.arg("--release");
    }
    command.arg("--target-dir").arg(target);
    run(command)?;
    let output = target.join(artifact.target).join(profile.cargo_directory());
    portable_only(&output)?;
    let built = output.join(artifact.file);
    crate::compiled_files::check(&workspace(), &built, &root_public(command))?;
    if artifact.package == KERNEL.package && artifact.target == KERNEL.target {
        crate::jump_tables::check(&built)?;
    }
    Ok(fs::read(built)?)
}

/// Keeps every other build into `target`, of this process or another, waiting
/// until the file returned is dropped. Cargo's own lock ends with Cargo, and
/// each run writes the lists `compiled_files` reads again, even with nothing
/// to build, so a build beside this one could leave them empty as they are read.
fn lock_builds(target: &Path) -> Result<File> {
    fs::create_dir_all(target)?;
    let lock = File::create(target.join("xtask-builds.lock"))?;
    lock.lock()?;
    Ok(lock)
}

/// The root public key `command` builds with.
fn root_public(command: &Command) -> PathBuf {
    command
        .get_envs()
        .find(|(name, _)| *name == "ADKOS_PUBLIC_KEY")
        .and_then(|(_, value)| value)
        .map_or_else(public_key_path, PathBuf::from)
}

/// Fails unless the cryptographic crates that pick a vector backend in their
/// build scripts picked their portable one: the images are built without SSE
/// and the kernel saves no vector state.
fn portable_only(output: &Path) -> Result {
    for entry in fs::read_dir(output.join("build"))? {
        let directory = entry?.path();
        let name = directory.file_name().unwrap_or_default().to_string_lossy();
        let Ok(script) = fs::read_to_string(directory.join("output")) else {
            continue;
        };
        let vector = (name.starts_with("curve25519-dalek-")
            && !script.contains("curve25519_dalek_backend=\"serial\""))
            || (name.starts_with("libcrux-") && script.contains("simd256"));
        if vector {
            return Err(format!("{name} picked a vector backend; see .cargo/config.toml").into());
        }
    }
    Ok(())
}

/// Builds the user programs with `command`, a Cargo command set up by the
/// caller but given no subcommand yet, into `target`, and archives them.
fn initrd(
    command: &mut Command,
    profile: Profile,
    scenarios: bool,
    target: &Path,
) -> Result<Vec<u8>> {
    let _alone = lock_builds(target)?;
    command
        .env("CARGO_PROFILE_RELEASE_LTO", "false")
        .args([
            "build",
            "--package",
            USER_PACKAGE,
            "--target",
            KERNEL.target,
        ])
        .arg("--target-dir")
        .arg(target);
    if !matches!(profile, Profile::Debug) {
        command.arg("--release");
    }
    if let Some((commit, tree)) = commit() {
        command.env("ADKOS_COMMIT", commit).env("ADKOS_TREE", tree);
    }
    if scenarios {
        crate::ek::check_test_ca()?;
        command.args(["--features", "scenarios"]);
    }
    run(command)?;
    let built = target.join(KERNEL.target).join(profile.cargo_directory());
    let root_public = root_public(command);
    let programs = archived_programs(scenarios)
        .map(|name| {
            let program = built.join(name);
            crate::compiled_files::check(&workspace(), &program, &root_public)?;
            Ok((name, fs::read(program)?))
        })
        .collect::<Result<Vec<_>>>()?;
    let files: Vec<(&str, &[u8])> = programs
        .iter()
        .map(|(name, data)| (*name, data.as_slice()))
        .collect();
    adkos_initrd::archive(&files)
        .map_err(|error| format!("the initrd cannot hold the programs: {error:?}").into())
}

/// The commit the workspace is at, in 12 hex digits, and `clean` or
/// `changed` for its tracked files, for the report of a test mode boot;
/// `None` outside a git checkout.
fn commit() -> Option<(String, &'static str)> {
    let git = |arguments: &[&str]| {
        Command::new("git")
            .current_dir(workspace())
            .args(arguments)
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| output.stdout)
    };
    let commit = String::from_utf8(git(&["rev-parse", "HEAD"])?).ok()?;
    let commit = commit.get(..12)?;
    let changes = git(&["status", "--porcelain", "--untracked-files=no"])?;
    let tree = if changes.is_empty() {
        "clean"
    } else {
        "changed"
    };
    Some((String::from(commit), tree))
}

fn install(image: &[u8], destination: &Path) -> Result {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(destination, image)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_is_one_rustc_reads_and_git_tracks() {
        let toy = workspace().join("pgo/toy.bin");
        assert!(profile_use(Some(&toy)).unwrap().is_some());
        assert!(tracked(&toy).unwrap());
        let cut = std::env::temp_dir().join(format!("adkos-profile-{}", std::process::id()));
        fs::write(&cut, &fs::read(&toy).unwrap()[..100]).unwrap();
        assert!(profile_use(Some(&cut)).is_err());
        assert!(!tracked(&cut).unwrap());
        fs::remove_file(cut).unwrap();
    }

    #[test]
    fn builds_into_one_directory_wait_for_each_other() {
        let target =
            std::env::temp_dir().join(format!("adkos-build-lock-{}/target", std::process::id()));
        let first = lock_builds(&target).unwrap();
        let second = File::open(target.join("xtask-builds.lock")).unwrap();
        assert!(second.try_lock().is_err());
        drop(first);
        second.lock().unwrap();
        fs::remove_dir_all(target.parent().unwrap()).unwrap();
    }
}
