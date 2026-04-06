use crate::{Error, RepositoryExt};
use std::path::{Path, PathBuf};
use tuf::crypto::{Ed25519PrivateKey, PrivateKey};
use tuf::pouf::Pouf1;
use tuf::repo_builder::{RepoBuilder, Targets};
use tuf::repository::FileSystemRepository;

const PRIVATE_PREFIX: &str = "private";
const ROOT_PREFIX: &str = "root";
const SNAPSHOT_PREFIX: &str = "snapshot";
const TARGET_PREFIX: &str = "target";
const TIMESTAMP_PREFIX: &str = "timestamp";

const KEY_EXTENSION: &str = "der";

pub struct Repository {
    path: PathBuf,
    inner: FileSystemRepository<Pouf1>,
    keys: Keys,
}
impl Repository {
    pub fn builder(
        &mut self,
    ) -> Result<RepoBuilder<'_, Pouf1, FileSystemRepository<Pouf1>, Targets<Pouf1>>, Error> {
        Ok(RepoBuilder::create(Self::open(&self.path)?)
            .trusted_root_keys(&self.keys.as_root())
            .trusted_snapshot_keys(&self.keys.as_snapshot())
            .trusted_targets_keys(&self.keys.as_target())
            .trusted_timestamp_keys(&self.keys.as_timestamp())
            .stage_root_with_builder(|builder| builder.consistent_snapshot(true))?)
    }
}
impl RepositoryExt for Repository {}

pub struct Keys {
    root: Vec<Ed25519PrivateKey>,
    snapshot: Vec<Ed25519PrivateKey>,
    target: Vec<Ed25519PrivateKey>,
    timestamp: Vec<Ed25519PrivateKey>,
}

impl Keys {
    pub fn as_root(&self) -> Vec<&dyn PrivateKey> {
        self.root.iter().map(|s| s as &dyn PrivateKey).collect()
    }
    pub fn as_snapshot(&self) -> Vec<&dyn PrivateKey> {
        self.root.iter().map(|s| s as &dyn PrivateKey).collect()
    }
    pub fn as_target(&self) -> Vec<&dyn PrivateKey> {
        self.root.iter().map(|s| s as &dyn PrivateKey).collect()
    }
    pub fn as_timestamp(&self) -> Vec<&dyn PrivateKey> {
        self.root.iter().map(|s| s as &dyn PrivateKey).collect()
    }

    /// Load keys from a specified private folder path. These keys shold be contained in seperate
    /// folders for each role set of keys.
    /// - <path>/root
    /// - <path>/snapshot
    /// - <path>/targets
    /// - <path>/timestamp
    pub fn from_private_path<P: AsRef<Path>>(path: P) -> Result<Self, Error> {
        let path = path.as_ref();

        let root = load_keys_folder(path.join(ROOT_PREFIX))?;
        let snapshot = load_keys_folder(path.join(SNAPSHOT_PREFIX))?;
        let target = load_keys_folder(path.join(TARGET_PREFIX))?;
        let timestamp = load_keys_folder(path.join(TIMESTAMP_PREFIX))?;

        Ok(Self {
            root,
            snapshot,
            target,
            timestamp,
        })
    }

    pub fn create<P: AsRef<Path>>(path: P) -> Result<Self, Error> {
        Ok(Self {
            root: vec![generate_key()?],
            snapshot: vec![generate_key()?],
            target: vec![generate_key()?],
            timestamp: vec![generate_key()?],
        })
    }
}

pub(crate) fn load_keys_folder<P: AsRef<Path>>(folder: P) -> Result<Vec<Ed25519PrivateKey>, Error> {
    let mut keys = vec![];

    for entry in std::fs::read_dir(folder.as_ref())?
        .into_iter()
        .filter(|r| r.is_ok())
        .map(|r| r.unwrap().path())
        .filter(|r| r.is_file())
        .filter(|r| r.extension() == Some(std::ffi::OsStr::new(KEY_EXTENSION)))
    {
        keys.push(Ed25519PrivateKey::from_ed25519(
            &std::fs::read_to_string(entry)?.into_bytes(),
        )?);
    }

    Ok(keys)
}

pub(crate) fn generate_key() -> Result<Ed25519PrivateKey, Error> {
    let mut csprng = rand_core::OsRng;
    let signing_key: ed25519_dalek::SigningKey = ed25519_dalek::SigningKey::generate(&mut csprng);

    Ok(Ed25519PrivateKey::from_ed25519(signing_key.as_bytes())?)
}
