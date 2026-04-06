use crate::{Error, RepositoryExt};
use hyper::client::HttpConnector;
use std::path::{Path, PathBuf};
use tuf::client::{Client as TufClient, Config as TufConfig};
use tuf::crypto::PublicKey;
use tuf::pouf::Pouf1;
use tuf::repository::{
    FileSystemRepository, HttpRepository, HttpRepositoryBuilder,
};

#[derive(Clone, Debug)]
pub struct Config {
    pub local_path: PathBuf,
    pub remote_uri: url::Url,

    pub tuf_config: TufConfig,
}

pub struct Repository {
    config: Config,
    client: TufClient<Pouf1, FileSystemRepository<Pouf1>, HttpRepository<HttpConnector, Pouf1>>,
}
impl Repository {
    pub async fn update(&mut self) -> Result<bool, Error> {
        Ok(self.client.update().await?)
    }

    pub async fn with_local<P: AsRef<Path>>(config: Config) -> Result<Self, Error> {
        let local = Self::open(&config.local_path)?;
        let remote =
            HttpRepositoryBuilder::new(config.remote_uri.clone(), hyper::Client::new()).build();

        let client =
            TufClient::with_trusted_local(config.tuf_config.clone(), local, remote).await?;

        Ok(Self { config, client })
    }
}
impl RepositoryExt for Repository {}

pub struct Keys {
    root: Vec<PublicKey>,
}

const ROOT_PREFIX: &str = "root";
const KEY_EXTENSION: &str = "der";

impl Keys {
    /// Load keys from a specified private folder path. These keys shold be contained in seperate
    /// folders for each role set of keys.
    /// - <path>/root
    /// - <path>/snapshot
    /// - <path>/targets
    /// - <path>/timestamp
    pub fn from_private_path<P: AsRef<Path>>(path: P) -> Result<Self, Error> {
        let path = path.as_ref();

        let root = load_keys_folder(path.join(ROOT_PREFIX))?;

        Ok(Self { root })
    }
}

pub(crate) fn load_keys_folder<P: AsRef<Path>>(folder: P) -> Result<Vec<PublicKey>, Error> {
    let mut keys = vec![];

    for entry in std::fs::read_dir(folder.as_ref())?
        .into_iter()
        .filter(|r| r.is_ok())
        .map(|r| r.unwrap().path())
        .filter(|r| r.is_file())
        .filter(|r| r.extension() == Some(std::ffi::OsStr::new(KEY_EXTENSION)))
    {
        keys.push(PublicKey::from_ed25519(
            std::fs::read_to_string(entry)?.into_bytes(),
        )?);
    }

    Ok(keys)
}
