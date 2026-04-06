use std::path::Path;
use tuf::pouf::Pouf1;
use tuf::repository::{FileSystemRepository, FileSystemRepositoryBuilder};

#[cfg(feature = "client")]
pub mod server;

#[cfg(feature = "client")]
pub mod client;

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error(transparent)]
    FileError(#[from] std::io::Error),
    #[error(transparent)]
    TufError(#[from] tuf::error::Error),
}

pub trait RepositoryExt {
    fn open<P: AsRef<Path>>(path: P) -> Result<FileSystemRepository<Pouf1>, Error> {
        let builder = FileSystemRepositoryBuilder::new(path.as_ref());

        Ok(builder.build())
    }
}
