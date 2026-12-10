use std::path::Path;

/// Check the opened handle as well as bounding the read. A concurrent rename
/// replacing a regular path with a FIFO must not make validation wait for a writer.
pub(crate) fn read_regular_file(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    use std::{
        fs::OpenOptions,
        io::{self, Read},
    };
    fn invalid_file() -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file within size limit",
        )
    }
    let acceptable =
        |metadata: std::fs::Metadata| metadata.is_file() && metadata.len() <= limit as u64;
    if !acceptable(path.metadata()?) {
        return Err(invalid_file());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    let len = meta.len();
    if !acceptable(meta) {
        return Err(invalid_file());
    }
    let mut bytes = Vec::with_capacity(len as usize);
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid_file());
    }
    Ok(bytes)
}
