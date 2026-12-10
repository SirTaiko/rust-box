//! The database is native to this engine. Its filename is derived from the
//! configured sing-box cache path; opening a bbolt cache as SQLite would corrupt it.
use ipnet::Ipv4Net;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{
    fs::OpenOptions,
    io,
    net::{IpAddr, Ipv4Addr},
    path::Path,
    sync::Mutex,
    time::Duration,
};

pub(super) struct FakeIp {
    db: Mutex<Connection>,
    pool: Ipv4Net,
}
fn storage_error(_: rusqlite::Error) -> io::Error {
    io::Error::other("FakeIP database operation failed")
}
impl FakeIp {
    pub fn open(path: &Path, pool: Ipv4Net) -> io::Result<Self> {
        let mut filename = path.as_os_str().to_owned();
        filename.push(".mvpn-fakeip.sqlite3");
        let path = Path::new(&filename);
        let mut open = OpenOptions::new();
        open.write(true).read(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open.mode(0o600);
        }
        match open.open(path) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && path.is_file() => {}
            Err(_) => return Err(io::Error::other("cannot create FakeIP database")),
        }
        let mut db = Connection::open(path).map_err(storage_error)?;
        db.busy_timeout(Duration::from_secs(2))
            .map_err(storage_error)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS pool (slot INTEGER PRIMARY KEY CHECK(slot=1), network TEXT NOT NULL); CREATE TABLE IF NOT EXISTS mapping (address INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);").map_err(storage_error)?;
        tx.execute(
            "INSERT OR IGNORE INTO pool(slot,network) VALUES (1,?1)",
            [pool.to_string()],
        )
        .map_err(storage_error)?;
        let configured: String = tx
            .query_row("SELECT network FROM pool WHERE slot=1", [], |r| r.get(0))
            .map_err(storage_error)?;
        if configured != pool.to_string() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FakeIP pool differs from persistent cache; use another cache path",
            ));
        }
        tx.commit().map_err(storage_error)?;
        Ok(Self {
            db: Mutex::new(db),
            pool,
        })
    }
    pub fn allocate(&self, name: &str) -> io::Result<Ipv4Addr> {
        let mut db = self.db.lock().unwrap();
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        let stored: Option<u32> = tx
            .query_row("SELECT address FROM mapping WHERE name=?1", [name], |r| {
                r.get(0)
            })
            .optional()
            .map_err(storage_error)?;
        if let Some(address) = stored {
            return Ok(address.into());
        }
        // Keep the network, gateway and broadcast addresses reserved. Refuse an
        // exhausted pool instead of reassigning an address an OS may still cache.
        let highest: Option<u32> = tx
            .query_row("SELECT MAX(address) FROM mapping", [], |r| r.get(0))
            .map_err(storage_error)?;
        let next = highest
            .unwrap_or(u32::from(self.pool.network()) + 1)
            .checked_add(1)
            .filter(|v| *v < u32::from(self.pool.broadcast()))
            .ok_or_else(|| io::Error::other("FakeIP address pool exhausted"))?;
        tx.execute(
            "INSERT INTO mapping(address,name) VALUES(?1,?2)",
            params![next, name],
        )
        .map_err(storage_error)?;
        tx.commit().map_err(storage_error)?;
        Ok(next.into())
    }
    pub fn reverse(&self, ip: IpAddr) -> io::Result<Option<String>> {
        let IpAddr::V4(ip) = ip else { return Ok(None) };
        if !self.pool.contains(&ip) {
            return Ok(None);
        }
        let name = self
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT name FROM mapping WHERE address=?1",
                [u32::from(ip)],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage_error)?;
        name.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "unknown address in FakeIP pool")
        })
        .map(Some)
    }
}
