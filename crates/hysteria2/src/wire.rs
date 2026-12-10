use crate::invalid;
use bytes::{Buf, Bytes};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) const MAX_ADDRESS: usize = 2048;

pub(crate) fn address(value: &str) -> io::Result<()> {
    let authority = value
        .parse::<http::uri::Authority>()
        .map_err(|_| invalid("invalid Hysteria2 destination"))?;
    if value.len() > MAX_ADDRESS
        || value.contains('@')
        || authority.host().is_empty()
        || authority.port_u16().unwrap_or(0) == 0
    {
        return Err(invalid("invalid Hysteria2 destination"));
    }
    Ok(())
}

pub(crate) fn put_number(value: usize, buf: &mut Vec<u8>) {
    if value < 64 {
        buf.push(value as u8);
    } else if value < 16384 {
        buf.extend_from_slice(&(0x4000 | value as u16).to_be_bytes());
    } else {
        buf.extend_from_slice(&(0x80000000 | value as u32).to_be_bytes());
    }
}

pub(crate) fn from_bytes(buf: &mut Bytes) -> Option<usize> {
    let first = *buf.first()?;
    let width = 1 << (first >> 6);
    if buf.len() < width {
        return None;
    }
    let mut value = u64::from(buf.get_u8() & 63);
    for _ in 1..width {
        value = (value << 8) | u64::from(buf.get_u8());
    }
    usize::try_from(value).ok()
}

pub(crate) async fn number(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let first = stream.read_u8().await?;
    let width = 1 << (first >> 6);
    let mut value = u64::from(first & 63);
    for _ in 1..width {
        value = (value << 8) | u64::from(stream.read_u8().await?);
    }
    Ok(value)
}

pub(crate) async fn field(
    stream: &mut (impl AsyncRead + Unpin),
    limit: usize,
) -> io::Result<Vec<u8>> {
    let len = number(stream).await?;
    if len > limit as u64 {
        return Err(invalid("Hysteria2 field exceeds limit"));
    }
    let mut value = vec![0; len as usize];
    stream.read_exact(&mut value).await?;
    Ok(value)
}
