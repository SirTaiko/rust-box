use crate::wire::invalid;
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_SOCK_DIAG};
use std::{
    fs, io,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
};

const RESOLVE_SOCKET: &str = "/run/systemd/resolve/io.systemd.Resolve";

/// A file-capability process cannot stat another UID's /proc/PID/ns/net.
/// A connected Varlink socket attests to the daemon PID. The exact filesystem
/// socket must also be a listener in our namespace's kernel socket table.
pub(super) fn same_namespace(pid: u32) -> io::Result<bool> {
    let path = fs::symlink_metadata(RESOLVE_SOCKET)?;
    if !path.file_type().is_socket() {
        return Ok(false);
    }
    let peer = UnixStream::connect(RESOLVE_SOCKET)?;
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // Both output arguments refer to writable storage of the size passed.
    if unsafe {
        libc::getsockopt(
            peer.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let current = fs::symlink_metadata(RESOLVE_SOCKET)?;
    if credentials.pid as u32 != pid
        || credentials.uid != path.uid()
        || current.ino() != path.ino()
        || current.dev() != path.dev()
    {
        return Ok(false);
    }
    // UNIX_DIAG_VFS uses the kernel's 12:20 major/minor layout, unlike dev_t.
    let device = (libc::major(path.dev()) << 20) | libc::minor(path.dev());
    let mut vfs = [0; 8];
    let inode = u32::try_from(path.ino())
        .map_err(|_| invalid("resolver socket inode is outside the diagnostic range"))?;
    vfs[..4].copy_from_slice(&inode.to_ne_bytes());
    vfs[4..].copy_from_slice(&device.to_ne_bytes());
    has_listener(vfs)
}

fn has_listener(vfs: [u8; 8]) -> io::Result<bool> {
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const UNIX_DIAG_VFS: u16 = 1;
    const TCP_LISTEN: u8 = 10;
    let mut socket = Socket::new(NETLINK_SOCK_DIAG)?;
    socket.bind_auto()?;
    let kernel = SocketAddr::new(0, 0);
    socket.connect(&kernel)?;
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    // Limit a synchronous platform check even if the kernel dump stalls.
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            size_of_val(&timeout) as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // nlmsghdr followed by unix_diag_req (linux/unix_diag.h).
    let mut request = [0; 40];
    request[..4].copy_from_slice(&40u32.to_ne_bytes());
    request[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    request[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    request[8..12].copy_from_slice(&1u32.to_ne_bytes());
    request[16] = libc::AF_UNIX as u8;
    request[20..24].copy_from_slice(&(1u32 << TCP_LISTEN).to_ne_bytes());
    request[28..32].copy_from_slice(&2u32.to_ne_bytes()); // UDIAG_SHOW_VFS
    socket.send(&request, 0)?;
    let mut buf = Vec::with_capacity(65_536);
    for _ in 0..64 {
        buf.clear();
        let (_, sender) = socket.recv_from(&mut buf, 0)?;
        if sender != kernel {
            return Err(invalid("unexpected resolver socket diagnostic sender"));
        }
        let mut data = buf.as_slice();
        while let Some(header) = data.get(..16) {
            let len = u32::from_ne_bytes(header[..4].try_into().unwrap()) as usize;
            let kind = u16::from_ne_bytes(header[4..6].try_into().unwrap());
            if len < 16 || len > data.len() {
                return Err(invalid("invalid resolver socket diagnostic length"));
            }
            if kind == libc::NLMSG_DONE as u16 {
                return Ok(false);
            }
            if kind != SOCK_DIAG_BY_FAMILY
                || len < 32
                || data[16] != libc::AF_UNIX as u8
                || data[18] != TCP_LISTEN
            {
                return Err(invalid("unexpected resolver socket diagnostic record"));
            }
            let mut attrs = &data[32..len]; // unix_diag_msg follows the netlink header.
            while let Some(header) = attrs.get(..4) {
                let len = usize::from(u16::from_ne_bytes(header[..2].try_into().unwrap()));
                let kind = u16::from_ne_bytes(header[2..4].try_into().unwrap());
                if len < 4 || len > attrs.len() {
                    return Err(invalid("invalid resolver socket diagnostic attribute"));
                }
                if kind == UNIX_DIAG_VFS && attrs[4..len] == vfs {
                    return Ok(true);
                }
                attrs = attrs.get(len.next_multiple_of(4)..).unwrap_or_default();
            }
            data = data.get(len.next_multiple_of(4)..).unwrap_or_default();
        }
    }
    Err(invalid("resolver socket diagnostic exceeds limit"))
}
