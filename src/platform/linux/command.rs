use std::{io, os::unix::process::CommandExt, process::Command};

/// File capabilities on the core do not survive exec of ordinary iproute2
/// programs. Pass only NET_ADMIN to a child with fixed executable and input.
/// The parent's inheritable and ambient sets are never changed.
pub(super) fn with_net_admin(command: &mut Command) {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }

    #[repr(C)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    const NET_ADMIN: i32 = 12;
    const BIT: u32 = 1 << NET_ADMIN;
    // The paths and arguments are chosen by the policy implementation. Clear
    // user-controlled loader settings before the child can gain ambient caps.
    command.env_clear().env("LC_ALL", "C");
    // Only async-signal-safe syscalls and stack data are used after fork.
    unsafe {
        command.pre_exec(|| {
            let mut header = Header {
                version: 0x2008_0522,
                pid: 0,
            };
            let mut data: [Data; 2] = std::mem::zeroed();
            if libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) < 0 {
                return Err(io::Error::last_os_error());
            }
            if data[0].effective & BIT == 0 {
                return Ok(());
            }
            // Root already receives its permitted capabilities on exec.
            if libc::geteuid() == 0 {
                return Ok(());
            }
            data[0].inheritable |= BIT;
            if libc::syscall(libc::SYS_capset, &header, data.as_ptr()) < 0
                || libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_RAISE,
                    NET_ADMIN,
                    0,
                    0,
                ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}
