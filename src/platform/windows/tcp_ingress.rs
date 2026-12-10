use super::{
    check,
    host::{adapter_guid, system_directory},
};
use std::{
    ffi::OsStr,
    io::{self, BufRead, BufReader, Read},
    net::{IpAddr, SocketAddr},
    os::windows::{ffi::OsStrExt, process::CommandExt},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::NetworkManagement::{
    IpHelper::{ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex},
    Ndis::NET_LUID_LH,
};

use windows_sys::{
    Win32::System::{
        Rpc::{RPC_S_UUID_LOCAL_ONLY, UuidCreate},
        Threading::CREATE_NO_WINDOW,
    },
    core::GUID,
};

fn script_line(script: &'static str) -> io::Result<String> {
    let line = script
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect::<Vec<_>>()
        .join(" ");
    // Scripts are build-time constants. Quoted PowerShell arguments may never
    // expand cmd variables or terminate their enclosing command-line argument.
    if line.contains(['"', '%']) {
        return Err(io::Error::other(
            "invalid built-in Windows firewall command",
        ));
    }
    Ok(line)
}

pub(crate) struct TcpIngress {
    pipe: Option<ChildStdin>,
    helper: Child,
}

impl TcpIngress {
    pub(crate) fn allow(interface: &str, local: SocketAddr, peer: IpAddr) -> io::Result<Self> {
        let alias: Vec<_> = OsStr::new(interface).encode_wide().chain([0]).collect();
        let mut luid = NET_LUID_LH::default();
        check(unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) })?;
        let mut index = 0;
        check(unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) })?;
        let id = adapter_guid(index)?;
        let mut rule = GUID::from_u128(0);
        let status = unsafe { UuidCreate(&mut rule) };
        if status != 0 && status != RPC_S_UUID_LOCAL_ONLY {
            return Err(io::Error::from_raw_os_error(status));
        }
        let rule = uuid::Uuid::from_fields(rule.data1, rule.data2, rule.data3, &rule.data4);
        let system = system_directory()?;
        let home = system.join("WindowsPowerShell/v1.0");
        let setup = script_line(include_str!("tcp_ingress.ps1"))?;
        let remove = script_line(include_str!("tcp_ingress_remove.ps1"))?;
        // /S /C strips exactly the outer pair of quotes. All shell syntax and
        // variable names here are constant; adapter, app, rule and port values
        // are consumed only by PowerShell as data. No command file is created.
        let chain = format!(
            r#"""%MVPN_INTERNAL_PS%" -NoProfile -NoLogo -NonInteractive -Command "{setup}" & (if errorlevel 2 exit /b 2) & (if not errorlevel 1 set /p MVPN_INTERNAL_WAIT= >nul) & "%MVPN_INTERNAL_PS%" -NoProfile -NoLogo -NonInteractive -Command "{remove}" >nul""#
        );
        let mut helper = Command::new(system.join("cmd.exe"))
            .creation_flags(CREATE_NO_WINDOW)
            .current_dir(&system)
            .args(["/D", "/Q", "/V:OFF", "/S", "/C"])
            .raw_arg(chain)
            .env("PSModulePath", home.join("Modules"))
            .env("MVPN_INTERNAL_PS", home.join("powershell.exe"))
            .env("MVPN_INTERNAL_RULE", format!("mvpn-core-{rule}"))
            .env("MVPN_INTERNAL_INDEX", index.to_string())
            .env("MVPN_INTERNAL_GUID", id.to_string())
            .env("MVPN_INTERNAL_EXE", std::env::current_exe()?)
            .env("MVPN_INTERNAL_PORT", local.port().to_string())
            .env("MVPN_INTERNAL_LOCAL", local.ip().to_string())
            .env("MVPN_INTERNAL_PEER", peer.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdout = helper.stdout.take().expect("piped firewall helper stdout");
        let owner = Self {
            pipe: helper.stdin.take(),
            helper,
        };
        let (send, recv) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("mvpn-firewall-ready".into())
            .spawn(move || {
                let mut line = String::new();
                let ready = BufReader::new(stdout.take(128))
                    .read_line(&mut line)
                    .map(|_| line);
                let _ = send.send(ready);
            })?;
        let line = recv.recv_timeout(Duration::from_secs(25)).map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "Windows Defender helper did not become ready",
            )
        })??;
        if line.trim() != "READY" {
            return Err(io::Error::other(
                "cannot register a dynamic Windows Defender rule for the Wintun listener",
            ));
        }
        Ok(owner)
    }
}

impl Drop for TcpIngress {
    fn drop(&mut self) {
        // EOF also occurs when Windows terminates the parent without running
        // destructors. Allow the helper to finish deletion independently if the
        // firewall service takes longer than the ordinary shutdown budget.
        drop(self.pipe.take());
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            match self.helper.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => thread::sleep(Duration::from_millis(50)),
            }
        }
    }
}
