use std::{
    io::{self, BufRead, BufReader, Write},
    os::unix::process::CommandExt,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

pub(super) struct Lease {
    child: Child,
    input: Option<ChildStdin>,
    replies: BufReader<ChildStdout>,
}
impl Lease {
    pub fn spawn() -> io::Result<Self> {
        let mut command = Command::new("/bin/sh");
        super::command::with_net_admin(&mut command);
        let mut child = command
            .args(["-c", include_str!("lease.sh")])
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let input = child.stdin.take();
        let replies = BufReader::new(child.stdout.take().unwrap());
        Ok(Self {
            child,
            input,
            replies,
        })
    }
    pub fn request(&mut self, operation: &str) -> io::Result<()> {
        let input = self.input.as_mut().unwrap();
        let lost = |_| io::Error::new(io::ErrorKind::BrokenPipe, "lost Linux TUN policy helper");
        writeln!(input, "{operation}").map_err(lost)?;
        input.flush().map_err(lost)?;
        let mut response = String::new();
        match self.replies.read_line(&mut response).map_err(lost)? {
            _ if response == "ok\n" => Ok(()),
            _ if response == "error\n" => Err(io::Error::other(
                "could not install TUN policy; see OS diagnostic",
            )),
            _ => Err(lost(io::Error::other("invalid TUN helper response"))),
        }
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        drop(self.input.take());
        let _ = self.child.wait();
    }
}
