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
        let mut child = Command::new("/bin/sh")
            .args(["-c", include_str!("lease.sh")])
            .env_clear()
            .env("LC_ALL", "C")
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
        writeln!(input, "{operation}")?;
        input.flush()?;
        let mut response = String::new();
        if self.replies.read_line(&mut response)? == 0 || response != "ok\n" {
            return Err(io::Error::other(
                "could not install TUN policy; see OS diagnostic",
            ));
        }
        Ok(())
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        drop(self.input.take());
        let _ = self.child.wait();
    }
}
