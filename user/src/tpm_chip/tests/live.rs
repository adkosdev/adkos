//! swtpm, which the tapes are recorded from.

extern crate std;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

use adkos_bytes::be;

const PORT: u16 = 23_210;
const CONTROL: u16 = 23_211;

/// A software TPM that keeps its state from one power on to the next.
#[derive(Debug)]
pub(super) struct Swtpm {
    state: PathBuf,
    child: Child,
    stream: TcpStream,
    /// The code of a command it does not run, and what it answers to it.
    pub(super) instead: Option<(u32, Vec<u8>)>,
}

impl Swtpm {
    /// A new TPM, on, with its state in a directory of its own.
    pub(super) fn new() -> Self {
        let state = std::env::temp_dir().join("adkos-tape");
        if state.exists() {
            std::fs::remove_dir_all(&state).unwrap();
        }
        std::fs::create_dir(&state).unwrap();
        let (child, stream) = start(&state);
        Self {
            state,
            child,
            stream,
            instead: None,
        }
    }

    /// Cuts the power and gives it back.
    pub(super) fn restart(&mut self) {
        self.stop();
        (self.child, self.stream) = start(&self.state);
    }

    /// Another TPM in its place.
    pub(super) fn replace(&mut self) {
        self.stop();
        std::fs::remove_dir_all(&self.state).unwrap();
        std::fs::create_dir_all(&self.state).unwrap();
        (self.child, self.stream) = start(&self.state);
    }

    fn stop(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    /// Sends `command` until the TPM runs it, as the transport does.
    pub(super) fn call(&mut self, command: &[u8]) -> Vec<u8> {
        if let Some((code, answer)) = &self.instead
            && *code == super::tape::code(command)
        {
            return answer.clone();
        }
        loop {
            let answer = self.send(command);
            if adkos_tpm::done(&answer) != Err(adkos_tpm::RETRY) {
                return answer;
            }
        }
    }

    fn send(&mut self, command: &[u8]) -> Vec<u8> {
        self.stream.write_all(command).unwrap();
        let mut answer = vec![0; 10];
        self.stream.read_exact(&mut answer).unwrap();
        let len = be::u32([answer[2], answer[3], answer[4], answer[5]]);
        answer.resize(usize::try_from(len).unwrap(), 0);
        self.stream.read_exact(&mut answer[10..]).unwrap();
        answer
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        self.stop();
        std::fs::remove_dir_all(&self.state).unwrap();
    }
}

fn start(state: &std::path::Path) -> (Child, TcpStream) {
    let mut child = Command::new("swtpm")
        .args(["socket", "--tpm2", "--flags", "not-need-init"])
        .arg("--tpmstate")
        .arg(format!("dir={}", state.display()))
        .args(["--server", &format!("type=tcp,port={PORT}")])
        .args(["--ctrl", &format!("type=tcp,port={CONTROL}")])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", PORT)) {
            return (child, stream);
        }
        sleep(Duration::from_millis(50));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    panic!("swtpm did not open its port");
}
