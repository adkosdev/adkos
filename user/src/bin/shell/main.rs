//! Attack: pending COB-3, logic moved to libraries with host tests, fuzz and
//! mutants

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

mod file_steps;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_bytes::le;
use adkos_console::{Ahead, Editor, MAX_LINE, STOP, printable};
use adkos_crypto::Secret;
use adkos_protocols::file::Request as FileRequest;
use adkos_protocols::install;
use adkos_wire::{self as wire, Bytes, Text, status};

use adkos_shell::Escaped;
use adkos_shell::danger::{self, Care, Go, Level};
use adkos_shell::files::{self, Place};
use adkos_shell::grammar;
use adkos_shell::help;
use adkos_shell::steps::{Failed, LARGEST, answer, deliver, on_file};
use adkos_shell::system::{self, Query};
use adkos_shell::users;
use adkos_shell::{
    Account, Command, Echo, Host, Install, InstallMode, Launch, Names, Peer, Request, Verb,
    account, checks_the_machine, connection, disk_record, install, launch, machine_problem, names,
};
use adkos_user::account_line::{ItemStep, call_for, is_item, item_step, replaces};
use adkos_user::{
    Ended, Error, FOREVER, MAX_MESSAGE, Options, Quota, Text as Line, account as accounts, channel,
    clock, duplicate, file, input, load, protocol, query, receive, release, rights, screen, send,
    sleep, socket, spawn, then_wiped, wait, wait_any, write,
};
use zeroize::Zeroize;

use file_steps::{Service, file_fault, read};

adkos_user::entry!(main);

const INPUT: u64 = 0;
const CONSOLE: u64 = 1;
const NAMESPACE: u64 = 2;
const LAUNCHER: u64 = 3;
const FILES: u64 = 4;
const NET: u64 = 5;
const USERS: u64 = 6;
const SELFTEST: u64 = 7;
const SCREEN: u64 = 8;
const LINE: usize = MAX_LINE;
const _: () = assert!(users::MAX_NAME == adkos_protocols::account::MAX_NAME);
const PROMPT: &[u8] = b"\x1b[33m> \x1b[0m";
const PATIENCE: u32 = 5000;
const UNLISTED: &str = "the install service did not list the disks";
const PAGES_PER_MIB: u64 = 256;
const SECTOR: u64 = adkos_protocols::block::SECTOR as u64;

/// A buffer for a line typed at a secret prompt, wiped when dropped.
fn secret_line() -> Secret<[u8; LINE]> {
    Secret::unfilled()
}

/// A buffer for a reply that may carry a secret (a recovery key, a code or
/// an item's text), wiped when dropped.
fn wiped_reply() -> Secret<[u8; MAX_MESSAGE]> {
    Secret::unfilled()
}

struct Console {
    ahead: Secret<Ahead>,
    line: [u8; 2 * LINE],
    len: usize,
    cut: bool,
    screen: bool,
}

impl Write for Console {
    /// Ends a line at each `\n`; any other control character, which could
    /// move the cursor or clear the screen, is kept as `?`.
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for character in text.chars() {
            if character == '\n' {
                self.end_line()?;
            } else {
                self.push(printable(character));
            }
        }
        Ok(())
    }
}

impl Console {
    /// Drops the keys already typed, so that a confirmation reads only what
    /// is typed after it is asked.
    fn drop_pending(&mut self) -> Result<(), Error> {
        self.ahead.expose_mut().zeroize();
        input::drop_pending(INPUT)
    }

    /// Adds `character` to the line; from the first one that does not fit,
    /// the rest of the line is cut.
    fn push(&mut self, character: char) {
        let mut buffer = [0; 4];
        let bytes = character.encode_utf8(&mut buffer).as_bytes();
        let end = self.len.saturating_add(bytes.len());
        match self.line.get_mut(self.len..end) {
            Some(slot) if !self.cut => {
                slot.copy_from_slice(bytes);
                self.len = end;
            }
            _ => self.cut = true,
        }
    }

    /// Writes the line to the log and the screen, then wipes it: it may
    /// hold a recovery key, a code or an item's text.
    fn end_line(&mut self) -> fmt::Result {
        #[expect(
            clippy::indexing_slicing,
            reason = "len only grows through push, so it stays within the line"
        )]
        let line = &self.line[..self.len];
        let written = write(CONSOLE, line).map_err(|_| fmt::Error);
        if written.is_ok() {
            self.screen = self.screen && show(line);
        }
        self.line.zeroize();
        self.len = 0;
        self.cut = false;
        written.map(drop)
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "the console passes at most 2 * LINE bytes, one less than the buffer"
)]
fn show(line: &[u8]) -> bool {
    let mut text = [0; 2 * LINE + 1];
    text[..line.len()].copy_from_slice(line);
    text[line.len()] = b'\n';
    let shown = screen::text(SCREEN, &text[..=line.len()]).is_ok();
    text.zeroize();
    shown
}

/// The records of `ls disk`, one per disk, which `install` answers in
/// install mode.
fn disks() -> Result<String, protocol::Fault<()>> {
    let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
    let answer = ask_disks(&mut reply, &mut slot)?;
    let mut records = String::new();
    for disk in answer.disks.as_slice() {
        let size = disk.sectors.saturating_mul(SECTOR);
        infallible(disk_record(
            &mut records,
            (disk.name.0, size),
            disk.serial.0,
            disk.own,
            disk.model.0,
        ));
    }
    Ok(records)
}

fn ask_disks<'r>(
    reply: &'r mut [u8; MAX_MESSAGE],
    slot: &'r mut u64,
) -> Result<install::DisksResponse<'r>, protocol::Fault<()>> {
    let request = install::Request::Disks(install::DisksRequest::default());
    protocol::ask(
        FILES,
        |bytes, handles| request.encode(protocol::CALL, install::SINCE, bytes, handles),
        (reply, slot),
        install::SINCE,
        |_| None,
    )
}

/// The kernel's `sys/machine` record, which says whether the machine has
/// the TPM and the IOMMU the base requires.
fn machine(reply: &mut [u8; MAX_MESSAGE]) -> Result<&str, Error> {
    query(NAMESPACE, "/sys/machine", reply)
        .map(|records| core::str::from_utf8(records).unwrap_or_default())
}

/// `install disk`: stops on a machine without what its mode needs (see
/// [`machine_problem`]), shows the partitions `install` would write, and unless
/// `--dry` asks the person to type back what names the disk for good and
/// installs.
fn install_disk(request: &Install<'_>, console: &mut Console) -> fmt::Result {
    let mut reply = [0; MAX_MESSAGE];
    match machine(&mut reply).map(|records| machine_problem(records, request.mode)) {
        Ok(None) => {}
        Ok(Some(problem)) => return writeln!(console, "error: {problem}"),
        Err(error) => return writeln!(console, "error: {}", unread_machine(error)),
    }
    if let Err(fault) = ask_install(request, None, console) {
        return install_fault(fault, console);
    }
    if request.dry {
        return Ok(());
    }
    let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
    let Ok(listed) = ask_disks(&mut reply, &mut slot) else {
        return writeln!(console, "error: {UNLISTED}");
    };
    let Some(disk) = listed
        .disks
        .as_slice()
        .iter()
        .find(|disk| disk.name.0 == request.disk)
    else {
        return install_fault(protocol::Fault::Failed(install::Failure::NotFound), console);
    };
    let what = match (disk.serial.0.is_empty(), disk.model.0.is_empty()) {
        (false, _) => "the end of its serial number that ls disk shows",
        (true, false) => "its model as ls disk shows it",
        (true, true) => "its name",
    };
    let size = disk.sectors.saturating_mul(SECTOR);
    if let Some(warning) = request.mode.warning() {
        writeln!(console, "{warning}")?;
    }
    if console.drop_pending().is_err() {
        return writeln!(console, "error: the keys typed before could not be dropped");
    }
    writeln!(
        console,
        "this erases {} ({size} bytes); to go on, type {what}:",
        request.disk
    )?;
    let mut typed = [0; LINE];
    let confirmation = ask_line(console, &mut typed, true)?;
    match ask_install(request, Some(confirmation), console) {
        Ok(()) => writeln!(console, "installed on {}", request.disk),
        Err(fault) => install_fault(fault, console),
    }
}

/// Writes why `install` refused a step.
fn install_fault(fault: protocol::Fault<install::Failure>, console: &mut Console) -> fmt::Result {
    match fault {
        protocol::Fault::Failed(failure) => {
            writeln!(console, "error: {}", adkos_user::install::explain(failure))
        }
        protocol::Fault::Status(_) => {
            writeln!(
                console,
                "error: only the install image installs; this one does not"
            )
        }
        protocol::Fault::Channel(error) => writeln!(
            console,
            "error: the install service could not be reached: {error:?}"
        ),
    }
}

/// Why the kernel's namespace did not answer a query.
fn unanswered(error: Error) -> &'static str {
    match error {
        Error::NotFound => {
            "the kernel has no such record; ls proc, ls sys and ls dev show what it has"
        }
        _ => "the kernel did not answer the query",
    }
}

/// Why the kernel's machine record could not be read.
fn unread_machine(error: Error) -> &'static str {
    match error {
        Error::AccessDenied => {
            "the shell may not read sys machine, so it cannot tell whether adkos fits here"
        }
        Error::NotFound => {
            "the kernel has no sys machine record, so it cannot tell whether adkos fits here"
        }
        _ => "the kernel did not answer sys machine",
    }
}

/// Asks `install` to install as `request` says once `confirmation` names
/// the disk, or without one only for the partitions it would write, and
/// shows those.
fn ask_install(
    request: &Install<'_>,
    confirmation: Option<&str>,
    console: &mut Console,
) -> Result<(), protocol::Fault<install::Failure>> {
    let mode = match request.mode {
        InstallMode::Strict => install::Mode::Strict,
        InstallMode::NoIommu => install::Mode::NoIommu,
        InstallMode::UnprovenTpm => install::Mode::UnprovenTpm,
    };
    let call = install::Request::Install(
        install::InstallRequest::default()
            .with_name(Text(request.disk))
            .with_confirmation(Text(confirmation.unwrap_or_default()))
            .with_dry(confirmation.is_none())
            .with_mode(mode),
    );
    let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
    let planned: install::InstallResponse<'_> = protocol::ask(
        FILES,
        |bytes, handles| call.encode(protocol::CALL, install::SINCE, bytes, handles),
        (&mut reply, &mut slot),
        install::SINCE,
        install::Failure::from_value,
    )?;
    if confirmation.is_none() {
        for part in planned.partitions.as_slice() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the disk is erased only after a question on the same console, whose failure stops the install"
            )]
            let _ = writeln!(
                console,
                "kind={} first={} sectors={}",
                part.kind.0, part.first, part.sectors
            );
        }
    }
    Ok(())
}

/// Runs a program in the foreground until it ends, or until Ctrl+C kills it.
/// Without the keys nothing else could stop it, so losing them does.
fn run(
    launched: &Launch<'_>,
    unlocked: &Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    let user_session = unlocked.of_grant(launched.grant);
    let mut text = Line::<20>::new();
    text.add(format_args!("{}", launched.argument));
    let Ok(output) = duplicate(CONSOLE, rights::ALL) else {
        return writeln!(
            console,
            "error: no handle is left to lend the program its output"
        );
    };
    let options = Options {
        arguments: core::str::from_utf8(text.as_bytes()).unwrap_or_default(),
        handles: &[output],
        quota: Quota {
            pages: launched.memory.saturating_mul(PAGES_PER_MIB),
            ..Quota::default()
        },
    };
    let started = start(launched.name, &options);
    let child = match started {
        Ok(child) => child,
        Err(why) => {
            release(output);
            return writeln!(console, "error: {why}");
        }
    };
    let mut sessions = Sessions::default();
    let mut stopped = false;
    let ended = loop {
        match wait_any(&[child.process, INPUT, child.channel], FOREVER) {
            Ok(0) => break child.ended(reply),
            Ok(1) => {
                let key = input::receive(INPUT).unwrap_or(STOP);
                stopped =
                    (console.ahead.expose_mut().stops(key) && child.kill().is_ok()) || stopped;
            }
            Ok(_) => serve_child(
                child.channel,
                (launched.grant, user_session),
                &mut sessions,
                reply,
            ),
            Err(error) => break Err(error),
        }
    };
    child.close();
    match ended {
        Ok(Ended::Exited(code)) => writeln!(console, "exited code={code}"),
        Ok(Ended::Killed("killed")) if stopped => writeln!(console, "stopped"),
        Ok(Ended::Killed(fault)) => writeln!(console, "killed {fault}"),
        Err(error) => writeln!(
            console,
            "error: the program could not be followed: {error:?}"
        ),
    }
}

/// What the child agreed to speak with each service the shell lends it.
#[derive(Default)]
struct Sessions {
    files: protocol::Session,
    sockets: protocol::Session,
}

/// Answers the request waiting on the `child`'s channel, with no more than
/// its `grant` allows.
fn serve_child(
    child: u64,
    (grant, user_session): (Option<&str>, Option<u64>),
    sessions: &mut Sessions,
    reply: &mut [u8; MAX_MESSAGE],
) {
    let Ok((len, moved)) = receive(child, reply) else {
        sleep(1);
        return;
    };
    let request = reply
        .get(..len)
        .and_then(|message| wire::Header::decode(message).ok())
        .filter(|(header, _)| header.kind == wire::Kind::Request);
    let carried =
        moved.filter(|_| matches!(request, Some((header, _)) if header.protocol == file::PROTOCOL));
    if let Some(moved) = moved.filter(|_| carried.is_none()) {
        release(moved);
    }
    let Some((header, body)) = request else {
        return;
    };
    let copy = Secret::new(Vec::from(body));
    reply.zeroize();
    let body = copy.expose().as_slice();
    let (session, levels) = match header.protocol {
        file::PROTOCOL => (
            &mut sessions.files,
            protocol::Speaks::levels(file::SINCE, file::SINCE),
        ),
        socket::PROTOCOL => (
            &mut sessions.sockets,
            protocol::Speaks::levels(socket::SINCE, socket::SINCE),
        ),
        _ => return,
    };
    let accepted = protocol::accept(child, session, &header, body, levels);
    let Ok(Some(level)) = accepted else {
        if let Some(moved) = carried {
            release(moved);
        }
        return;
    };
    if header.protocol == file::PROTOCOL {
        let lent = (grant, user_session);
        granted(child, lent, &header, (body, level, carried));
    } else {
        lend(child, grant, &header, (body, level));
    }
}

/// Starts the program `name`: a signed one read from the files service
/// when it is a path, else one of the boot archive; or says why not.
fn start(name: &str, options: &Options<'_>) -> Result<adkos_user::Child, &'static str> {
    if !name.starts_with('/') {
        return spawn(LAUNCHER, name, options).map_err(adkos_user::unstarted);
    }
    let image = read(name, b"")
        .and_then(|mut image| {
            image.extend(read(name, b".sig")?);
            Ok(image)
        })
        .map_err(|fault| match fault {
            file::Fault::Failed(failure) => file::explain(failure),
            _ => "the files service did not hand over the program",
        })?;
    load(LAUNCHER, &image, options).map_err(adkos_user::unstarted)
}

/// Answers a child's file request on the file its launch lent it, if any:
/// `/user/<name>/<item>` through that account's session, while it is the one
/// unlocked, `/file<path>` through files. A handle the child moved goes on to
/// files with `map`, or is closed.
fn granted(
    child: u64,
    (grant, user_session): (Option<&str>, Option<u64>),
    header: &wire::Header,
    (body, level, moved): (&[u8], u32, Option<u64>),
) {
    let mut reply = [0; MAX_MESSAGE];
    let request = FileRequest::decode(header, body, moved.as_slice(), level);
    let maps = matches!(request, Ok(FileRequest::Map(_)));
    let forwarded = match (grant, request) {
        (Some(grant), Ok(request)) if adkos_serve::file::path(&request).is_empty() => {
            if let Some(rest) = grant.strip_prefix("/user/") {
                let item = rest.split_once('/').map(|(_, item)| item);
                match (user_session, item) {
                    (Some(session), Some(item)) => {
                        account_item(child, header, (session, item), &request)
                    }
                    _ => Err(file::Failure::Denied.value()),
                }
            } else if let Some(path) = grant.strip_prefix("/file") {
                forward(child, header, path, request, &mut reply)
            } else {
                Err(file::Failure::Denied.value())
            }
        }
        (_, Err(wire::Error::Method)) => Err(status::UNKNOWN_METHOD),
        (_, Err(_)) => Err(status::BAD_MESSAGE),
        _ => Err(file::Failure::Denied.value()),
    };
    if let Some(moved) = moved.filter(|_| !maps || forwarded.is_err()) {
        release(moved);
    }
    if let Err(code) = forwarded
        && header.transaction != 0
    {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a child that stops draining its channel only loses its own answers"
        )]
        let _ = protocol::answer::<u32>(child, header, Err(code), file::SINCE);
    }
}

/// Text a child writes to an account item: UTF-8 without NUL bytes.
fn text<const N: usize>(data: &[u8]) -> Result<Text<'_, N>, u32> {
    match core::str::from_utf8(data) {
        Ok(text) if !text.contains('\0') => Ok(Text(text)),
        _ => Err(file::Failure::Denied.value()),
    }
}

/// Reads, sets or writes an account item for a child, which sees it as a
/// file, through the account's `session`.
fn account_item(
    child: u64,
    header: &wire::Header,
    (session, item): (u64, &str),
    request: &FileRequest<'_>,
) -> Result<(), u32> {
    let denied = file::Failure::Denied.value();
    let item = Text(item);
    let call = match request {
        FileRequest::Get(_) => {
            accounts::Request::Get(accounts::GetRequest::default().with_item(item))
        }
        FileRequest::Set(set) => accounts::Request::Set(
            accounts::SetRequest::default()
                .with_item(item)
                .with_text(text(set.data.0)?),
        ),
        FileRequest::Write(write) => accounts::Request::Write(
            accounts::WriteRequest::default()
                .with_item(item)
                .with_offset(write.offset)
                .with_text(text(write.data.0)?),
        ),
        _ => return Err(denied),
    };
    let mut buffer = wiped_reply();
    let (reply, mut slot) = (buffer.expose_mut(), 0);
    let sent = if let FileRequest::Get(get) = request {
        let got = accounts::call::<accounts::GetResponse<'_>>(session, &call, reply, &mut slot)
            .map_err(|_| denied)?;
        let bytes = got.data.0;
        let rest = usize::try_from(get.offset)
            .ok()
            .and_then(|start| bytes.get(start..))
            .ok_or(file::Failure::TooLarge.value())?;
        if header.transaction == 0 {
            return Ok(());
        }
        let data = rest.get(..file::MAX_DATA).unwrap_or(rest);
        let response = file::GetResponse::default().with_data(Bytes(data));
        protocol::answer(child, header, Ok(&response), file::SINCE)
    } else {
        accounts::call::<accounts::SetResponse>(session, &call, reply, &mut slot)
            .map_err(|_| denied)?;
        if header.transaction == 0 {
            return Ok(());
        }
        protocol::answer(
            child,
            header,
            Ok(&file::SetResponse::default()),
            file::SINCE,
        )
    };
    sent.map(drop).map_err(|_| denied)
}

/// Passes a child's request on to files with the lent path in place of its
/// empty one, and its answer back with the child's transaction.
fn forward(
    child: u64,
    header: &wire::Header,
    path: &str,
    request: FileRequest<'_>,
    reply: &mut [u8; MAX_MESSAGE],
) -> Result<(), u32> {
    let path = Text(path);
    let request = match request {
        FileRequest::Get(get) => FileRequest::Get(get.with_path(path)),
        FileRequest::Set(set) => FileRequest::Set(set.with_path(path)),
        FileRequest::Write(write) => FileRequest::Write(write.with_path(path)),
        FileRequest::Map(map) => FileRequest::Map(map.with_path(path)),
        _ => return Err(file::Failure::Denied.value()),
    };
    let (answer, body, handle) = protocol::call(
        FILES,
        |bytes, handles| request.encode(protocol::CALL, file::SINCE, bytes, handles),
        reply,
    )
    .map_err(|_| file::Failure::Device.value())?;
    let relayed = wire::Header {
        transaction: header.transaction,
        ..answer
    };
    let sent = (header.transaction != 0).then(|| {
        let mut message = Vec::from(relayed.encode());
        message.extend_from_slice(body);
        send(child, &message, handle)
    });
    if !matches!(sent, Some(Ok(_)))
        && let Some(handle) = handle
    {
        release(handle);
    }
    Ok(())
}

/// Answers a child's `socket` request: `network` gets a channel of its own
/// to the network service when the child was granted `/net`.
fn lend(child: u64, grant: Option<&str>, header: &wire::Header, (body, level): (&[u8], u32)) {
    let answer = match socket::Request::decode(header, body, &[], level) {
        Ok(socket::Request::Network(_)) if grant == Some("/net") => {
            network().ok_or(socket::Failure::Refused.value())
        }
        Ok(_) => Err(socket::Failure::Refused.value()),
        Err(wire::Error::Method) => Err(status::UNKNOWN_METHOD),
        Err(_) => Err(status::BAD_MESSAGE),
    };
    if header.transaction == 0 {
        if let Ok(channel) = answer {
            release(channel);
        }
        return;
    }
    let sent = match answer {
        Ok(channel) => protocol::answer(
            child,
            header,
            Ok(&socket::NetworkResponse::default().with_channel(wire::Handle::new(channel))),
            socket::SINCE,
        ),
        Err(code) => protocol::answer::<u32>(child, header, Err(code), socket::SINCE),
    };
    if sent.is_err()
        && let Ok(channel) = answer
    {
        release(channel);
    }
}

/// The connections and ports a program gets of the shell's share.
const LENT: (u8, u8) = (4, 4);

/// A new channel to the network service, lent with a share of the shell's.
fn network() -> Option<u64> {
    let (near, far) = channel().ok()?;
    let request = socket::Request::Open(
        socket::OpenRequest::default()
            .with_connections(LENT.0)
            .with_ports(LENT.1)
            .with_channel(wire::Handle::new(far)),
    );
    if net_call::<socket::OpenResponse>(&request).is_ok() {
        Some(near)
    } else {
        release(near);
        None
    }
}

fn net_call<T: for<'b> wire::Wire<'b>>(request: &socket::Request<'_>) -> Result<T, socket::Fault> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    socket::call(NET, request, &mut buffer, &mut slot)
}

fn resolve(name: &str) -> Result<[u8; 4], socket::Fault> {
    let request = socket::Request::Resolve(
        socket::ResolveRequest::default()
            .with_name(Text(name))
            .with_patience(PATIENCE),
    );
    net_call::<socket::ResolveResponse>(&request).map(|found| found.address.to_le_bytes())
}

fn lookup(found: Names<'_>, console: &mut Console) -> fmt::Result {
    match found {
        Names::Lookup(name) => match resolve(name) {
            Ok([a, b, c, d]) => writeln!(console, "{name} {a}.{b}.{c}.{d}"),
            Err(fault) => writeln!(console, "error: {}", socket::explain(fault)),
        },
        Names::Server(address, port) => {
            let request = socket::Request::Server(
                socket::ServerRequest::default()
                    .with_address(le::u32(address))
                    .with_port(port),
            );
            match net_call::<socket::ServerResponse>(&request) {
                Ok(_) => writeln!(console, "ok"),
                Err(fault) => writeln!(console, "error: {}", socket::explain(fault)),
            }
        }
    }
}

fn exchange((host, port): Peer<'_>, text: &str) -> Result<Vec<u8>, socket::Fault> {
    let address = match host {
        Host::Address(address) => address,
        Host::Name(name) => resolve(name)?,
    };
    let deadline = adkos_user::deadline(u64::from(PATIENCE));
    let request = socket::Request::Connect(
        socket::ConnectRequest::default()
            .with_address(le::u32(address))
            .with_port(port)
            .with_patience(PATIENCE),
    );
    let id = net_call::<socket::ConnectResponse>(&request)?.id;
    let result = talk(id, text, deadline);
    let close = socket::Request::Close(socket::CloseRequest::default().with_id(id));
    #[expect(
        clippy::let_underscore_must_use,
        reason = "what the exchange gave is what counts, and a connection that cannot be closed is gone or ends with the shell"
    )]
    let _ = net_call::<socket::CloseResponse>(&close);
    result
}

fn talk(id: u16, text: &str, deadline: u64) -> Result<Vec<u8>, socket::Fault> {
    let mut message = Vec::from(text.as_bytes());
    message.push(b'\n');
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let mut rest = &message[..];
    while !rest.is_empty() {
        let chunk = rest.get(..socket::MAX_DATA).unwrap_or(rest);
        let request = socket::Request::Write(
            socket::WriteRequest::default()
                .with_id(id)
                .with_data(Bytes(chunk)),
        );
        let written = usize::from(net_call::<socket::WriteResponse>(&request)?.written);
        if written > chunk.len() {
            return Err(socket::Fault::Channel(Error::BadAddress));
        }
        let (_, unsent) = rest.split_at(written);
        rest = unsent;
        if !rest.is_empty() {
            let left = u32::try_from(deadline.saturating_sub(clock())).unwrap_or(PATIENCE);
            let request = socket::Request::Writable(
                socket::WritableRequest::default()
                    .with_id(id)
                    .with_patience(left),
            );
            if net_call::<socket::WritableResponse>(&request)?.room == 0 {
                return Err(socket::Fault::Failed(socket::Failure::TimedOut));
            }
        }
    }
    let mut received = Vec::new();
    loop {
        let left = u32::try_from(deadline.saturating_sub(clock())).unwrap_or(PATIENCE);
        let request = socket::Request::Read(
            socket::ReadRequest::default()
                .with_id(id)
                .with_patience(left),
        );
        match socket::call::<socket::ReadResponse<'_>>(NET, &request, &mut buffer, &mut slot) {
            Ok(read) if read.data.0.is_empty() => {
                return Err(socket::Fault::Failed(socket::Failure::TimedOut));
            }
            Ok(read) if read.data.0.len() <= LARGEST.saturating_sub(received.len()) => {
                received.extend_from_slice(read.data.0);
            }
            Ok(_) => return Err(socket::Fault::Channel(Error::NoMemory)),
            Err(socket::Fault::Failed(socket::Failure::Closed)) => return Ok(received),
            Err(fault) => return Err(fault),
        }
    }
}

/// The one account unlocked at the console, with the session `users`
/// answered for it: its items are reached through that handle alone.
#[derive(Default)]
struct Unlocked {
    unlocked: Option<(String, u64)>,
}

impl Unlocked {
    /// The session handle of account `name`, if it is the one unlocked.
    fn of(&self, name: &str) -> Option<u64> {
        self.unlocked
            .as_ref()
            .filter(|(unlocked, _)| unlocked == name)
            .map(|&(_, handle)| handle)
    }

    /// The session handle of the account a `/user/<name>/<item>` grant names,
    /// if it is the one unlocked.
    fn of_grant(&self, grant: Option<&str>) -> Option<u64> {
        let rest = grant?.strip_prefix("/user/")?;
        let (name, _) = rest.split_once('/')?;
        self.of(name)
    }

    /// Makes `handle` the session of account `name`, ending the previous one,
    /// which locks that account.
    fn start(&mut self, name: &str, handle: u64) {
        self.end();
        self.unlocked = Some((String::from(name), handle));
    }

    /// Ends the session, if any, and answers whether there was one for `name`.
    fn end_for(&mut self, name: &str) -> bool {
        let found = self.of(name).is_some();
        if found {
            self.end();
        }
        found
    }

    /// Ends the session, if any, and clears the screen and the display's
    /// grid, so that nothing shown while the account was open, a recovery
    /// key among it, is left on the screen or in memory.
    fn end(&mut self) {
        if let Some((_, handle)) = self.unlocked.take() {
            release(handle);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a display that takes no text cannot be cleared, and the session is closed already"
            )]
            let _ = screen::text(SCREEN, b"\x1b[2J\x1b[H");
        }
    }
}

/// Whether the person confirms removing the account `name` for good, by
/// typing its name back; `--dry` only shows it, and `--force` does not
/// skip the question.
fn removal_confirmed(name: &str, care: Care, console: &mut Console) -> Result<bool, fmt::Error> {
    if danger::decide(Level::Irreversible, care) == Go::Dry {
        writeln!(console, "user {}", Escaped(name))?;
        writeln!(console, "--dry: nothing changed")?;
        return Ok(false);
    }
    if console.drop_pending().is_err() {
        writeln!(
            console,
            "error: the keys typed before could not be dropped; nothing changed"
        )?;
        return Ok(false);
    }
    writeln!(
        console,
        "removing {} cannot be undone; type its name to go on:",
        Escaped(name)
    )?;
    let mut line = [0; LINE];
    let typed = ask_line(console, &mut line, true)? == name;
    if !typed {
        writeln!(console, "nothing changed")?;
    }
    Ok(typed)
}

/// Whether a line on an item goes ahead on the account's session `channel`,
/// as [`item_step`] and the person decide.
fn item_allowed(
    request: &Request<'_>,
    channel: u64,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> Result<bool, fmt::Error> {
    if !replaces(request.action) {
        return Ok(true);
    }
    let get = accounts::Request::Get(accounts::GetRequest::default().with_item(Text(request.item)));
    let mut slot = 0;
    let found =
        accounts::call::<accounts::GetResponse<'_>>(channel, &get, reply, &mut slot).map(|_| ());
    reply.zeroize();
    match item_step(request.action, found) {
        ItemStep::Ahead => Ok(true),
        ItemStep::Ask(question) => {
            writeln!(console, "/user/{}/{}", request.name, Escaped(request.item))?;
            confirmed(question, console)
        }
        ItemStep::Refuse(fault) => {
            refused(fault, console)?;
            Ok(false)
        }
    }
}

fn user(
    request: &Request<'_>,
    care: Care,
    session: &mut Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    let name = request.name;
    if request.action == Account::Remove && !removal_confirmed(name, care, console)? {
        return Ok(());
    }
    let channel = if is_item(request.action) {
        match session.of(name) {
            Some(handle) => handle,
            None => return writeln!(console, "error: locked"),
        }
    } else {
        USERS
    };
    if !item_allowed(request, channel, reply, console)? {
        return Ok(());
    }
    let (mut old, mut new, mut again) = (secret_line(), secret_line(), secret_line());
    let old = match request.action {
        Account::Unlock => ask_secret(console, format_args!("password for {name}:"), &mut old)?,
        Account::RenewRecovery => ask_secret(
            console,
            format_args!("to replace the recovery key of {name}, their password:"),
            &mut old,
        )?,
        Account::Password => {
            ask_secret(console, format_args!("old password for {name}:"), &mut old)?
        }
        Account::Recover => {
            ask_secret(console, format_args!("recovery key for {name}:"), &mut old)?
        }
        Account::Create => ask_secret(
            console,
            format_args!("to create {name}, the disk password or recovery code:"),
            &mut old,
        )?,
        Account::Remove => ask_secret(
            console,
            format_args!(
                "to remove {name}, their password, or the disk password or recovery code:"
            ),
            &mut old,
        )?,
        _ => "",
    };
    let new = match request.action {
        Account::Password | Account::Recover => {
            let asked = format_args!("new password for {name}:");
            match ask_new(console, asked, &mut new, &mut again)? {
                Some(new) => new,
                None => return writeln!(console, "error: passwords differ"),
            }
        }
        _ => "",
    };
    let Some(call) = call_for(request, old, new) else {
        return if session.end_for(name) {
            writeln!(console, "locked {name}")
        } else {
            writeln!(console, "error: locked")
        };
    };
    match answer_account(request, &call, channel, session, reply, console) {
        Ok(written) => written,
        Err(accounts::Fault::Failed(accounts::Failure::FirstUnlock)) => {
            first_unlock(name, old, session, reply, console)
        }
        Err(fault) => refused(fault, console),
    }
}

/// The first unlock of an account the owner created: `code` is the one-use
/// code typed at the password prompt. The user sets their own password and
/// alone sees the account's recovery key.
fn first_unlock(
    name: &str,
    code: &str,
    session: &mut Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    let (mut new, mut again) = (secret_line(), secret_line());
    let asked = format_args!("first unlock: your own password for {name}:");
    let Some(password) = ask_new(console, asked, &mut new, &mut again)? else {
        return writeln!(console, "error: passwords differ");
    };
    let call = accounts::Request::Claim(
        accounts::ClaimRequest::default()
            .with_name(Text(name))
            .with_code(Text(code))
            .with_password(Text(password)),
    );
    let mut slot = 0;
    match accounts::call::<accounts::ClaimResponse<'_>>(USERS, &call, reply, &mut slot) {
        Ok(claimed) => {
            session.start(name, claimed.session.raw());
            writeln!(
                console,
                "unlocked {name}\nrecovery key {}",
                claimed.recovery.0
            )
        }
        Err(fault) => refused(fault, console),
    }
}

/// Sends `call` on `channel` and shows its answer. An unlock starts the
/// account's session, and removing the unlocked account ends it.
fn answer_account(
    request: &Request<'_>,
    call: &accounts::Request<'_>,
    channel: u64,
    session: &mut Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> Result<fmt::Result, accounts::Fault> {
    let (name, item) = (request.name, request.item);
    let mut slot = 0;
    let shown = match request.action {
        Account::Create => {
            let created =
                accounts::call::<accounts::CreateResponse<'_>>(channel, call, reply, &mut slot)?;
            writeln!(
                console,
                "created {name}: at their first unlock they type this code, then their own password\nfirst unlock code {}",
                created.code.0
            )
        }
        Account::Unlock | Account::Recover => {
            let unlocked =
                accounts::call::<accounts::UnlockResponse>(channel, call, reply, &mut slot)?;
            session.start(name, unlocked.session.raw());
            if request.action == Account::Unlock {
                writeln!(console, "unlocked {name}")
            } else {
                writeln!(console, "recovered {name}")
            }
        }
        Account::Get => {
            let got = accounts::call::<accounts::GetResponse<'_>>(channel, call, reply, &mut slot)?;
            core::str::from_utf8(got.data.0)
                .unwrap_or("<binary>")
                .lines()
                .try_for_each(|line| writeln!(console, "{line}"))
        }
        Account::RenewRecovery => {
            let renewed = accounts::call::<accounts::RenewRecoveryResponse<'_>>(
                channel, call, reply, &mut slot,
            )?;
            writeln!(
                console,
                "new recovery key for {name}, the old one no longer works\nrecovery key {}",
                renewed.recovery.0
            )
        }
        Account::Set | Account::Keep => {
            let set = accounts::call::<accounts::SetResponse>(channel, call, reply, &mut slot)?;
            writeln!(console, "stored {item} sealed={}", set.sealed)
        }
        action => {
            accounts::call::<accounts::PasswordResponse>(channel, call, reply, &mut slot)?;
            match action {
                Account::Remove => {
                    session.end_for(name);
                    writeln!(console, "removed {name}")
                }
                Account::Erase => writeln!(console, "erased {item}"),
                _ => writeln!(console, "password changed for {name}"),
            }
        }
    };
    Ok(shown)
}

/// Prints why `users` refused a request. A field past its maximum does not
/// encode, so `BadCall` from the channel means a value was too long.
fn refused(fault: accounts::Fault, console: &mut Console) -> fmt::Result {
    match fault {
        accounts::Fault::Failed(failure) => {
            writeln!(console, "error: {}", accounts::reason(failure))
        }
        accounts::Fault::Status(code) => writeln!(
            console,
            "error: the users service answered status {code:#x}"
        ),
        accounts::Fault::Channel(Error::BadCall) => writeln!(console, "error: too long"),
        accounts::Fault::Channel(_) => {
            writeln!(console, "error: the users service could not be reached")
        }
    }
}

/// Says that this is test mode and waits until `selftest` has shown every
/// check and saved its report, or has stopped.
fn wait_for_selftest(console: &mut Console) -> fmt::Result {
    writeln!(
        console,
        "test mode, not secure: for diagnosis only; disks and accounts stay closed"
    )?;
    writeln!(console, "running the checks")?;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "checks that ended without a word are over too"
    )]
    let _ = wait(SELFTEST, &mut [0; 8]);
    Ok(())
}

/// Asks `users` what the encrypted disk needs, and has the person set it up
/// or open it, until it is open or cannot be.
fn open_disk(console: &mut Console) -> fmt::Result {
    let mut reply = [0; MAX_MESSAGE];
    let closed = loop {
        let mut slot = 0;
        let request = accounts::Request::Disk(accounts::DiskRequest::default());
        let state =
            accounts::call::<accounts::DiskResponse>(USERS, &request, &mut reply, &mut slot);
        match state.map(|answer| answer.state) {
            Ok(accounts::Disk::New) => set_up_disk(console)?,
            Ok(accounts::Disk::Locked) => start_disk(console)?,
            Err(fault) => break refused(fault, console),
            Ok(_) => return Ok(()),
        }
    };
    closed.and_then(|()| writeln!(console, "the disk stays closed"))
}

/// Shows `prompt` and returns the secret typed after it. The shell never
/// echoes what is typed at a prompt.
fn ask_secret<'l>(
    console: &mut Console,
    prompt: fmt::Arguments<'_>,
    line: &'l mut Secret<[u8; LINE]>,
) -> Result<&'l str, fmt::Error> {
    writeln!(console, "{prompt}")?;
    ask_line(console, line.expose_mut(), false)
}

/// Asks for a new password twice, so that a typing mistake cannot lock the
/// person out. `None` when the two differ.
fn ask_new<'l>(
    console: &mut Console,
    prompt: fmt::Arguments<'_>,
    new: &'l mut Secret<[u8; LINE]>,
    again: &mut Secret<[u8; LINE]>,
) -> Result<Option<&'l str>, fmt::Error> {
    let new = ask_secret(console, prompt, new)?;
    let again = ask_secret(console, format_args!("type it again:"), again)?;
    Ok((new == again).then_some(new))
}

/// Asks `question` once the keys typed before it are dropped, and whether
/// the person typed yes.
fn confirmed(question: &str, console: &mut Console) -> Result<bool, fmt::Error> {
    if console.drop_pending().is_err() {
        writeln!(
            console,
            "error: the keys typed before could not be dropped; nothing changed"
        )?;
        return Ok(false);
    }
    writeln!(console, "{question}? type yes")?;
    let mut line = [0; LINE];
    let yes = danger::confirms(ask_line(console, &mut line, true)?);
    if !yes {
        writeln!(console, "nothing changed")?;
    }
    Ok(yes)
}

/// A line typed by the person, trimmed; an empty one when it is not text.
fn ask_line<'l>(
    console: &mut Console,
    line: &'l mut [u8; LINE],
    shown: bool,
) -> Result<&'l str, fmt::Error> {
    let typed = read_line(console, line, shown).ok_or(fmt::Error)?;
    Ok(core::str::from_utf8(typed).unwrap_or_default().trim())
}

/// Sets up a new disk with its first user, whose password also opens the
/// disk, with the TPM: one secret, the same on every machine.
fn set_up_disk(console: &mut Console) -> fmt::Result {
    writeln!(console, "new disk: type the first user's name")?;
    let mut name = [0; LINE];
    let name = ask_line(console, &mut name, true)?;
    if name.is_empty() {
        return writeln!(console, "error: type a name");
    }
    let (mut password, mut again) = (secret_line(), secret_line());
    let asked = format_args!("password for {name}, which also opens the disk:");
    let Some(password) = ask_new(console, asked, &mut password, &mut again)? else {
        return writeln!(console, "error: passwords differ");
    };
    let request = accounts::Request::Setup(
        accounts::SetupRequest::default()
            .with_name(Text(name))
            .with_password(Text(password)),
    );
    let mut buffer = wiped_reply();
    let (reply, mut slot) = (buffer.expose_mut(), 0);
    match accounts::call::<accounts::SetupResponse<'_>>(USERS, &request, reply, &mut slot) {
        Ok(set) => {
            if set.account.0.is_empty() {
                writeln!(console, "error: {name} not created")?;
            } else {
                writeln!(console, "created {name}\nrecovery key {}", set.account.0)?;
            }
            writeln!(console, "disk recovery code: {}", set.recovery.0)
        }
        Err(fault) => refused(fault, console),
    }
}

/// Opens the locked disk with its password, a server's secret or the
/// recovery code.
fn start_disk(console: &mut Console) -> fmt::Result {
    let asked = format_args!("disk locked: type its password or recovery code");
    let mut line = secret_line();
    let secret = ask_secret(console, asked, &mut line)?;
    let request =
        accounts::Request::Start(accounts::StartRequest::default().with_secret(Text(secret)));
    let mut buffer = wiped_reply();
    let (reply, mut slot) = (buffer.expose_mut(), 0);
    match accounts::call::<accounts::StartResponse>(USERS, &request, reply, &mut slot) {
        Ok(_) => writeln!(console, "disk open"),
        Err(accounts::Fault::Failed(accounts::Failure::Reseal)) => reseal_disk(console),
        Err(fault) => refused(fault, console),
    }
}

/// Opens a disk whose TPM no longer releases its secret with the recovery
/// code and seals it to this machine again, with a new disk password.
fn reseal_disk(console: &mut Console) -> fmt::Result {
    let mut code = secret_line();
    let code = ask_secret(
        console,
        format_args!(
            "tpm changed: type the disk recovery code; each user then needs their recovery key"
        ),
        &mut code,
    )?;
    let (mut password, mut again) = (secret_line(), secret_line());
    let asked = format_args!("new disk password:");
    let Some(password) = ask_new(console, asked, &mut password, &mut again)? else {
        return writeln!(console, "error: passwords differ");
    };
    if password.is_empty() {
        return writeln!(console, "error: type a password");
    }
    let request = accounts::Request::Reseal(
        accounts::ResealRequest::default()
            .with_code(Text(code))
            .with_password(Text(password)),
    );
    let mut buffer = wiped_reply();
    let (reply, mut slot) = (buffer.expose_mut(), 0);
    match accounts::call::<accounts::ResealResponse<'_>>(USERS, &request, reply, &mut slot) {
        Ok(_) => writeln!(console, "disk open and sealed again"),
        Err(fault) => refused(fault, console),
    }
}

/// Runs `line` when it is on an account, in the grammar or the first
/// spelling, which ends with a note of the line to type instead.
fn on_account(
    line: &str,
    session: &mut Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> Option<fmt::Result> {
    match users::ask(line) {
        Some(Ok(asked)) => return Some(user(&asked.request, asked.care, session, reply, console)),
        Some(Err(refused)) => return Some(writeln!(console, "error: {refused}")),
        None => {}
    }
    Some(match account(line)? {
        Ok(request) => user(&request, Care::default(), session, reply, console).and_then(|()| {
            match users::old_form(line) {
                Some(instead) => writeln!(console, "{instead}"),
                None => Ok(()),
            }
        }),
        Err(error) => not_followed(error, "/user/", console),
    })
}

/// The `help` a line asks for. A `help` line that does not follow the
/// grammar is refused here, so it never reaches the first spelling.
fn help_of(line: &str) -> Option<Result<help::Help, help::Refused>> {
    match grammar::Line::parse(line) {
        Ok(parsed) => help::ask(&parsed),
        Err(_) => (line.split_whitespace().next() == Some("help")).then_some(Err(help::Refused)),
    }
}

fn execute(
    line: &str,
    here: &mut Place,
    session: &mut Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    if let Some(done) = on_account(line, session, reply, console) {
        return done;
    }
    match connection(line) {
        Some(Ok((peer, text))) => {
            return match exchange(peer, text) {
                Ok(bytes) => {
                    let text = core::str::from_utf8(&bytes).unwrap_or("<binary reply>");
                    for line in text.lines() {
                        writeln!(console, "{line}")?;
                    }
                    Ok(())
                }
                Err(socket::Fault::Channel(Error::NoMemory)) => writeln!(
                    console,
                    "error: the answer does not fit in the 1 MiB the shell holds for it"
                ),
                Err(fault) => writeln!(console, "error: {}", socket::explain(fault)),
            };
        }
        Some(Err(error)) => return not_followed(error, "/net/tcp/", console),
        None => {}
    }
    match names(line) {
        Some(Ok(found)) => return lookup(found, console),
        Some(Err(error)) => return not_followed(error, "/net/dns", console),
        None => {}
    }
    if checks_the_machine(line) {
        return match machine(reply).map(|records| machine_problem(records, InstallMode::Strict)) {
            Ok(None) => writeln!(console, "the machine can be installed on"),
            Ok(Some(problem)) => writeln!(console, "error: {problem}"),
            Err(error) => writeln!(console, "error: {}", unread_machine(error)),
        };
    }
    match install(line) {
        Some(Ok(request)) => return install_disk(&request, console),
        Some(Err(error)) => return not_followed(error, "install disk", console),
        None => {}
    }
    match launch(line) {
        Some(Ok(launched)) => return run(&launched, session, reply, console),
        Some(Err(error)) => return not_followed(error, "run ", console),
        None => {}
    }
    if let Some(asked) = help_of(line) {
        return match asked {
            Ok(help) => write!(console, "{help}"),
            Err(refused) => writeln!(console, "error: {refused}"),
        };
    }
    if let Some(asked) = system::ask(line) {
        return match asked {
            Ok(asked) => ask_kernel(&asked, here, reply, console),
            Err(error) => writeln!(console, "error: {error}"),
        };
    }
    if let Some(asked) = files::ask(line, here) {
        return match asked {
            Ok(asked) => on_file(&Service, &asked, here, console),
            Err(error) => writeln!(console, "error: {error}"),
        };
    }
    if let Some(instead) = system::old_form(line) {
        writeln!(console, "note: type {instead}; the form with / goes away")?;
    }
    if let Some(instead) = files::old_form(line) {
        writeln!(
            console,
            "note: type {instead}; the form with /file goes away"
        )?;
    }
    let command = match Command::parse(line) {
        Ok(command) => command,
        Err(error) => return not_followed(error, "help", console),
    };
    let records = match command.file().filter(|_| command.verb != Verb::Help) {
        Some(path) => match answer(&Service, &command, path) {
            Ok(records) => records,
            Err(fault) => return file_fault(fault, console),
        },
        None if command.lists_disks() => match disks() {
            Ok(records) => records,
            Err(_) => {
                return writeln!(console, "error: {UNLISTED}");
            }
        },
        None => match command.query().map(|path| query(NAMESPACE, path, reply)) {
            None => String::new(),
            Some(Ok(records)) => String::from(core::str::from_utf8(records).unwrap_or_default()),
            Some(Err(error)) => return writeln!(console, "error: {}", unanswered(error)),
        },
    };
    let records = records.as_str();
    if command.verb == Verb::Get && command.file().is_some() {
        return records
            .lines()
            .try_for_each(|line| writeln!(console, "{line}"));
    }
    shown(command.render(records, console), console)
}

/// Runs `ls`, `get` or `help` on `proc`, `sys` or `dev` through the
/// namespace handle.
fn ask_kernel(
    asked: &Query<'_>,
    here: &Place,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    let path = format!("{}", asked.path());
    let records = match query(NAMESPACE, &path, reply) {
        Ok(records) => core::str::from_utf8(records).unwrap_or_default(),
        Err(error) => return writeln!(console, "error: {}", unanswered(error)),
    };
    deliver(
        &Service,
        asked.save(),
        asked.care(),
        here,
        console,
        |mut out| asked.answer(records, &mut out).map_err(Failed::Shown),
    )
}

/// Passes on a failure to write to the console, and writes any other.
fn shown(result: Result<(), adkos_shell::Error>, console: &mut Console) -> fmt::Result {
    match result {
        Ok(()) => Ok(()),
        Err(adkos_shell::Error::Output) => Err(fmt::Error),
        Err(error) => writeln!(console, "error: {error}"),
    }
}

/// Writes why the first spelling's parser refused a line, with the form
/// the line's command takes.
fn not_followed(error: adkos_shell::Error, part: &str, console: &mut Console) -> fmt::Result {
    write!(console, "error: {error}")?;
    if error == adkos_shell::Error::BadArguments {
        for (index, form) in help::forms(part).enumerate() {
            write!(
                console,
                "{} {form}",
                if index == 0 { "; type" } else { " or" }
            )?;
        }
    }
    writeln!(console)
}

/// Its argument is the boot's mode: 0 to open the disk, 1 in test mode and
/// any other in install mode or for a disk of an unknown install mode, when
/// the disk and the accounts stay closed.
fn main(mode: u64) -> u64 {
    let mut console = Console {
        ahead: Secret::new(Ahead::new()),
        line: [0; 2 * LINE],
        len: 0,
        cut: false,
        screen: true,
    };
    let start = match mode {
        0 => then_wiped(|| open_disk(&mut console)),
        1 => wait_for_selftest(&mut console),
        _ => Ok(()),
    };
    if start
        .and_then(|()| writeln!(console, "shell ready, type help"))
        .is_err()
    {
        return 1;
    }
    let mut reply = [0; MAX_MESSAGE];
    let mut session = Unlocked::default();
    let mut here = Place::root();
    let mut editor = Editor::new();
    let mut line = [0; LINE];
    loop {
        console.screen = console.screen && screen::text(SCREEN, PROMPT).is_ok();
        let shown = console.screen;
        if edit(&mut console, &mut editor, shown).is_none() {
            return 2;
        }
        #[expect(
            clippy::indexing_slicing,
            reason = "the editor keeps a line within MAX_LINE, the buffer's length"
        )]
        let copied = &mut line[..editor.line().len()];
        copied.copy_from_slice(editor.line());
        let text = core::str::from_utf8(copied).unwrap_or_default();
        let echo = format!("{}", Echo(text));
        editor.finish(echo.split_whitespace().eq(text.split_whitespace()));
        let run = || {
            log(format_args!("> {echo}"))
                .and_then(|()| execute(text, &mut here, &mut session, &mut reply, &mut console))
        };
        if !text.trim().is_empty() && then_wiped(run).is_err() {
            return 3;
        }
        line.zeroize();
        reply.zeroize();
    }
}

/// Writes `line` to the console log alone: the screen already shows it.
fn log(line: fmt::Arguments<'_>) -> fmt::Result {
    let mut text = Line::<{ 2 * LINE }>::new();
    text.write_fmt(line)?;
    write(CONSOLE, text.as_bytes())
        .map(drop)
        .map_err(|_| fmt::Error)
}

/// Waits for a line typed into `editor`, echoed on the screen when `shown`.
/// A hidden line only moves the screen to the next row when it ends, and
/// its echo is never kept.
fn edit(console: &mut Console, editor: &mut Editor, shown: bool) -> Option<()> {
    let mut echo = Secret::new(Vec::with_capacity(4 * LINE));
    loop {
        let key = console
            .ahead
            .expose_mut()
            .next_key(|| input::receive(INPUT))
            .ok()?;
        echo.expose_mut().clear();
        let done = editor.key(key, &mut |bytes| {
            if shown {
                echo.expose_mut().extend_from_slice(bytes);
            }
        });
        if shown {
            echo_keys(echo.expose());
        } else if done {
            echo_keys(b"\n");
        }
        if done {
            return Some(());
        }
    }
}

/// Takes the result of writing to a string, which never fails.
const fn infallible(_: fmt::Result) {}

/// Shows typed keys on the screen.
fn echo_keys(keys: &[u8]) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the keys count all the same, and the next prompt finds out that the screen is gone"
    )]
    let _ = screen::text(SCREEN, keys);
}

/// Reads a line into `line`, echoed on the screen when `shown`, with no
/// history.
#[expect(
    clippy::indexing_slicing,
    reason = "the editor keeps a line within MAX_LINE, the buffer's length"
)]
fn read_line<'l>(console: &mut Console, line: &'l mut [u8; LINE], shown: bool) -> Option<&'l [u8]> {
    let mut editor = Editor::new();
    edit(console, &mut editor, shown)?;
    let typed = editor.line();
    let copied = &mut line[..typed.len()];
    copied.copy_from_slice(typed);
    Some(copied)
}
