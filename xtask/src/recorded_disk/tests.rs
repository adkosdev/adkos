use super::*;

const SECTORS: usize = 8;

fn write(sector: usize, sectors: usize, byte: u8) -> Event {
    Event::Write {
        at: sector * SECTOR,
        bytes: vec![byte; sectors * SECTOR],
    }
}

/// A write of 1, a flush, a write of 2 over part of it, a flush, and two
/// writes nothing flushed.
fn record() -> Record {
    Record {
        first: vec![0; SECTORS * SECTOR],
        events: vec![
            write(0, 2, 1),
            Event::Flush,
            write(1, 2, 2),
            Event::Flush,
            write(2, 2, 3),
            write(6, 1, 4),
        ],
    }
}

/// The first byte of each sector, once each sector is seen to hold one byte.
fn sectors(disk: &[u8]) -> Vec<u8> {
    let sectors = disk.chunks(SECTOR);
    sectors
        .map(|sector| {
            assert!(sector.iter().all(|byte| *byte == sector[0]));
            sector[0]
        })
        .collect()
}

fn after(after: usize, lies: usize, landing: Landing) -> Vec<u8> {
    sectors(&record().after(Cut {
        after,
        lies,
        landing,
    }))
}

#[test]
fn a_cut_keeps_what_was_flushed_and_any_of_the_rest() {
    assert_eq!(record().flushes(), [1, 3]);
    assert_eq!(after(0, 0, Landing::All), [0; SECTORS]);
    assert_eq!(after(1, 0, Landing::None), [0; SECTORS]);
    assert_eq!(after(1, 0, Landing::All), [1, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(after(2, 0, Landing::None), [1, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(after(6, 0, Landing::None), [1, 2, 2, 0, 0, 0, 0, 0]);
    assert_eq!(after(6, 0, Landing::All), [1, 2, 3, 3, 0, 0, 4, 0]);
    assert_eq!(after(6, 0, Landing::AllBut(0)), [1, 2, 2, 0, 0, 0, 4, 0]);
    assert_eq!(after(6, 0, Landing::AllBut(1)), [1, 2, 3, 3, 0, 0, 0, 0]);
    assert_eq!(
        [0, 1, 2, 6].map(|after| record().cached(after)),
        [0, 1, 0, 2]
    );
}

#[test]
fn a_disk_that_lies_loses_what_it_said_was_flushed() {
    assert_eq!(after(6, 1, Landing::None), [1, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(after(6, 2, Landing::None), [0; SECTORS]);
    assert_eq!(after(6, 9, Landing::None), [0; SECTORS]);
    assert_eq!(after(6, 9, Landing::All), after(6, 0, Landing::All));
}

#[test]
fn drawn_landings_lose_reorder_and_tear_writes() {
    let drawn: Vec<_> = (0..200)
        .map(|seed| after(6, 0, Landing::Drawn(seed)))
        .collect();
    for disk in &drawn {
        assert_eq!(disk[..2], [1, 2]);
        assert!(disk[2..4].iter().all(|&byte| [0, 2, 3].contains(&byte)));
    }
    for (third, fourth, last) in [(2, 0, 4), (3, 3, 0), (3, 0, 4), (2, 3, 0)] {
        let wanted = [1, 2, third, fourth, 0, 0, last, 0];
        assert!(drawn.iter().any(|disk| *disk == wanted), "{wanted:?}");
    }
    assert_eq!(drawn[7], after(6, 0, Landing::Drawn(7)));
}

fn word(stream: &mut UnixStream) -> io::Result<u32> {
    let word = header::<4>(stream)?;
    Fields::new(&word).u32_be(0).ok_or_else(malformed)
}

/// A request as QEMU sends it, and its error and data.
fn ask(
    stream: &mut UnixStream,
    kind: u16,
    at: u64,
    len: u32,
    data: &[u8],
) -> io::Result<(u32, Vec<u8>)> {
    stream.write_all(&REQUEST.to_be_bytes())?;
    stream.write_all(&0_u16.to_be_bytes())?;
    stream.write_all(&kind.to_be_bytes())?;
    stream.write_all(b"a handle")?;
    stream.write_all(&at.to_be_bytes())?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(data)?;
    assert_eq!(header(stream)?, REPLY.to_be_bytes());
    let error = word(stream)?;
    assert_eq!(&header::<8>(stream)?, b"a handle");
    let has_data = kind == READ && error == 0;
    Ok((error, bytes(stream, if has_data { len } else { 0 })?))
}

fn option(stream: &mut UnixStream, option: u32) -> io::Result<u32> {
    stream.write_all(OPTION)?;
    stream.write_all(&option.to_be_bytes())?;
    stream.write_all(&4_u32.to_be_bytes())?;
    stream.write_all(&[0; 4])?;
    assert_eq!(header(stream)?, OPTION_REPLY.to_be_bytes());
    assert_eq!(header(stream)?, option.to_be_bytes());
    let kind = word(stream)?;
    let len = word(stream)?;
    bytes(stream, len)?;
    Ok(kind)
}

#[test]
fn a_client_reads_what_it_wrote_and_every_change_is_recorded() -> Result {
    let socket = std::env::temp_dir().join(format!("adkos-nbd-test-{}", std::process::id()));
    let disk = RecordedDisk::serve(socket.clone(), vec![9; SECTORS * SECTOR])?;
    let mut stream = UnixStream::connect(disk.socket())?;
    header::<18>(&mut stream)?;
    stream.write_all(&1_u32.to_be_bytes())?;
    assert_eq!(option(&mut stream, 8)?, REPLY_UNSUPPORTED);
    assert_eq!(option(&mut stream, OPTION_GO)?, REPLY_INFO);
    assert_eq!(header(&mut stream)?, OPTION_REPLY.to_be_bytes());
    header::<12>(&mut stream)?;

    let sector = u32::try_from(SECTOR)?;
    let past = u64::try_from(SECTORS * SECTOR)?;
    let new = vec![5; SECTOR];
    assert_eq!(ask(&mut stream, WRITE, 512, sector, &new)?.0, 0);
    assert_eq!(ask(&mut stream, FLUSH, 0, 0, &[])?.0, 0);
    let read = ask(&mut stream, READ, 0, 2 * sector, &[])?;
    assert_eq!(read, (0, [vec![9; SECTOR], new.clone()].concat()));
    assert_eq!(ask(&mut stream, WRITE, past, sector, &new)?.0, INVALID);
    assert_eq!(ask(&mut stream, READ, 1, sector, &[])?.0, INVALID);
    assert_eq!(ask(&mut stream, READ, u64::MAX, sector, &[])?.0, INVALID);
    assert_eq!(ask(&mut stream, 4, 0, sector, &[])?.0, INVALID);
    drop(stream);

    assert_eq!(disk.finished(), 2);
    let record = disk.into_record();
    assert_eq!(record.events, [write(1, 1, 5), Event::Flush]);
    assert!(!socket.exists());
    Ok(())
}

#[test]
fn a_long_write_is_recorded_in_parts_a_cut_can_part() {
    let mut contents = Contents {
        seen: vec![0; 4 * PART],
        record: Record::new(vec![0; 4 * PART]),
    };
    let bytes = [vec![1; PART], vec![2; PART], vec![3; SECTOR]].concat();
    contents.write(SECTOR as u64, &bytes).unwrap();
    assert_eq!(contents.record.cached(contents.record.len()), 3);
    let whole = Cut {
        after: 3,
        lies: 0,
        landing: Landing::All,
    };
    assert_eq!(contents.record.after(whole), contents.seen);
    assert_eq!(&contents.seen[SECTOR..][..bytes.len()], bytes);
    let parted = contents.record.after(Cut { after: 2, ..whole });
    assert_eq!(parted[SECTOR..][..2 * PART], bytes[..2 * PART]);
    assert_eq!(parted[SECTOR + 2 * PART], 0);
}
