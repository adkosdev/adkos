use super::*;

/// Reads `record` in pieces of at most `piece` bytes, none once past its end.
fn read(record: &[u8], piece: usize, limit: usize) -> Result<Vec<u8>, Failure> {
    read_whole(limit, |offset, chunk| {
        let rest = record.get(usize::try_from(offset).ok()?..)?;
        let len = rest.len().min(piece);
        chunk[..len].copy_from_slice(&rest[..len]);
        Some(len)
    })
}

#[test]
fn a_record_is_read_whole_up_to_its_limit() {
    let record: Vec<u8> = (0..=u8::MAX).cycle().take(MAX_MESSAGE * 2).collect();
    assert_eq!(read(&record, MAX_MESSAGE, record.len()), Ok(record.clone()));
    assert_eq!(read(&record, 1000, record.len()), Ok(record.clone()));
    let short = record.len() - 1;
    assert_eq!(read(&record, MAX_MESSAGE, short), Err("too large"));
    assert_eq!(read(&[], MAX_MESSAGE, 0), Ok(Vec::new()));
}

#[test]
fn a_record_that_cannot_be_read_is_refused() {
    assert_eq!(read_whole(10, |_, _| None), Err("unreadable"));
    let too_long = read_whole(MAX_MESSAGE * 2, |_, chunk| chunk.len().checked_add(1));
    assert_eq!(too_long, Err("unreadable"));
}

#[test]
fn a_field_is_the_number_after_its_whole_name() {
    let record = b"keyset=7 keys=3 floor=x\nboot=20270601120000";
    assert_eq!(field(record, "keys"), Some(3));
    assert_eq!(field(record, "boot"), Some(20_270_601_120_000));
    assert_eq!(field(record, "key"), None);
    assert_eq!(field(record, "floor"), None);
    assert_eq!(field(b"keys=3 \xff", "keys"), None);
    assert_eq!(field(b"", "keys"), None);
}
