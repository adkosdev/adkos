use super::*;

#[test]
fn blocks_stay_where_they_were_written_and_none_is_past_the_end() {
    let mut memory = Memory::new(4);
    let mut disk = &mut memory;
    let written = [[1; BLOCK], [2; BLOCK]];
    assert!(disk.write(2, &written) && disk.flush());
    let mut read = [[9; BLOCK]; 3];
    assert!(disk.read(1, &mut read));
    assert_eq!(read, [[0; BLOCK], [1; BLOCK], [2; BLOCK]]);
    for past in [3, 4, u64::MAX] {
        assert!(!disk.write(past, &written));
        assert!(!disk.read(past, &mut read));
    }
    disk.discard(3, 1);
    assert!(disk.read(1, &mut read));
    assert_eq!(read, [[0; BLOCK], [1; BLOCK], [0; BLOCK]]);
}
