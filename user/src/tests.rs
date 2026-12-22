#[test]
fn an_average_count_shows_two_decimals() {
    assert_eq!(crate::measure::average(2003, 1000), "2.00");
    assert_eq!(crate::measure::average(2015, 1000), "2.01");
    assert_eq!(crate::measure::average(7, 0), "0.00");
    assert_eq!(
        crate::measure::average(u64::MAX, 1),
        "184467440737095516.15"
    );
}
