//! The words of the device phrase: any text is read or refused without a panic, and what
//! is read is what those words say again. Any 256 bits are written as words that read as
//! the same bits, also cut to four letters.
#![no_main]

use adkos_vault::phrase::{Misread, PHRASE, WORDS, read, write};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = str::from_utf8(data) {
        typed(text);
    }
    let mut phrase = [0; PHRASE];
    for (to, from) in phrase.iter_mut().zip(data) {
        *to = *from;
    }
    let words = write(&phrase);
    let short: Vec<_> = words
        .expose()
        .split(' ')
        .map(|word| word.get(..4).unwrap_or(word))
        .collect();
    for text in [words.expose().as_str(), &short.join("\t")] {
        assert!(read(text).is_ok_and(|read| *read.expose() == phrase));
    }
});

fn typed(text: &str) {
    match read(text) {
        Ok(phrase) => {
            let words = write(phrase.expose());
            let pieces = text.split(|sign: char| !sign.is_ascii_alphabetic());
            let typed = pieces.filter(|piece| !piece.is_empty());
            let words = words.expose().split(' ');
            for (word, typed) in words.zip(typed) {
                assert!(word.starts_with(&typed.to_ascii_lowercase()));
            }
        }
        Err(Misread::Words(count)) => assert_ne!(count, WORDS),
        Err(Misread::Unknown(place)) => assert!((1..=WORDS).contains(&place)),
        Err(Misread::Mistaken) => assert!(text.len() >= WORDS * 3),
    }
}
