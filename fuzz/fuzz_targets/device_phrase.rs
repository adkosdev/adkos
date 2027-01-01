//! The words of the device phrase and of a user's recovery key: any text is read or refused without a panic, and what
//! is read is what those words say again. Any 256 bits are written as words that read as
//! the same bits, also cut to four letters.
#![no_main]

use adkos_vault::phrase::{Kind, Misread, PHRASE, WORDS, read, write};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = str::from_utf8(data) {
        typed(text, Kind::Device);
        typed(text, Kind::User);
    }
    let mut phrase = [0; PHRASE];
    for (to, from) in phrase.iter_mut().zip(data) {
        *to = *from;
    }
    says(&phrase, Kind::Device);
    says(&phrase, Kind::User);
});

fn says(phrase: &[u8; PHRASE], kind: Kind) {
    let words = write(phrase, kind);
    let short: Vec<_> = words
        .expose()
        .split(' ')
        .map(|word| word.get(..4).unwrap_or(word))
        .collect();
    for text in [words.expose().as_str(), &short.join("\t")] {
        assert!(read(text, kind).is_ok_and(|read| read.expose() == phrase));
    }
}

fn typed(text: &str, kind: Kind) {
    match read(text, kind) {
        Ok(phrase) => {
            let words = write(phrase.expose(), kind);
            let pieces = text.split(|sign: char| !sign.is_ascii_alphabetic());
            let typed = pieces.filter(|piece| !piece.is_empty());
            let words = words.expose().split(' ');
            for (word, typed) in words.zip(typed) {
                assert!(word.starts_with(&typed.to_ascii_lowercase()));
            }
        }
        Err(Misread::Words(count)) => assert_ne!(count, WORDS),
        Err(Misread::Unknown(place)) => assert!((1..=WORDS).contains(&place)),
        Err(Misread::Other(other)) => {
            assert_ne!(other, kind);
            assert!(read(text, other).is_ok());
        }
        Err(Misread::Mistaken) => assert!(text.len() >= WORDS * 3),
    }
}
