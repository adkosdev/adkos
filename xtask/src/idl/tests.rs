use super::rust::{PROOF_BODY, PROOF_UNWIND, camel, literal};
use super::{Compiled, MARK, compile, leftovers, registry};

/// The protocols a test protocol's handles may name.
const KNOWN: &[&str] = &["echo"];

fn error(source: &str) -> String {
    match compile(source, "test", false, KNOWN, 0) {
        Ok(_) => panic!("accepted:\n{source}"),
        Err(error) => error.to_string(),
    }
}

fn wrap(body: &str) -> String {
    format!("protocol demo = 3 @since(1) {{\n{body}\n}}\n")
}

#[test]
fn a_small_protocol_compiles() {
    let source = wrap(
        "/// Doc.\nconst MAX = 0x1_0;\nenum E : u32 { a = 1, b = 2 @since(2), }\n\
         @1 go(name: string<MAX> @text, more: vec<u8, 2>?) -> (ok: bool) ! E;",
    );
    let Compiled { name, code, id, .. } = compile(&source, "test", false, KNOWN, 0).unwrap();
    assert_eq!((name.as_str(), id), ("demo", Some(3)));
    assert!(code.contains("pub const MAX: usize = 16;"));
    assert!(code.contains("Fails with [`E`]."));
    assert!(code.contains("pub enum Request<'a>"));
}

#[test]
fn the_arbitrary_impls_are_in_a_module_of_their_own() {
    let source = wrap(
        "enum E : u8 { a = 1, b = 2 }\nbits F : u8 { x = 1 }\nstruct S { e: E; f: F; }\n\
         @1 go(s: S) -> ();",
    );
    let Compiled {
        code, arbitrary, ..
    } = compile(&source, "test", false, KNOWN, 0).unwrap();
    assert!(code.contains("#[cfg(feature = \"arbitrary\")]\nmod arbitrary;"));
    assert!(!code.contains("Arbitrary"));
    for name in ["E", "F", "S", "GoRequest", "Request"] {
        let start = format!("impl wire::arbitrary::Arbitrary<'_> for {name} {{");
        assert_eq!(arbitrary.matches(&start).count(), 1, "{name}");
    }
}

#[test]
fn errors_name_the_line_and_column() {
    assert_eq!(
        error("protocol demo = 3 @since(1) {\n  @1 go(x: u8) ;\n  @1 stop();\n}"),
        "3:3: stop repeats ordinal 1"
    );
    assert_eq!(
        error("protocol demo = 3 {}"),
        "1:19: expected `@since(<level>)` after the name, found `{`"
    );
    assert_eq!(
        error("protocol demo = 3 @since(1) { $ }"),
        "1:31: unexpected character '$'"
    );
    assert_eq!(
        error("protocol demo = 3 @since(1) {}\nextra"),
        "2:1: expected the end of the file, found `extra`"
    );
    assert_eq!(
        error("enum"),
        "1:1: expected `protocol` or `format`, found `enum`"
    );
    assert_eq!(
        error("protocol demo = 0xZ @since(1) {}"),
        "1:17: bad number 0xZ"
    );
}

#[test]
fn a_floor_is_a_level_the_protocol_has() {
    let floor = |level: u64| {
        format!(
            "protocol demo = 3 @since(1) @floor({level}) {{ struct S {{ a: u8; b: u8 @since(3) @droppable; }} }}"
        )
    };
    for level in 1..=3 {
        let compiled = compile(&floor(level), "test", false, KNOWN, 0).unwrap();
        let line = format!("pub const FLOOR: u32 = {level};");
        assert!(compiled.code.contains(&line));
    }
    assert!(error(&floor(0)).ends_with("level 0 is before the first, 1"));
    assert!(error(&floor(4)).ends_with("the floor is past the last level"));
    let compiled = compile(&wrap("@1 go();"), "test", false, KNOWN, 0).unwrap();
    assert!(compiled.code.contains("pub const FLOOR: u32 = 1;"));
}

#[test]
fn a_newer_field_says_what_older_levels_do_with_it() {
    let cases = [
        (
            "struct S { a: u8 @since(2); }",
            "a needs `@restricts` or `@droppable`, as older levels lack it",
        ),
        (
            "@1 go(a: u8 @since(1) @restricts);",
            "a is in every level, so nothing leaves it out",
        ),
        (
            "struct S { a: u8 @droppable; }",
            "a is in every level, so nothing leaves it out",
        ),
        (
            "@1 go(a: u8 @since(2) @restricts) @since(2);",
            "a is in every level, so nothing leaves it out",
        ),
        (
            "struct S { a: handle @since(2) @droppable; }",
            "a has a handle older levels lack, so it must be optional",
        ),
        (
            "struct In { h: handle; } struct S { a: In @since(2) @droppable; }",
            "a has a handle older levels lack, so it must be optional",
        ),
        (
            "union U { @1 h: handle; @2 b: u8; } struct S { a: U @since(2) @droppable; }",
            "a has a handle older levels lack, so it must be optional",
        ),
        (
            "struct In { r: u8? @since(2) @restricts; } struct S { a: vec<In, 2> @since(3) @droppable; }",
            "a holds a field that restricts, so it needs `@restricts` too",
        ),
        (
            "struct In { r: u8? @since(2) @restricts; } union U { @1 a: u8; @2 i: In; } \
             struct S { a: U? @since(3) @droppable; }",
            "a holds a field that restricts, so it needs `@restricts` too",
        ),
        (
            "enum How : u8 { read = 0, write = 1 } struct S { a: How @since(2) @restricts; }",
            "a restricts, so it must be optional, for a sender that does not say",
        ),
        (
            "@1 go() -> (a: u8? @since(2) @restricts);",
            "a restricts, which only a request can",
        ),
        (
            "struct S { r: u8? @since(2) @restricts; } @1 event gone(a: vec<S, 2>);",
            "a restricts, which only a request can",
        ),
        (
            "struct S { a: u8 @since(2) @restricts @droppable; }",
            "expected `;`, found `@`",
        ),
        (
            "enum E : u8 { a = 1, b = 2 @since(2) @restricts }",
            "expected `,` or `}`, found `@`",
        ),
    ];
    for (body, expected) in cases {
        let got = error(&wrap(body));
        assert!(got.ends_with(expected), "{body}: {got}");
    }
    for body in [
        "struct S { a: u8? @since(2) @deprecated(3) @restricts; }",
        "struct S { a: f64? @since(2) @restricts; b: handle? @since(3) @restricts; }",
        "struct In { a: u8? @since(2) @restricts; } struct S { b: In? @since(3) @restricts; }",
        "struct In { a: u8 @since(2) @droppable; } struct S { b: In? @since(3) @droppable; }",
        "union U { @1 a: u8; @2 b: handle; } struct S { u: U? @since(2) @restricts; }",
        "@1 go(a: u8 @since(2)) -> (b: u8 @since(3) @droppable) @since(2);",
    ] {
        let result = compile(&wrap(body), "test", false, KNOWN, 0);
        assert!(result.is_ok(), "{body}");
    }
}

#[test]
fn a_string_of_a_client_says_whether_it_is_a_name() {
    let unsaid = "a is a string of a client: say `@name` if the server looks it up, or `@text`";
    let cases = [
        ("@1 go(a: string<4>);", unsaid),
        ("@1 go(a: vec<string<4>, 2>?);", unsaid),
        (
            "struct S { a: string<4>; } @1 go(b: vec<S, 2>) -> ();",
            unsaid,
        ),
        (
            "struct S { a: string<4>; } union U { @1 s: S; } @1 go(b: U);",
            unsaid,
        ),
        ("union U { @1 a: string<4>; } @1 go(b: U?);", unsaid),
        ("@1 go(a: u8 @name);", "a is no string"),
        ("@1 go(a: bytes<4> @text);", "a is no string"),
        (
            "@1 go() -> (a: string<4> @name);",
            "a goes to the client: only what a request brings says `@name` or `@text`",
        ),
    ];
    for (body, expected) in cases {
        let got = error(&wrap(body));
        assert!(got.ends_with(expected), "{body}: {got}");
    }
    let told = "struct S { a: string<4>; } @1 go() -> (b: S); @2 event gone(a: string<4>);";
    assert!(compile(&wrap(told), "test", false, KNOWN, 0).is_ok());
    let named = wrap("@1 go(a: string<4> @name, b: string<4> @text, c: bytes<4> @name);");
    let code = compile(&named, "test", false, KNOWN, 0).unwrap().code;
    assert_eq!(code.matches("looked up with only the reach").count(), 2);
}

#[test]
fn the_checker_refuses_what_could_break_the_wire() {
    let cases = [
        (
            "struct S { a: u8 @since(2) @droppable; b: u8; }",
            "b must come before the fields added at level 2",
        ),
        (
            "struct S { a: Missing; }",
            "Missing is not a type declared above",
        ),
        (
            "struct S { a: string<MAX>; }",
            "MAX is not a constant declared above",
        ),
        ("struct S { a: bytes<0>; }", "a maximum must be at least 1"),
        ("struct S { a: u8?? ; }", "expected `;`, found `?`"),
        (
            "struct S { a: vec<u64, 600>; }",
            "these fields can take more than 4080 bytes",
        ),
        ("struct S { type: u8; }", "type is not a valid field name"),
        ("struct S { a: u8; a: u8; }", "a is declared twice"),
        ("struct s {}", "s is not a valid type name"),
        (
            "struct FooRequest {}",
            "FooRequest would clash with a generated type",
        ),
        ("struct S {} struct S {}", "S is declared twice"),
        ("const max = 1;", "max is not a valid constant name"),
        ("const MAX = 0;", "MAX must be between 1 and 4080"),
        ("enum E : i8 { a = 1 }", "E needs an unsigned base type"),
        ("enum E : u8 {}", "E has no members"),
        ("enum E : u8 { a = 256 }", "a does not fit in u8"),
        ("enum E : u8 { a = 1, b = 1 }", "b repeats a value"),
        ("enum E : u8 { a = 1, a = 2 }", "a is declared twice"),
        (
            "enum E : u8 { a = 1 b = 2 }",
            "expected `,` or `}`, found `b`",
        ),
        (
            "enum E : u8 { a = 1 @since(0) }",
            "level 0 is before the first, 1",
        ),
        (
            "bits B : u8 { a = 1, b = 3 }",
            "b must be nonzero and share no bit",
        ),
        ("bits B : u8 { all = 1 }", "`all` is kept for every bit"),
        ("union U {}", "U has no variants"),
        (
            "union U { @1 a: u8; @1 b: u8; }",
            "b needs its own u32 ordinal",
        ),
        ("union U { @1 a: u8; @2 a: u8; }", "a is declared twice"),
        (
            "@0xFFFF0000 go();",
            "ordinals from 0xffff0000 up are kept for control methods",
        ),
        (
            "@1 go() -> () ! Nope;",
            "Nope must be a u32 enum declared above",
        ),
        (
            "enum E : u8 { a = 1 } @1 go() -> () ! E;",
            "E must be a u32 enum declared above",
        ),
        ("@1 go(a: u8 b: u8);", "expected `,` or `)`, found `b`"),
        ("@1 go(); @2 go();", "go is declared twice"),
        ("@1 go() @since(5000000000);", "the level is past u32"),
        ("@1 event go() -> ();", "expected `;`, found `->`"),
        ("struct S { a: string<x; }", "expected `>`, found `;`"),
        ("struct S { a: vec<u8 2>; }", "expected `,`, found `2`"),
        ("struct S { a: string<;>; }", "expected a size, found `;`"),
        ("thing", "expected a declaration, found `thing`"),
        (
            "enum E : u8 { a = 1 @since(2), b = 2 }",
            "the first entry of E is its default",
        ),
        (
            "union U { @1 a: u8 @since(2); }",
            "the first entry of U is its default",
        ),
        (
            "struct Option {}",
            "Option would clash with a generated type",
        ),
        ("const SINCE = 1;", "SINCE is declared twice"),
        ("@1 protocol();", "PROTOCOL is declared twice"),
        (
            "@1 go_1(); @2 go1();",
            "go1 has the same Rust name as another method",
        ),
        ("enum E : u8 { x_1 = 1, x1 = 2 }", "x1 is declared twice"),
        ("struct S { a: é; }", "unexpected character 'é'"),
    ];
    for (body, expected) in cases {
        let got = error(&wrap(body));
        assert!(got.contains(expected), "{body}: {got}");
    }
}

/// A message carries at most 16 handles, counted through lists, options
/// and nested types.
#[test]
fn the_checker_refuses_more_handles_than_a_message_carries() {
    let body = "struct H { a: handle; b: handle?; } struct S { a: vec<H, 8>; b: handle; }";
    let got = error(&wrap(body));
    assert!(
        got.contains("these fields can hold more than 16 handles"),
        "{got}"
    );
    let fits = wrap("struct H { a: handle; } struct S { a: vec<H, 16>; }");
    assert!(compile(&fits, "t.adl", false, KNOWN, 0).is_ok());
}

#[test]
fn identifiers_are_split_between_the_system_and_tests() {
    assert!(
        error("protocol demo = 0xE0000000 @since(1) {}").ends_with("demo must be below 0xe0000000")
    );
    assert!(compile("protocol demo = 3 @since(1) {}", "test", true, KNOWN, 0).is_err());
    assert!(
        compile(
            "protocol demo = 0xF0000001 @since(1) {}",
            "test",
            true,
            KNOWN,
            0
        )
        .is_ok()
    );
    assert!(
        error("protocol demo = 0x100000000 @since(1) {}").ends_with("the identifier is past u32")
    );
    assert!(error("protocol Demo = 1 @since(1) {}").ends_with("Demo is not a valid protocol name"));
}

#[test]
fn third_party_protocols_go_by_a_reverse_domain_name() {
    let named = |name: &str| format!("protocol greeter = \"{name}\" @since(1) {{ @1 greet(); }}");
    let Compiled { code, id, .. } =
        compile(&named("dev.adkos.example.greeter"), "test", true, KNOWN, 0).unwrap();
    assert_eq!(id, Some(0xE000_0000));
    assert!(
        code.contains("pub const PROTOCOL: u32 = 0xe000_0000;"),
        "{code}"
    );
    assert!(
        code.contains("pub const NAME: &str = \"dev.adkos.example.greeter\";"),
        "{code}"
    );
    assert!(
        error(&named("dev.adkos.example.greeter"))
            .ends_with("greeter takes its number from idl/registry, not a name")
    );
    let long = format!("com.example.{}", "a".repeat(85));
    assert!(
        compile(
            &named("io.github.some_user.greeter_2"),
            "test",
            true,
            KNOWN,
            0
        )
        .is_ok()
    );
    for bad in [
        "adkos.greeter",
        "Dev.adkos.greeter",
        "dev..greeter",
        "dev.adkos.greeter.",
        "dev.adkos.gr-eeter",
        "a.b.c.d.e.f",
        "adkos.system.greeter",
        "dev.adkos.gr eeter",
        "",
        &long,
    ] {
        let got = compile(&named(bad), "test", true, KNOWN, 0)
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(got.contains("must be a reverse domain"), "{bad}: {got}");
    }
    assert!(compile(&named(&long[1..]), "test", true, KNOWN, 0).is_ok());
    assert!(
        error("protocol greeter = \"dev.adkos.greeter @since(1) {}")
            .ends_with("the text has no closing `\"`")
    );
    assert!(
        error("protocol greeter = greeter @since(1) {}")
            .ends_with("expected a number or a quoted name, found `greeter`")
    );
    let clash = "protocol greeter = \"dev.adkos.greeter\" @since(1) { const NAME = 1; }";
    let got = compile(clash, "test", true, KNOWN, 0)
        .map(|_| ())
        .unwrap_err()
        .to_string();
    assert!(got.ends_with("NAME is declared twice"), "{got}");
    assert!(compile(&wrap("@1 name();"), "test", false, KNOWN, 0).is_ok());
}

fn format(body: &str) -> String {
    format!("format demo_page = 2 @since(1) {{\n{body}\n}}\n")
}

#[test]
fn a_format_has_records_that_name_each_other_and_no_identifier() {
    let source = format("struct Page { size: u64; }\nstruct Root { pages: vec<ref<Page>, 2>; }");
    let Compiled { name, code, id, .. } = compile(&source, "test", false, KNOWN, 0).unwrap();
    assert_eq!((name.as_str(), id), ("demo_page_2", None));
    assert!(code.contains("pub const FORMAT: u32 = 2;"));
    assert!(code.contains(r#"DOMAIN: &'static [u8] = b"adkos-record-1\0demo_page-2\0Page\0";"#));
    assert!(!code.contains("PROTOCOL") && !code.contains("Endpoint"));
    assert!(code.contains("pub pages: wire::List<wire::Ref<Page>, 2>,"));
    assert!(code.contains("impl wire::Record for Page {"));
}

#[test]
fn a_format_has_no_floor() {
    let source = "format demo_page = 2 @since(1) @floor(1) { struct S {} }";
    assert!(error(source).ends_with("a format has no floor"));
    let compiled = compile(&format("struct S {}"), "test", false, KNOWN, 0).unwrap();
    assert!(!compiled.code.contains("FLOOR") && !compiled.code.contains("speaks"));
}

#[test]
fn a_format_refuses_what_a_record_cannot_carry() {
    let cases = [
        ("@1 go();", "a format has no methods"),
        ("const A = 5;", "a format needs a struct"),
        ("lane { go }", "a format has no lane"),
        ("const FORMAT = 5; struct S {}", "FORMAT is declared twice"),
        (
            "const RECORDS = 5; struct S {}",
            "RECORDS is declared twice",
        ),
        (
            "struct P {}\nstruct S { r: ref<P> @since(2); }",
            "make its ref optional",
        ),
        (
            "struct P {}\nunion U { @1 p: ref<P>; }\nstruct S { u: U @since(2); }",
            "make its ref optional",
        ),
        (
            "struct S { a: u8; b: u8? @since(2) @restricts; }",
            "takes no mark",
        ),
        (
            "struct S { a: u8; b: u8 @since(2) @droppable; }",
            "takes no mark",
        ),
        ("struct S { h: handle; }", "a record cannot carry a handle"),
        (
            "struct S { h: vec<handle, 2>?; }",
            "a record cannot carry a handle",
        ),
        (
            "struct S { h: handle<memory>; }\nstruct T { s: S; }",
            "a record cannot carry a handle",
        ),
        (
            "struct S {}\nunion U { @1 h: handle; }",
            "a record cannot carry a handle",
        ),
        ("struct S { s: S?; }", "S is not a type declared above"),
        (
            "struct S { r: ref<T>; }",
            "T is not a struct declared above",
        ),
        (
            "enum E : u8 { a = 1 }\nstruct S { r: ref<E>; }",
            "E is not a struct declared above",
        ),
        (
            "struct S { r: vec<ref<S>, 64>; }",
            "S is not a struct declared above",
        ),
        (
            "struct P {}\nstruct S { r: vec<ref<P>, 64>; }",
            "these fields can take more than 4080 bytes",
        ),
    ];
    for (body, expected) in cases {
        let message = error(&format(body));
        assert!(message.ends_with(expected), "{body}: {message}");
    }
    for (source, expected) in [
        (
            "format Demo = 1 @since(1) {}",
            "Demo is not a valid format name",
        ),
        ("format demo @since(1) {}", "expected `=`, found `@`"),
        (
            "format demo = \"org.example\" @since(1) {}",
            "expected a number, found \"org.example\"",
        ),
        (
            "format demo = 1 @since(0x1_0000_0000) {}",
            "the level is past u32",
        ),
        (
            "format demo = 0 @since(1) {}",
            "goes from 1 to the largest u32",
        ),
        (
            "format demo = 0x1_0000_0000 @since(1) {}",
            "goes from 1 to the largest u32",
        ),
    ] {
        let message = error(source);
        assert!(message.ends_with(expected), "{source}: {message}");
    }
    let largest = "format demo = 0xffff_ffff @since(1) { struct S {} }";
    assert!(compile(largest, "test", false, KNOWN, 0).is_ok());
    assert!(
        error(&wrap("struct P {}\nstruct S { r: ref<P>; }"))
            .ends_with("only the records of a format hold a ref")
    );
}

#[test]
fn the_registry_goes_by_name_and_gives_each_number_once() {
    assert_eq!(
        registry("# comment\n2 echo\n\n1 input # trailing\n"),
        Ok(vec![(2, "echo".to_owned()), (1, "input".to_owned())])
    );
    for bad in [
        "1 b\n2 a",
        "1 a\n2 a",
        "1 a\n1 b",
        "1 a\n3 b",
        "0 a",
        "2 a",
        "1",
        "x a",
        "1 a b",
        "3758096384 a",
    ] {
        assert!(registry(bad).is_err(), "{bad}");
    }
}

#[test]
fn names_and_numbers_are_written_as_rust_wants_them() {
    assert_eq!(camel("receive_from"), "ReceiveFrom");
    assert_eq!(camel("v4"), "V4");
    assert_eq!(literal(9_999), "9999");
    assert_eq!(literal(10_000), "0x2710");
    assert_eq!(literal(0xF000_0000), "0xf000_0000");
    assert_eq!(literal(0x1_0000_0000), "0x1_0000_0000");
}

#[test]
fn the_generated_code_in_the_repository_is_up_to_date() {
    super::run(&crate::build::workspace(), true).unwrap();
}

#[test]
fn the_types_of_a_protocol_can_be_in_modules_of_their_own() {
    let source = "/// What it is.\n///\n/// Attack: `fuzz demo`\nprotocol demo = 3 @since(1) {\n\
                  const MAX = 2;\nenum E : u8 { a = 1 }\nstruct S { all: vec<E, MAX>; }\n\
                  @1 go(s: S) -> ();\n}\n";
    let compiled = |apart| compile(source, "test", false, KNOWN, apart).unwrap();
    let whole = compiled(0);
    assert!(whole.types.is_empty());
    for (apart, of_enum) in [(1, 0), (2, 1)] {
        let compiled = compiled(apart);
        assert_eq!(compiled.types.len(), apart);
        assert!(compiled.code.contains("mod types;\n\npub use types::*;"));
        assert!(compiled.code.contains("pub const MAX"));
        for types in &compiled.types {
            assert!(types.contains("//! Attack: `fuzz demo`") && !types.contains("What it is"));
        }
        for (item, file) in [("pub enum E ", of_enum), ("pub struct S ", 0)] {
            assert!(whole.code.contains(item) && !compiled.code.contains(item));
            let holds: Vec<bool> = compiled
                .types
                .iter()
                .map(|types| types.contains(item))
                .collect();
            assert_eq!(holds.iter().position(|holds| *holds), Some(file));
            assert_eq!(holds.iter().filter(|holds| **holds).count(), 1);
        }
        assert_eq!(whole.arbitrary, compiled.arbitrary);
    }
}

#[test]
fn the_messages_of_a_protocol_with_many_values_get_a_test_of_their_own() {
    let split = |values: usize| {
        let members: Vec<String> = (0..values).map(|n| format!("m{n} = {n}")).collect();
        let members = members.join(", ");
        let source = format!(
            "/// What it is.\n///\n/// Attack: `fuzz demo`\nprotocol demo = 3 @since(1) {{\n\
             enum E : u8 {{ {members} }}\n@1 go(e: E) -> ();\n}}\n"
        );
        let compiled = compile(&source, "test", false, KNOWN, 0).unwrap();
        compiled.code.contains("fn every_message_round_trips")
    };
    assert!(!split(88));
    assert!(split(89));
}

#[test]
fn only_generated_files_that_no_protocol_has_are_leftovers() {
    let root = std::env::temp_dir().join(format!("adkos-idl-{}", std::process::id()));
    let file = |name: &str| root.join(name);
    std::fs::create_dir_all(file("gone")).unwrap();
    let marked = format!("{MARK} from `idl/gone.adl`. Do not edit.\n");
    for name in ["kept.rs", "gone.rs", "gone/arbitrary.rs"] {
        std::fs::write(file(name), &marked).unwrap();
    }
    std::fs::write(file("gone/by_hand.rs"), "//! Written by hand.\n").unwrap();
    let found = leftovers(&root, &[(file("kept.rs"), marked)]);
    std::fs::remove_dir_all(&root).unwrap();
    let mut found = found.unwrap();
    found.sort();
    assert_eq!(found, [file("gone/arbitrary.rs"), file("gone.rs")]);
}

#[test]
fn the_example_in_the_wire_format_document_compiles() {
    let doc = std::fs::read_to_string(crate::build::workspace().join("docs/wire.md")).unwrap();
    let example = doc
        .split("## The IDL\n\n```\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .unwrap();
    let Compiled { name, id, .. } = compile(example, "docs/wire.md", false, KNOWN, 0).unwrap();
    assert_eq!((name.as_str(), id), ("file", Some(5)));
}

#[test]
fn a_lane_lists_calls_without_handles() {
    let Compiled { code, .. } = compile(
        &wrap("@1 go(x: u8) -> ();\n@2 stop() -> ();\n/// Doc.\nlane { go, stop, }"),
        "test",
        false,
        KNOWN,
        0,
    )
    .unwrap();
    assert!(code.contains("pub const LANE: [u32; 2] = [GO, STOP];"));
    assert!(code.contains("matches!(method, GO | STOP)"));
    assert_eq!(
        error(&wrap("lane { go }\n@1 go() -> ();")),
        "2:8: go is not a method declared before the lane"
    );
    assert_eq!(
        error(&wrap("@1 go(h: handle) -> ();\nlane { go }")),
        "3:8: go carries a handle"
    );
    assert_eq!(
        error(&wrap("@1 go();\nlane { go }")),
        "3:8: go must be a call with a reply"
    );
    assert_eq!(
        error(&wrap("@1 go() -> ();\nlane { go, go }")),
        "3:12: go is on the lane twice"
    );
    assert_eq!(
        error(&wrap("@1 go() -> ();\nlane { go }\nlane { go }")),
        "4:1: LANE is declared twice"
    );
    assert_eq!(
        error(&wrap("lane { }")),
        "2:1: a lane needs at least one method"
    );
}

#[test]
fn every_message_that_cbmc_can_take_gets_a_kani_proof() {
    let source = wrap(
        "struct S { at: u64?; }\nstruct Two { a: u64; b: u8; }\nstruct Named { label: string<4> @text; }\nunion Either { @1 n: Named; @2 x: u8; }\n\
         @1 go(x: u8, data: bytes<4>) -> (name: Named);\n\
         @2 pick(e: Either) -> (all: vec<u16, 2>?);\n\
         @3 event changed(label: string<4>);\n\
         @4 event moved(at: u64);\n\
         @5 many() -> (all: vec<u8, 5>);\n\
         @6 send(all: vec<u8, 2>, at: u64?) -> (at: u64?, to: u8?);\n\
         @7 each(all: vec<S, 2>) -> ();\n\
         @8 maybe(all: vec<S, 2>?) -> ();\n\
         @9 wide(all: vec<Two, 2>) -> (all: vec<u64, 4>);",
    );
    let Compiled { code, .. } = compile(&source, "test", false, KNOWN, 0).unwrap();
    let (_, proofs) = code.split_once("mod proofs").unwrap();
    let unwind = format!("#[kani::unwind({PROOF_UNWIND})]");
    let names: Vec<&str> = proofs
        .split(&unwind)
        .skip(1)
        .filter_map(|proof| proof.trim().strip_prefix("fn "))
        .filter_map(|proof| proof.split_once("()").map(|(name, _)| name))
        .collect();
    assert_eq!(
        names,
        [
            "go_request",
            "pick_response",
            "moved_event",
            "many_request",
            "send_response",
            "each_response",
            "maybe_response",
            "wide_response"
        ]
    );
    assert!(code.contains(&format!("wire::decodes_back!(GoRequest, {PROOF_BODY});")));
}

#[test]
fn deprecated_items_name_their_level_and_replacement() {
    let source = wrap(
        "enum E : u32 { a = 1, b = 2 @deprecated(2, c) @since(1), c = 3 @since(2) }\n\
         struct S { x: u8 @deprecated(3); }\n\
         @1 go() @since(1) @deprecated(2, run);\n@2 run();",
    );
    let Compiled { code, .. } = compile(&source, "test", false, KNOWN, 0).unwrap();
    assert!(code.contains("#[deprecated(note = \"since level 2: use `C` instead\")]"));
    assert!(code.contains("#[deprecated(note = \"since level 3: kept only for older programs\")]"));
    assert!(code.contains("#[deprecated(note = \"since level 2: use `RUN` instead\")]"));
    assert!(code.contains(
        "    #[deprecated(note = \"since level 2: use `Run` instead\")]\n    Go(GoRequest),"
    ));
    assert!(code.contains("    /// Sets `x`.\n    #[deprecated(note = \"since level 3: kept only for older programs\")]"));
}

#[test]
fn the_checker_refuses_a_deprecation_that_cannot_hold() {
    let missing = "z must be another entry beside b, present and not deprecated at level 2";
    let cases = [
        (
            "enum E : u8 { a = 1, b = 2 @since(3) @deprecated(2) }",
            "b cannot be deprecated before level 3",
        ),
        ("enum E : u8 { a = 1, b = 2 @deprecated(2, z) }", missing),
        (
            "enum E : u8 { a = 1, b = 2 @deprecated(2, b) }",
            "b must be another entry beside b, present and not deprecated at level 2",
        ),
        (
            "enum E : u8 { a = 1, b = 2 @deprecated(2, c), c = 3 @deprecated(2) }",
            "c must be another entry beside b, present and not deprecated at level 2",
        ),
        (
            "enum E : u8 { a = 1, b = 2 @deprecated(2, c), c = 3 @since(3) }",
            "c must be another entry beside b, present and not deprecated at level 2",
        ),
        (
            "enum E : u8 { a = 1 @deprecated(2) }",
            "the first entry of E is its default and cannot be deprecated",
        ),
        (
            "union U { @1 a: u8 @deprecated(2); @2 b: u8; }",
            "the first entry of U is its default and cannot be deprecated",
        ),
        (
            "@1 go() @deprecated(2, moved);\n@2 event moved();",
            "moved must be another entry beside go, present and not deprecated at level 2",
        ),
        (
            "@1 go() @deprecated(0x1_0000_0000);",
            "the level is past u32",
        ),
        (
            "enum E : u8 { a = 1, b = 2 @deprecated(2) @deprecated(3) }",
            "`@deprecated` is given twice",
        ),
        (
            "enum E : u8 { a = 1, b = 2 @since(2) @deprecated(3) @since(3) }",
            "`@since` is given twice",
        ),
    ];
    for (body, message) in cases {
        let found = error(&wrap(body));
        assert!(found.ends_with(message), "{body}: {found}");
    }
}

#[test]
fn a_replacement_may_be_deprecated_later() {
    let body = "enum E : u8 { a = 1, b = 2 @deprecated(2, c), c = 3 @deprecated(5, d), d = 4 }";
    assert!(compile(&wrap(body), "test", false, KNOWN, 0).is_ok());
}

#[test]
fn bits_fit_in_a_wit_flags() {
    let members = |count: u32| {
        (0..count)
            .map(|bit| format!("b{bit} = {:#x}", 1_u64 << bit))
            .collect::<Vec<_>>()
            .join(", ")
    };
    assert!(
        compile(
            &wrap(&format!("bits B : u64 {{ {} }}", members(32))),
            "test",
            false,
            KNOWN,
            0
        )
        .is_ok()
    );
    assert!(
        error(&wrap(&format!("bits B : u64 {{ {} }}", members(33))))
            .ends_with("B has more than 32 members, more than a WIT `flags` holds")
    );
}

#[test]
fn handles_carry_what_they_refer_to() {
    let source = wrap(
        "@1 go(memory: handle<memory>, any: handle<channel>, back: handle<demo>, other: handle<echo>?, raw: handle, point: handle<timeline>);",
    );
    let Compiled { code, .. } = compile(&source, "test", false, KNOWN, 0).unwrap();
    for typed in [
        "memory: wire::Handle<wire::kind::Memory>",
        "any: wire::Handle<wire::kind::Channel>",
        "back: wire::Handle<Endpoint>",
        "other: Option<wire::Handle<crate::echo::Endpoint>>",
        "raw: wire::Handle,",
        "point: wire::Handle<wire::kind::Timeline>",
    ] {
        assert!(code.contains(typed), "{typed}");
    }
    for target in ["Memory", "gone"] {
        let found = error(&wrap(&format!("@1 go(x: handle<{target}>);")));
        let wanted = format!(
            "handle<{target}> must name `memory`, `channel`, `timeline` or a protocol generated with this one"
        );
        assert!(found.ends_with(&wanted), "{found}");
    }
    assert!(
        error("protocol memory = 3 @since(1) {}").ends_with("memory is kept for a kind of handle")
    );
    assert!(error(&wrap("struct Endpoint { a: u8; }")).ends_with("Endpoint is declared twice"));
}
