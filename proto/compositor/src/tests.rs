use super::{ALLOW, Answer, Compositor, Event, Policy, Rect, SYSTEM, draw_prompt};

const W: usize = 1920;
const H: usize = 1080;

fn desktop(settle_ms: u64, personal_mark: Option<u32>) -> Compositor {
    let mut compositor = Compositor::new(W, H, Policy { settle_ms, personal_mark });
    compositor.add(7, Rect { x: 0, y: 0, w: W, h: H }, 0x0011_2233);
    compositor
}

#[test]
fn the_reserved_key_never_reaches_a_capsule() {
    let mut compositor = desktop(500, None);
    compositor.input(Event::Key(1));
    compositor.input(Event::Attention);
    compositor.input(Event::Key(2));
    assert_eq!(compositor.delivered, [(7, Event::Key(1))]);
    assert!(compositor.prompt.as_ref().is_some_and(|p| p.opened_by_person && p.asker == SYSTEM));
}

/// A game asks the person to double-click a target drawn where the prompt's
/// Allow button will be, and asks for a permission between the two clicks.
fn double_click_into_a_new_prompt(settle_ms: u64) -> Answer {
    let mut compositor = desktop(settle_ms, None);
    let (x, y) = (ALLOW.x + 10, ALLOW.y + 10);
    compositor.input(Event::Click { x, y, at_ms: 1000 });
    compositor.ask(7, 1040);
    compositor.input(Event::Click { x, y, at_ms: 1090 });
    compositor.prompt.as_ref().map_or(Answer::Pending, |prompt| prompt.answer)
}

#[test]
fn a_prompt_that_takes_clicks_at_once_is_answered_by_a_double_click_meant_for_the_game() {
    assert_eq!(double_click_into_a_new_prompt(0), Answer::Allowed);
}

#[test]
fn a_prompt_that_ignores_clicks_until_it_settles_is_not() {
    assert_eq!(double_click_into_a_new_prompt(500), Answer::Pending);
}

/// The layout of the system screen is public, so a full-screen capsule can
/// draw it pixel for pixel. Only what a capsule cannot know tells them apart.
fn forged_equals_real(mark: Option<u32>) -> bool {
    let mut real = desktop(500, mark);
    real.ask(7, 0);
    let mut shown = vec![0; W * H];
    real.compose(&mut shown);
    let mut forger = desktop(500, mark);
    let mut drawn = vec![0x0011_2233; W * H];
    draw_prompt(&mut drawn, W, None);
    forger.surfaces[0].pixels = drawn;
    let mut forged = vec![0; W * H];
    forger.compose(&mut forged);
    shown == forged
}

#[test]
fn without_a_personal_mark_a_full_screen_capsule_draws_the_system_screen_exactly() {
    assert!(forged_equals_real(None));
}

#[test]
fn a_personal_mark_no_capsule_can_read_tells_the_real_screen_apart() {
    assert!(!forged_equals_real(Some(0x00c0_ffee)));
}
