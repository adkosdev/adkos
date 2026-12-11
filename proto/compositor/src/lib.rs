//! A toy compositor: surfaces owned by capsules, focus, input routing, a
//! system screen that the reserved key combination opens, and composition
//! into a framebuffer in software. It follows docs/capsules.md: input goes
//! only to the focused surface, no capsule draws over another, and the
//! system screen is opened by a key no capsule sees.

pub type Owner = u32;
/// The system itself; no capsule has this owner.
pub const SYSTEM: Owner = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

impl Rect {
    fn contains(self, x: usize, y: usize) -> bool {
        x >= self.x && y >= self.y && x < self.x + self.w && y < self.y + self.h
    }
}

pub struct Surface {
    pub owner: Owner,
    pub rect: Rect,
    pub pixels: Vec<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Key(u32),
    /// The reserved key combination.
    Attention,
    Click { x: usize, y: usize, at_ms: u64 },
}

/// What the system screen asks, and what the person answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Pending,
    Allowed,
    Denied,
}

pub struct Prompt {
    pub asker: Owner,
    pub shown_at_ms: u64,
    pub answer: Answer,
    /// Who opened it: the person with the reserved key, or a capsule's request.
    pub opened_by_person: bool,
}

pub struct Policy {
    /// Clicks on the prompt sooner than this after it shows are ignored.
    pub settle_ms: u64,
    /// The prompt shows the person's own picture, which no capsule can read.
    pub personal_mark: Option<u32>,
}

pub struct Compositor {
    pub width: usize,
    pub height: usize,
    pub surfaces: Vec<Surface>,
    pub focus: Option<usize>,
    pub prompt: Option<Prompt>,
    pub policy: Policy,
    pub delivered: Vec<(Owner, Event)>,
}

/// Where the system screen draws its two buttons.
pub const ALLOW: Rect = Rect { x: 1000, y: 600, w: 200, h: 60 };
pub const DENY: Rect = Rect { x: 720, y: 600, w: 200, h: 60 };
const PROMPT: Rect = Rect { x: 660, y: 340, w: 600, h: 400 };
const MARK: Rect = Rect { x: 680, y: 360, w: 64, h: 64 };

impl Compositor {
    #[must_use]
    pub fn new(width: usize, height: usize, policy: Policy) -> Self {
        Self {
            width,
            height,
            surfaces: Vec::new(),
            focus: None,
            prompt: None,
            policy,
            delivered: Vec::new(),
        }
    }

    pub fn add(&mut self, owner: Owner, rect: Rect, colour: u32) -> usize {
        assert_ne!(owner, SYSTEM);
        self.surfaces.push(Surface {
            owner,
            rect,
            pixels: vec![colour; rect.w * rect.h],
        });
        self.focus = Some(self.surfaces.len() - 1);
        self.surfaces.len() - 1
    }

    /// A capsule asks for a permission: the prompt shows on its own.
    pub fn ask(&mut self, asker: Owner, now_ms: u64) {
        self.prompt = Some(Prompt {
            asker,
            shown_at_ms: now_ms,
            answer: Answer::Pending,
            opened_by_person: false,
        });
    }

    pub fn input(&mut self, event: Event) {
        if event == Event::Attention {
            match &mut self.prompt {
                Some(prompt) => prompt.opened_by_person = true,
                None => {
                    self.prompt = Some(Prompt {
                        asker: SYSTEM,
                        shown_at_ms: 0,
                        answer: Answer::Pending,
                        opened_by_person: true,
                    });
                }
            }
            return;
        }
        if let Some(prompt) = &mut self.prompt {
            if let Event::Click { x, y, at_ms } = event {
                let settled = at_ms >= prompt.shown_at_ms + self.policy.settle_ms;
                if settled && ALLOW.contains(x, y) {
                    prompt.answer = Answer::Allowed;
                } else if settled && DENY.contains(x, y) {
                    prompt.answer = Answer::Denied;
                }
            }
            return;
        }
        let target = match event {
            Event::Click { x, y, .. } => self.surfaces.iter().rposition(|s| s.rect.contains(x, y)),
            _ => self.focus,
        };
        if let Some(index) = target {
            self.focus = Some(index);
            self.delivered.push((self.surfaces[index].owner, event));
        }
    }

    /// Composes every surface in order, then the prompt above all of them.
    pub fn compose(&self, frame: &mut [u32]) {
        frame.fill(0x0020_2020);
        for surface in &self.surfaces {
            blit(frame, self.width, surface.rect, &surface.pixels);
        }
        if self.prompt.is_some() {
            draw_prompt(frame, self.width, self.policy.personal_mark);
        }
    }

    /// Composes only `damage`, as a cursor move needs.
    pub fn compose_damage(&self, frame: &mut [u32], damage: Rect) {
        for row in damage.y..damage.y + damage.h {
            frame[row * self.width + damage.x..row * self.width + damage.x + damage.w].fill(0x0020_2020);
        }
        for surface in &self.surfaces {
            let r = surface.rect;
            let (x0, y0) = (r.x.max(damage.x), r.y.max(damage.y));
            let (x1, y1) = ((r.x + r.w).min(damage.x + damage.w), (r.y + r.h).min(damage.y + damage.h));
            for row in y0..y1 {
                let from = (row - r.y) * r.w + (x0 - r.x);
                frame[row * self.width + x0..row * self.width + x1]
                    .copy_from_slice(&surface.pixels[from..from + (x1 - x0)]);
            }
        }
    }
}

/// The system screen as a capsule that knows the layout would draw it: the
/// same code is open source, so only `mark` differs.
pub fn draw_prompt(frame: &mut [u32], width: usize, mark: Option<u32>) {
    fill(frame, width, PROMPT, 0x00f0_f0f0);
    fill(frame, width, ALLOW, 0x0030_a030);
    fill(frame, width, DENY, 0x00a0_3030);
    if let Some(mark) = mark {
        fill(frame, width, MARK, mark);
    }
}

fn fill(frame: &mut [u32], width: usize, rect: Rect, colour: u32) {
    for row in rect.y..rect.y + rect.h {
        frame[row * width + rect.x..row * width + rect.x + rect.w].fill(colour);
    }
}

fn blit(frame: &mut [u32], width: usize, rect: Rect, pixels: &[u32]) {
    for row in 0..rect.h {
        let to = (rect.y + row) * width + rect.x;
        frame[to..to + rect.w].copy_from_slice(&pixels[row * rect.w..(row + 1) * rect.w]);
    }
}

#[cfg(test)]
mod tests;
