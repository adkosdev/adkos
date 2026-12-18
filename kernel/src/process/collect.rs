//! Collecting objects no process can reach any more.
//!
//! Attack: `mutants kernel/src/process/*.rs`,
//! `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`
//!
//! Size: at most 150 code lines

use alloc::vec::Vec;

use crate::lock::{Lock, Locks};

use super::{Message, Object, Quota, System, peer};

impl<L: Locks> System<L> {
    pub(super) fn retain(&mut self, object: Object) {
        match object {
            Object::Channel { id, end } => {
                if let Some(channel) = self.channel_at_mut(id) {
                    let references = channel.references(end);
                    *references = references.saturating_add(1);
                }
            }
            Object::Memory { id } => {
                if let Some(Some(memory)) = self.memories.get_mut(id) {
                    memory.references = memory.references.saturating_add(1);
                }
            }
            Object::Process { id } => {
                if let Some(Some(exit)) = self.exits.get_mut(id) {
                    exit.references = exit.references.saturating_add(1);
                }
            }
            _ => {}
        }
    }

    pub(super) fn release(&mut self, object: Object) {
        if self.drop_references(Vec::from([object])) {
            self.collect();
        }
    }

    pub(super) fn collect(&mut self) {
        let mut reachable: Vec<[bool; 2]> = self.channels.iter().map(|_| [false; 2]).collect();
        let channel_end = |object| match object {
            Object::Channel { id, end } => Some((id, end)),
            _ => None,
        };
        let mut pending: Vec<(usize, usize)> = Vec::new();
        for process in self.processes.values() {
            process
                .handles
                .with(|handles| pending.extend(handles.objects().filter_map(channel_end)));
        }
        pending.extend(
            self.launched
                .values()
                .filter_map(|launched| channel_end(launched.channel)),
        );
        while let Some((id, end)) = pending.pop() {
            #[expect(
                clippy::indexing_slicing,
                reason = "every handle names an existing channel and an end of 0 or 1"
            )]
            let reached = &mut reachable[id][end];
            if core::mem::replace(reached, true) {
                continue;
            }
            if let Some(channel) = self.channel_at(id) {
                pending.extend(channel.inbox(end).iter().filter_map(|message| {
                    match message.handle?.0 {
                        Object::Channel { id, end } => Some((id, end)),
                        _ => None,
                    }
                }));
            }
        }
        let mut orphans = Vec::new();
        for (slot, ends) in self.channels.iter_mut().zip(&reachable) {
            let Some(channel) = slot.as_mut() else {
                continue;
            };
            for (end, _) in ends.iter().enumerate().filter(|(_, reached)| !**reached) {
                orphans.extend(core::mem::take(channel.inbox_mut(end)));
            }
            if *ends == [false, false] {
                *slot = None;
            }
        }
        let orphans = self.discard(orphans);
        self.drop_references(orphans);
    }

    pub(super) fn drop_references(&mut self, mut pending: Vec<Object>) -> bool {
        let mut orphaned = false;
        while let Some(object) = pending.pop() {
            match object {
                Object::Memory { id } => self.drop_memory(id),
                Object::Process { id } => self.drop_exit(id),
                _ => {}
            }
            let Object::Channel { id, end } = object else {
                continue;
            };
            let Some(channel) = self.channel_at_mut(id) else {
                continue;
            };
            let references = channel.references(end);
            *references = references.saturating_sub(1);
            if *references == 0 {
                orphaned = true;
                self.notify(Object::Channel { id, end: peer(end) });
            }
            let Some(slot) = self.channels.get_mut(id) else {
                continue;
            };
            if slot
                .as_ref()
                .is_some_and(|channel| channel.references == [0, 0])
                && let Some(channel) = slot.take()
            {
                let messages = channel.inbox.into_iter().flatten().collect();
                pending.extend(self.discard(messages));
            }
        }
        orphaned
    }

    fn discard(&mut self, messages: Vec<Message>) -> Vec<Object> {
        let mut objects = Vec::new();
        for message in messages {
            self.repay_message(&message);
            objects.extend(message.handle.map(|handle| handle.0));
        }
        objects
    }
    fn drop_exit(&mut self, id: usize) {
        let Some(slot) = self.exits.get_mut(id) else {
            return;
        };
        if let Some(exit) = slot.as_mut() {
            exit.references = exit.references.saturating_sub(1);
            if exit.references == 0 {
                *slot = None;
            }
        }
    }
    fn drop_memory(&mut self, id: usize) {
        let Some(slot) = self.memories.get_mut(id) else {
            return;
        };
        let Some(memory) = slot.as_mut() else {
            return;
        };
        memory.references = memory.references.saturating_sub(1);
        if memory.references == 0
            && let Some(memory) = slot.take()
        {
            let pages = memory.frames.len() as u64;
            self.freed.extend(memory.frames);
            self.repay(
                memory.owner,
                Quota {
                    pages,
                    ..Quota::default()
                },
            );
        }
    }
}
