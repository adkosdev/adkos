//! Collecting objects no process can reach any more.

use alloc::vec::Vec;

use super::{Message, Object, Quota, System};

impl System {
    pub(super) fn retain(&mut self, object: Object) {
        match object {
            Object::Channel { id, end } => {
                if let Some(Some(channel)) = self.channels.get_mut(id) {
                    channel.references[end] += 1;
                }
            }
            Object::Memory { id } => {
                if let Some(Some(memory)) = self.memories.get_mut(id) {
                    memory.references += 1;
                }
            }
            Object::Process { id } => {
                if let Some(Some(exit)) = self.exits.get_mut(id) {
                    exit.references += 1;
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
        let mut pending: Vec<(usize, usize)> = self
            .processes
            .values()
            .flat_map(|process| process.handles.objects())
            .chain(self.launched.values().map(|launched| launched.channel))
            .filter_map(|object| match object {
                Object::Channel { id, end } => Some((id, end)),
                _ => None,
            })
            .collect();
        while let Some((id, end)) = pending.pop() {
            if core::mem::replace(&mut reachable[id][end], true) {
                continue;
            }
            if let Some(Some(channel)) = self.channels.get(id) {
                pending.extend(channel.inbox[end].iter().filter_map(|message| {
                    match message.handle?.0 {
                        Object::Channel { id, end } => Some((id, end)),
                        _ => None,
                    }
                }));
            }
        }
        let mut orphans = Vec::new();
        for (id, ends) in reachable.iter().enumerate() {
            let Some(channel) = self.channels[id].as_mut() else {
                continue;
            };
            for (end, _) in ends.iter().enumerate().filter(|(_, reached)| !**reached) {
                orphans.extend(core::mem::take(&mut channel.inbox[end]));
            }
            if *ends == [false, false] {
                self.channels[id] = None;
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
            let Some(Some(channel)) = self.channels.get_mut(id) else {
                continue;
            };
            channel.references[end] = channel.references[end].saturating_sub(1);
            if channel.references[end] == 0 {
                orphaned = true;
                self.notify(Object::Channel { id, end: 1 - end });
            }
            let Some(Some(channel)) = self.channels.get_mut(id) else {
                continue;
            };
            if channel.references == [0, 0]
                && let Some(channel) = self.channels[id].take()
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
        if let Some(Some(exit)) = self.exits.get_mut(id) {
            exit.references = exit.references.saturating_sub(1);
            if exit.references == 0 {
                self.exits[id] = None;
            }
        }
    }
    fn drop_memory(&mut self, id: usize) {
        let Some(Some(memory)) = self.memories.get_mut(id) else {
            return;
        };
        memory.references = memory.references.saturating_sub(1);
        if memory.references == 0
            && let Some(memory) = self.memories[id].take()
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
