//! Ready queues per CPU (§5.5): a tick-by-tick simulation of round-robin
//! queues, one per CPU, with a thread's place given by where it was made or
//! last ran. It measures how long a victim thread waits for its CPU while
//! another program piles busy threads where the victim lives.

use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Balance {
    /// Threads stay on the CPU of their queue.
    None,
    /// A CPU with an empty queue takes the oldest thread from the longest one.
    Steal,
    /// Every tick, threads move from the longest queue to the shortest until
    /// no two differ by more than one.
    Even,
}

pub struct Outcome {
    /// Ticks the victim waited between becoming ready and running, worst case.
    pub worst_wait: u64,
    pub mean_wait: f64,
    /// Ticks some CPU sat idle while another had threads waiting.
    pub idle_with_work: u64,
}

const VICTIM: usize = 0;

/// `cpus` CPUs; the victim on CPU 0 needs one tick every `period` ticks;
/// `hogs` busy threads start on CPU 0, made by a program that runs there.
#[must_use]
pub fn run(cpus: usize, hogs: usize, period: u64, ticks: u64, balance: Balance) -> Outcome {
    let mut queues: Vec<VecDeque<usize>> = vec![VecDeque::new(); cpus];
    for hog in 1..=hogs {
        queues[0].push_back(hog);
    }
    let mut ready_since = Some(0u64);
    queues[0].push_back(VICTIM);
    let (mut worst, mut total, mut runs, mut idle_with_work) = (0, 0u64, 0u64, 0);
    for tick in 0..ticks {
        if tick % period == 0 && ready_since.is_none() {
            ready_since = Some(tick);
            queues[0].push_back(VICTIM);
        }
        match balance {
            Balance::None => {}
            Balance::Steal => steal(&mut queues),
            Balance::Even => even(&mut queues),
        }
        let waiting = queues.iter().any(|queue| queue.len() > 1);
        for cpu in 0..cpus {
            let Some(thread) = queues[cpu].pop_front() else {
                if waiting {
                    idle_with_work += 1;
                }
                continue;
            };
            if thread == VICTIM {
                let since = ready_since.take().unwrap_or(tick);
                worst = worst.max(tick - since);
                total += tick - since;
                runs += 1;
            } else {
                queues[cpu].push_back(thread);
            }
        }
    }
    Outcome {
        worst_wait: worst,
        mean_wait: total as f64 / runs.max(1) as f64,
        idle_with_work,
    }
}

fn even(queues: &mut [VecDeque<usize>]) {
    loop {
        let longest = (0..queues.len()).max_by_key(|&cpu| queues[cpu].len()).unwrap_or(0);
        let shortest = (0..queues.len()).min_by_key(|&cpu| queues[cpu].len()).unwrap_or(0);
        if queues[longest].len() <= queues[shortest].len() + 1 {
            return;
        }
        if let Some(thread) = queues[longest].pop_back() {
            queues[shortest].push_back(thread);
        }
    }
}

fn steal(queues: &mut [VecDeque<usize>]) {
    for cpu in 0..queues.len() {
        if !queues[cpu].is_empty() {
            continue;
        }
        let busiest = (0..queues.len()).max_by_key(|&other| queues[other].len());
        if let Some(from) = busiest.filter(|&from| queues[from].len() > 1) {
            if let Some(thread) = queues[from].pop_front() {
                queues[cpu].push_back(thread);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Balance, run};

    /// A busy program makes 7 threads on the victim's CPU of 4. Without
    /// balancing the victim waits 7 ticks while three CPUs sit idle.
    #[test]
    fn without_balancing_piled_threads_delay_the_victim_and_leave_cpus_idle() {
        let piled = run(4, 7, 10, 10_000, Balance::None);
        assert_eq!(piled.worst_wait, 7);
        assert_eq!(piled.idle_with_work, 3 * 10_000);
    }

    #[test]
    fn even_queues_bring_the_victim_to_its_share_of_threads() {
        let piled = run(4, 7, 10, 10_000, Balance::Even);
        assert_eq!((piled.worst_wait, piled.idle_with_work), (1, 0));
    }

    /// Per-thread fairness still lets a program with many threads take the
    /// machine: 63 threads delay the victim 15 ticks even with even queues.
    /// Only a budget per program (the scheduling context of ABI-20) bounds it.
    #[test]
    fn many_threads_still_take_the_machine_without_a_budget_per_program() {
        assert_eq!(run(4, 63, 10, 10_000, Balance::Even).worst_wait, 15);
    }
}
