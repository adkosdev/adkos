use adkos_proto_mensajes::sched::{Balance, run};

fn main() {
    println!("hogs | sin reparto: peor / media / CPU ociosa con trabajo | con robo: peor / media / ociosa | igualado: peor / media");
    for hogs in [0, 3, 7, 31, 63] {
        let a = run(4, hogs, 10, 100_000, Balance::None);
        let b = run(4, hogs, 10, 100_000, Balance::Steal);
        let c = run(4, hogs, 10, 100_000, Balance::Even);
        println!(
            "{hogs:>4} | {} / {:.1} / {} | {} / {:.1} / {} | {} / {:.1}",
            a.worst_wait, a.mean_wait, a.idle_with_work, b.worst_wait, b.mean_wait, b.idle_with_work,
            c.worst_wait, c.mean_wait
        );
    }
}
