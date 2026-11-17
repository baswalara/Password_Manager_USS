//! Argon2id benchmark used to choose `KdfParams::RECOMMENDED`.
//! Run with: `cargo run --release -p aegis-crypto --example kdf_bench`
use std::time::Instant;

use aegis_crypto::kdf::{derive_password_key, KdfParams, SALT_LEN};

fn main() {
    let candidates = [
        KdfParams { m_cost_kib: 19 * 1024, t_cost: 2, p_cost: 1 },
        KdfParams { m_cost_kib: 64 * 1024, t_cost: 3, p_cost: 4 },
        KdfParams { m_cost_kib: 128 * 1024, t_cost: 3, p_cost: 4 },
        KdfParams { m_cost_kib: 256 * 1024, t_cost: 3, p_cost: 4 },
        KdfParams { m_cost_kib: 512 * 1024, t_cost: 2, p_cost: 4 },
    ];
    println!("{:>10} {:>3} {:>3} {:>10} {:>10} {:>10}", "m (MiB)", "t", "p", "min ms", "median ms", "max ms");
    for p in candidates {
        let mut times = Vec::new();
        for _ in 0..5 {
            let start = Instant::now();
            let _k = derive_password_key(b"benchmark password", &[7u8; SALT_LEN], &p).unwrap();
            times.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "{:>10} {:>3} {:>3} {:>10.0} {:>10.0} {:>10.0}",
            p.m_cost_kib / 1024,
            p.t_cost,
            p.p_cost,
            times[0],
            times[2],
            times[4]
        );
    }
}
