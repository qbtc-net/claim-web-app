//! Times the kernels alone: cargo run --release --example kernels [log2 size]

use ark_bn254::{Fr, FrConfig};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{AdditiveGroup, Field};
use qbtc_prover::{fft::Domain, msm::*, mul::*};
use std::time::Instant;

fn best(f: &mut dyn FnMut()) -> f64 {
    (0..3)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_secs_f64() * 1e3
        })
        .fold(f64::MAX, f64::min)
}

fn main() {
    let log_n = std::env::args().nth(1).map_or(20, |a| a.parse().unwrap());
    let n = 1usize << log_n;
    let mut x = Fr::from(7u64);
    let scalars: Vec<W> = (0..n)
        .map(|i| {
            x = x.square() + Fr::from(i as u64);
            from_ark(&x)
        })
        .collect();
    let g = ark_bn254::G1Affine::generator();
    let mut acc = g * Fr::from(99u64);
    let proj: Vec<_> = (0..n)
        .map(|_| {
            acc = acc.double() + g;
            acc
        })
        .collect();
    let points: Vec<Aff> = ark_bn254::G1Projective::normalize_batch(&proj).iter().map(Aff::from_ark).collect();
    let domain = Domain::new(log_n);

    let k = scalars[3];
    let mut v = scalars[..1024].to_vec();
    let per = |ms: f64, n: f64| ms * 1e6 / n;
    let t = best(&mut || {
        (0..2000)
            .for_each(|_| v.chunks_exact_mut(2).for_each(|p| (p[0], p[1]) = mul2::<FrConfig>(&p[0], &p[1], &k, &k)))
    });
    println!("mul  {:.1} ns", per(t, 2048e3));
    let t = best(&mut || (0..2000).for_each(|_| v.iter_mut().for_each(|p| *p = add::<FrConfig>(p, &k))));
    println!("add  {:.1} ns", per(t, 2048e3));
    let t = best(&mut || (0..2000).for_each(|_| v.iter_mut().for_each(|p| *p = sub::<FrConfig>(p, &k))));
    println!("sub  {:.1} ns", per(t, 2048e3));
    std::hint::black_box(&v);

    for threads in [1, rayon::current_num_threads()] {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
        pool.install(|| {
            let mut a = scalars.clone();
            let tw = domain.twiddles(Fr::from(5u64));
            let f = best(&mut || domain.forward(&mut a, &tw));
            let i = best(&mut || domain.inverse(&mut a));
            let p = best(&mut || domain.permute(&mut a));
            let m = best(&mut || {
                let _ = std::hint::black_box(msm(&points, &scalars));
            });
            println!(
                "{threads} threads, 2^{log_n}: forward {f:.0} ms, inverse {i:.0} ms, permute {p:.0} ms, msm {m:.0} ms"
            );
        });
    }
}
