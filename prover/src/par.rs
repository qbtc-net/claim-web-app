//! Small helpers for splitting loops over rayon's thread pool.

use rayon::prelude::*;
use std::ops::Range;

/// A raw pointer that may cross threads. Users promise disjoint access.
pub struct Ptr<T>(*mut T);
impl<T> Clone for Ptr<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for Ptr<T> {}
unsafe impl<T> Send for Ptr<T> {}
unsafe impl<T> Sync for Ptr<T> {}

impl<T> Ptr<T> {
    /// A method, so that closures capture the wrapper and not the bare pointer.
    #[inline(always)]
    pub fn new(p: *mut T) -> Self {
        Self(p)
    }

    /// # Safety
    /// As for `<*mut T>::add`.
    #[inline(always)]
    pub unsafe fn add(&self, i: usize) -> *mut T {
        self.0.add(i)
    }

    /// # Safety
    /// `i` is in bounds and no other thread accesses element `i`.
    #[inline(always)]
    #[allow(clippy::mut_from_ref)] // callers guarantee exclusive access
    pub unsafe fn at(&self, i: usize) -> &mut T {
        &mut *self.0.add(i)
    }
}

/// Runs `f` on ranges that cover `0..n`, in parallel.
pub fn ranges(n: usize, f: impl Fn(Range<usize>) + Sync + Send) {
    let step = step(n);
    (0..n.div_ceil(step)).into_par_iter().for_each(|i| f(i * step..n.min((i + 1) * step)));
}

/// Even chunk size giving a few tasks per thread.
fn step(n: usize) -> usize {
    (n.div_ceil(4 * rayon::current_num_threads())).next_multiple_of(64).max(1024)
}

/// Like [`ranges`], collecting one result per range in order.
pub fn map_ranges<T: Send>(n: usize, f: impl Fn(Range<usize>) -> T + Sync + Send) -> Vec<T> {
    let step = step(n);
    (0..n.div_ceil(step)).into_par_iter().map(|i| f(i * step..n.min((i + 1) * step))).collect()
}
