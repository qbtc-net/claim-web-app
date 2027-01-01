//! [`V`] as two separate field elements, for targets that multiply 64-bit words.

use crate::mul::{add, mul2, sub, Field4, W};
use std::marker::PhantomData;

/// Two field elements that go through the same operations.
///
/// The hot loops are written against this type because the WASM version
/// (`fma51.rs`) keeps elements in a wider form between operations. That version
/// limits what may be chained; the comments there state the rules, and here
/// everything is allowed and the range hints do nothing.
pub struct V<C>(W, W, PhantomData<C>);

impl<C> Clone for V<C> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<C> Copy for V<C> {}

impl<C: Field4> V<C> {
    #[inline(always)]
    pub fn load(a: &W, b: &W) -> Self {
        V(*a, *b, PhantomData)
    }
    #[inline(always)]
    pub fn pack(self) -> (W, W) {
        (self.0, self.1)
    }
    #[inline(always)]
    pub fn mul(&self, o: &Self) -> Self {
        let (a, b) = mul2::<C>(&self.0, &self.1, &o.0, &o.1);
        V(a, b, PhantomData)
    }
    /// Product with a factor prepared by [`V::twiddle`].
    #[inline(always)]
    pub fn mul_twiddle(&self, o: &Self) -> Self {
        self.mul(o)
    }
    #[inline(always)]
    pub fn twiddle(w: &W) -> W {
        *w
    }
    #[inline(always)]
    pub fn from_twiddle(w: &W) -> W {
        *w
    }
    #[inline(always)]
    pub fn add(&self, o: &Self) -> Self {
        V(add::<C>(&self.0, &o.0), add::<C>(&self.1, &o.1), PhantomData)
    }
    #[inline(always)]
    pub fn sub(&self, o: &Self) -> Self {
        V(sub::<C>(&self.0, &o.0), sub::<C>(&self.1, &o.1), PhantomData)
    }
    #[inline(always)]
    pub fn reduce<const K: usize>(self) -> Self {
        self
    }
    #[inline(always)]
    pub fn carry_minus_2p(self) -> Self {
        self
    }
    #[inline(always)]
    pub fn fold(self) -> Self {
        self
    }
}
