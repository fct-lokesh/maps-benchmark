//! Minimal shim for `crate::dsl_rulev4::get_static_slice`.
//!
//! `event_storev3` / `event_storev4` were written against the RuleEngine
//! crate, which provides this helper. It leaks a copy of the slice so the
//! caller gets a `&'static [T]` (used for the immutable field-name tables
//! and, in ESV4, transmuted to `&'static mut` for the static-field ptrs).
//! Leaking is intentional here: holders are built once at startup.

pub fn get_static_slice<T: Clone>(v: &[T]) -> &'static [T] {
    Box::leak(v.to_vec().into_boxed_slice())
}
