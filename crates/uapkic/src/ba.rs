//! Owned handle over the library's `ByteArray`.

use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

use crate::error::{Error, Result};
use crate::sys;

/// An owned `ByteArray`. Freed with `ba_free_private`, which wipes the buffer, so it is fit for
/// keys.
pub(crate) struct Ba {
    ptr: *mut sys::ByteArray,
}

impl Ba {
    /// Copies `data` into a new `ByteArray`.
    pub(crate) fn from_slice(data: &[u8]) -> Result<Ba> {
        // SAFETY: the library copies `buf_len` bytes from `buf`; the slice is valid for that
        // length.
        let ptr = unsafe { sys::ba_alloc_from_uint8(data.as_ptr(), data.len()) };
        if ptr.is_null() {
            return Err(Error::Null("ba_alloc_from_uint8"));
        }
        Ok(Ba { ptr })
    }

    /// Allocates a zero-filled `ByteArray` of `len` bytes.
    pub(crate) fn zeroed(len: usize) -> Result<Ba> {
        // SAFETY: plain allocation.
        let ptr = unsafe { sys::ba_alloc_by_len(len) };
        if ptr.is_null() {
            return Err(Error::Null("ba_alloc_by_len"));
        }
        Ok(Ba { ptr })
    }

    /// Takes ownership of a pointer the library allocated into an out-parameter.
    pub(crate) fn from_out(ptr: *mut sys::ByteArray, what: &'static str) -> Result<Ba> {
        if ptr.is_null() {
            return Err(Error::Null(what));
        }
        Ok(Ba { ptr })
    }

    pub(crate) fn as_ptr(&self) -> *const sys::ByteArray {
        self.ptr
    }

    pub(crate) fn as_mut_ptr(&mut self) -> *mut sys::ByteArray {
        self.ptr
    }

    pub(crate) fn len(&self) -> usize {
        // SAFETY: `ptr` is a live ByteArray.
        unsafe { sys::ba_get_len(self.ptr) }
    }

    /// Runs `f` over the content in place, without copying it out of the library's buffer.
    pub(crate) fn with_slice<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        let len = self.len();
        // SAFETY: `ba_get_buf_const` returns a buffer of exactly `len` bytes for a live ByteArray,
        // which outlives the borrow given to `f`.
        let slice = unsafe {
            let buf = sys::ba_get_buf_const(self.ptr);
            if buf.is_null() || len == 0 {
                &[][..]
            } else {
                std::slice::from_raw_parts(buf, len)
            }
        };
        f(slice)
    }

    pub(crate) fn to_vec(&self) -> Vec<u8> {
        self.with_slice(|s| s.to_vec())
    }

    /// Copies the content into a fixed-size array, failing on a length mismatch; no other copy.
    pub(crate) fn to_array<const N: usize>(&self, what: &'static str) -> Result<[u8; N]> {
        self.with_slice(|s| {
            crate::error::expect_len(what, N, s.len())?;
            let mut out = [0u8; N];
            out.copy_from_slice(s);
            Ok(out)
        })
    }
}

impl Drop for Ba {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `ptr` was allocated by the library and is freed exactly once here.
            // `ba_free_private` wipes the buffer before releasing it.
            unsafe { sys::ba_free_private(self.ptr) };
            self.ptr = ptr::null_mut();
        }
    }
}

/// Overwrites `buf` with zeros in a way the compiler does not remove.
pub(crate) fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusive reference.
        unsafe { ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// A null out-pointer for the library to fill, turned into a `Ba` afterwards. Whatever the
/// library allocated into it and nobody took is freed, wiped, on drop (an early error return).
pub(crate) struct Out(pub(crate) *mut sys::ByteArray);

impl Out {
    pub(crate) fn new() -> Out {
        Out(ptr::null_mut())
    }

    pub(crate) fn slot(&mut self) -> *mut *mut sys::ByteArray {
        &mut self.0
    }

    pub(crate) fn take(mut self, what: &'static str) -> Result<Ba> {
        Ba::from_out(std::mem::replace(&mut self.0, ptr::null_mut()), what)
    }
}

impl Drop for Out {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the library allocated this ByteArray into the slot and nothing took it, so it
            // is freed exactly once here; `ba_free_private` wipes it first.
            unsafe { sys::ba_free_private(self.0) };
        }
    }
}
