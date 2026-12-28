// SPDX-License-Identifier: Apache-2.0 OR MulanPSL-2.0
// Copyright 2025 Fantix King

use std::{iter, mem};

use compio_executor::JoinHandle;
use pyo3::{
    exceptions::{PyKeyboardInterrupt, PySystemExit},
    ffi,
    prelude::*,
    pyclass::CompareOp,
    types::{PyDict, PyTuple},
};

use crate::runtime::{self, Runtime};

#[inline]
fn copy_current_context(py: Python<'_>) -> PyResult<Py<PyAny>> {
    // SAFETY: Caller holds the GIL (`py: Python`), and `PyContext_CopyCurrent`
    // returns a new reference or NULL with a Python exception set.
    unsafe { Bound::from_owned_ptr_or_err(py, ffi::PyContext_CopyCurrent()) }.map(Bound::unbind)
}

/// Runs `f` inside a CPython `contextvars.Context`.
#[inline]
fn with_context<T>(ctx: &Bound<'_, PyAny>, f: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    struct UnwindGuard<'a, 'py>(&'a Bound<'py, PyAny>);

    impl Drop for UnwindGuard<'_, '_> {
        fn drop(&mut self) {
            // SAFETY: Matching `PyContext_Enter` succeeded and we hold the GIL.
            unsafe {
                if ffi::PyContext_Exit(self.0.as_ptr()) != 0 {
                    ffi::PyErr_Clear();
                }
            }
        }
    }

    // SAFETY: Caller holds the GIL; `PyContext_Enter` validates `ctx` type.
    if unsafe { ffi::PyContext_Enter(ctx.as_ptr()) } != 0 {
        return Err(PyErr::fetch(ctx.py()));
    }
    let guard = UnwindGuard(ctx);
    let res = f();
    mem::forget(guard);
    // SAFETY: Matching `PyContext_Enter` succeeded and we hold the GIL.
    if unsafe { ffi::PyContext_Exit(ctx.as_ptr()) } != 0 {
        return Err(PyErr::fetch(ctx.py()));
    }
    res
}

#[pyclass(subclass, weakref, unsendable)]
pub struct Handle {
    callback: Py<PyAny>,
    args: Py<PyTuple>,
    context: Py<PyAny>,
    task: Option<JoinHandle<()>>,
}

impl Handle {
    pub fn new(
        py: Python,
        callback: Py<PyAny>,
        args: Py<PyTuple>,
        context: Option<Py<PyAny>>,
    ) -> PyResult<Self> {
        // If no context is provided, copy the current context
        let context = match context {
            Some(ctx) => ctx,
            None => copy_current_context(py)?,
        };
        Ok(Self {
            callback,
            args,
            context,
            task: None,
        })
    }

    pub fn schedule_soon<'py>(
        self,
        runtime: &Runtime,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, Self>> {
        let rv = Bound::new(py, self)?;
        let slf = rv.clone().unbind();
        rv.borrow_mut()
            .task
            .replace(runtime.spawn(async { Self::run(slf) }));
        Ok(rv)
    }

    pub fn schedule_at<'py>(
        self,
        runtime: &Runtime,
        py: Python<'py>,
        when: f64,
    ) -> PyResult<Bound<'py, TimerHandle>> {
        let timer = runtime.timer(when);
        let slf = TimerHandle(when);
        let initializer = PyClassInitializer::from(self).add_subclass(slf);
        let rv = Bound::new(py, initializer)?;
        let base = rv.as_super();
        let handle = base.clone().unbind();
        base.borrow_mut().task.replace(runtime.spawn(async {
            timer.await;
            Self::run(handle);
        }));
        Ok(rv)
    }

    fn run(slf: Py<Self>) {
        Python::attach(|py| {
            let slf = slf.bind(py);
            if let Err(e) = slf.borrow().run_inner(py, slf) {
                runtime::fatal_error(e);
            }
        })
    }

    #[inline(always)]
    fn run_inner(&self, py: Python, slf: &Bound<Self>) -> PyResult<()> {
        let ctx = self.context.bind(py);
        let callback = self.callback.bind(py);
        let args = self.args.bind(py);

        // Fast path: enter/exit CPython's `contextvars.Context` directly via C API,
        // avoiding `getattr("run")`, `Vec` allocation, and rebuilding a `PyTuple`.
        // SAFETY: `ctx` is a valid Python object pointer and we hold the GIL.
        let rv = if unsafe { ffi::PyContext_CheckExact(ctx.as_ptr()) != 0 } {
            with_context(ctx, || {
                if args.is_empty() {
                    callback.call0()
                } else {
                    callback.call1(args)
                }
            })
        } else if args.is_empty() {
            // Fallback for custom context objects implementing `.run(callback, *args)`
            ctx.getattr("run").and_then(|run| run.call1((callback,)))
        } else {
            let args = iter::once(callback.clone())
                .chain(args.iter())
                .collect::<Vec<_>>();
            ctx.getattr("run")
                .and_then(|run| run.call1(PyTuple::new(py, args)?))
        };

        // Handle exceptions
        match rv {
            Ok(_) => Ok(()),

            // Reraise SystemExit and KeyboardInterrupt
            Err(e) if e.is_instance_of::<PySystemExit>(py) => Err(e),
            Err(e) if e.is_instance_of::<PyKeyboardInterrupt>(py) => Err(e),

            // Call the loop's exception handler for other exceptions
            Err(e) => {
                let context = PyDict::new(py);
                context.set_item("message", "Exception in callback")?;
                context.set_item("exception", e)?;
                context.set_item("handle", slf)?;
                runtime::call_exception_handler(py, context)
            }
        }
    }
}

#[pymethods]
impl Handle {
    fn cancel(&mut self) {
        drop(self.task.take())
    }

    fn cancelled(&self) -> bool {
        self.task.is_none()
    }

    fn get_context<'py>(&self, py: Python<'py>) -> Bound<'py, PyAny> {
        self.context.bind(py).clone()
    }
}

#[pyclass(extends=Handle)]
pub struct TimerHandle(f64);

#[pymethods]
impl TimerHandle {
    #[inline]
    fn when(&self) -> f64 {
        self.0
    }

    fn __hash__(&self) -> u64 {
        self.0.to_bits()
    }

    fn __richcmp__(
        slf: &Bound<Self>,
        other: &Bound<Self>,
        op: CompareOp,
        py: Python,
    ) -> PyResult<bool> {
        Ok(match op {
            CompareOp::Eq => Self::eq(slf, other, py)?,
            CompareOp::Ne => !Self::eq(slf, other, py)?,
            CompareOp::Lt => slf.borrow().when() < other.borrow().when(),
            CompareOp::Le => {
                slf.borrow().when() < other.borrow().when() || Self::eq(slf, other, py)?
            }
            CompareOp::Gt => slf.borrow().when() > other.borrow().when(),
            CompareOp::Ge => {
                slf.borrow().when() > other.borrow().when() || Self::eq(slf, other, py)?
            }
        })
    }
}

impl TimerHandle {
    fn eq(slf: &Bound<Self>, other: &Bound<Self>, py: Python) -> PyResult<bool> {
        if slf.borrow().when() == other.borrow().when() {
            let this = slf.as_super().borrow();
            let that = other.as_super().borrow();
            Ok(this.callback.bind(py).eq(that.callback.bind(py))?
                && this.args.bind(py).eq(that.args.bind(py))?
                && this.cancelled() == that.cancelled())
        } else {
            Ok(false)
        }
    }
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Handle>()?;
    m.add_class::<TimerHandle>()?;
    Ok(())
}
