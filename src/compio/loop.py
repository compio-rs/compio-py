# SPDX-License-Identifier: Apache-2.0 OR MulanPSL-2.0
# Copyright 2025 Fantix King

from __future__ import annotations
from collections.abc import Awaitable, Callable, Coroutine, Generator
from typing import Any, Optional, Protocol, TypeAlias, TypeVar, cast

import asyncio
import enum
import sys
import traceback
import warnings
from asyncio.log import logger

from compio import _core


_T = TypeVar("_T")
_Context: TypeAlias = dict[str, Any]
_ExceptionHandler: TypeAlias = Callable[[asyncio.AbstractEventLoop, _Context], object]
if sys.version_info >= (3, 12):
    _AwaitableLike: TypeAlias = Awaitable[_T]
    _CoroutineLike: TypeAlias = Coroutine[Any, Any, _T]
else:
    _AwaitableLike: TypeAlias = Generator[Any, None, _T] | Awaitable[_T]
    _CoroutineLike: TypeAlias = Generator[Any, None, _T] | Coroutine[Any, Any, _T]


class _TaskFactory(Protocol):
    def __call__(
        self, loop: asyncio.AbstractEventLoop, coro: _CoroutineLike[_T], /
    ) -> asyncio.Future[_T]: ...


def _run_until_complete_cb(fut: asyncio.Future[Any]) -> None:
    if not fut.cancelled():
        exc = fut.exception()
        if isinstance(exc, (SystemExit, KeyboardInterrupt)):
            # Issue #22429: run_forever() already finished, no need to
            # stop it.
            return
    fut.get_loop().stop()


class DriverType(enum.StrEnum):
    IO_URING = "IoUring"
    POLL = "Poll"
    IOCP = "IOCP"


class CompioLoop(_core.CompioLoop, asyncio.AbstractEventLoop):
    _exception_handler: Optional[_ExceptionHandler]
    _task_factory: Optional[_TaskFactory]

    __slots__ = ("_exception_handler", "_task_factory")

    def __init__(self) -> None:
        super().__init__()
        self._exception_handler = None
        self._task_factory = None

    def get_driver_type(self) -> DriverType:
        return DriverType(super().get_driver_type())

    def __repr__(self) -> str:
        try:
            driver_type = f"driver={self.get_driver_type().value} "
        except RuntimeError:
            driver_type = ""
        return (
            f"<{self.__class__.__name__} "
            f"{driver_type}"
            f"running={self.is_running()} "
            f"closed={self.is_closed()}>"
        )

    def run_until_complete(self, future: _AwaitableLike[_T]) -> _T:
        """Run until the Future is done.

        If the argument is a coroutine, it is wrapped in a Task.

        Return the Future's result, or raise its exception.
        """
        if self.is_closed():
            raise RuntimeError("Event loop is closed")
        if self.is_running():
            raise RuntimeError("This event loop is already running")
        if asyncio._get_running_loop() is not None:
            raise RuntimeError("Cannot run the event loop while another loop is running")

        new_task = not asyncio.isfuture(future)
        fut: asyncio.Future[_T] = asyncio.ensure_future(cast(Any, future), loop=self)
        if new_task:
            # An exception is raised if the future didn't complete, so there
            # is no need to log the "destroy pending task" message
            fut._log_destroy_pending = False  # type: ignore[attr-defined]

        fut.add_done_callback(_run_until_complete_cb)
        try:
            self.run_forever()
        except BaseException:
            if new_task and fut.done() and not fut.cancelled():
                # The coroutine raised a BaseException. Consume the exception
                # to not log a warning, the caller doesn't have access to the
                # local task.
                fut.exception()
            raise
        finally:
            fut.remove_done_callback(_run_until_complete_cb)
        if not fut.done():
            raise RuntimeError("Event loop stopped before Future completed.")

        return fut.result()

    def create_future(self) -> asyncio.Future[Any]:
        """Create a Future object attached to the loop."""
        return asyncio.Future(loop=self)

    def create_task(
        self,
        coro: _CoroutineLike[_T],
        **kwargs: Any,
    ) -> asyncio.Task[_T]:
        """Schedule or begin executing a coroutine object.

        Return a task object.
        """
        if self.is_closed():
            raise RuntimeError("Event loop is closed")
        if self._task_factory is not None:
            factory: Any = self._task_factory
            if sys.version_info >= (3, 14):
                return cast(asyncio.Task[_T], factory(self, coro, **kwargs))
            else:
                name = kwargs.pop("name", None)
                context = kwargs.pop("context", None)
                if sys.version_info < (3, 13) and kwargs:
                    unexpected = next(iter(kwargs))
                    raise TypeError(
                        f"create_task() got an unexpected keyword argument {unexpected!r}"
                    )
                if context is not None:
                    kwargs["context"] = context
                task = cast(asyncio.Task[_T], factory(self, coro, **kwargs))
                if sys.version_info >= (3, 13):
                    task.set_name(name)
                elif name is not None:
                    try:
                        set_name = task.set_name
                    except AttributeError:
                        warnings.warn(
                            "Task.set_name() was added in Python 3.8, "
                            "the method support will be mandatory for third-party "
                            "task implementations since 3.13.",
                            DeprecationWarning,
                            stacklevel=2,
                        )
                    else:
                        set_name(name)
        else:
            task = asyncio.Task(coro, loop=self, **kwargs)
            source_traceback: Optional[list[Any]] = getattr(task, "_source_traceback", None)
            if source_traceback:
                del source_traceback[-1]
        try:
            return task
        finally:
            # gh-128552: prevent a refcycle of
            # task.exception().__traceback__->CompioLoop.create_task->task
            del task

    def set_task_factory(self, factory: Optional[_TaskFactory]) -> None:
        """Set a task factory that will be used by loop.create_task().

        If factory is None the default task factory will be set.
        """
        if factory is not None and not callable(factory):
            raise TypeError("task factory must be a callable or None")
        self._task_factory = factory

    def get_task_factory(self) -> Optional[_TaskFactory]:
        """Return a task factory, or None if the default one is in use."""
        return self._task_factory

    async def shutdown_default_executor(self, timeout: Optional[float] = None) -> None:
        """Schedule the shutdown of the default executor."""
        return

    # Exception handling methods copied from CPython 3.13

    def get_exception_handler(self) -> Optional[_ExceptionHandler]:
        """Return an exception handler, or None if the default one is in use."""
        return self._exception_handler

    def set_exception_handler(self, handler: Optional[_ExceptionHandler]) -> None:
        """Set handler as the new event loop exception handler.

        If handler is None, the default exception handler will
        be set.

        If handler is a callable object, it should have a
        signature matching '(loop, context)', where 'loop'
        will be a reference to the active event loop, 'context'
        will be a dict object (see `call_exception_handler()`
        documentation for details about context).
        """
        if handler is not None and not callable(handler):
            raise TypeError(f"A callable object or None is expected, got {handler!r}")
        self._exception_handler = handler

    def default_exception_handler(self, context: _Context) -> None:
        """Default exception handler.

        This is called when an exception occurs and no exception
        handler is set, and can be called by a custom exception
        handler that wants to defer to the default behavior.

        This default handler logs the error message and other
        context-dependent information.  In debug mode, a truncated
        stack trace is also appended showing where the given object
        (e.g. a handle or future or task) was created, if any.

        The context parameter has the same meaning as in
        `call_exception_handler()`.
        """
        message = context.get("message")
        if not message:
            message = "Unhandled exception in event loop"

        exception = context.get("exception")
        exc_info: Any
        if exception is not None:
            exc_info = (type(exception), exception, exception.__traceback__)
        else:
            exc_info = False

        log_lines = [message]
        for key in sorted(context):
            if key in {"message", "exception"}:
                continue
            value = context[key]
            if key == "source_traceback":
                tb = "".join(traceback.format_list(value))
                value = "Object created at (most recent call last):\n"
                value += tb.rstrip()
            elif key == "handle_traceback":
                tb = "".join(traceback.format_list(value))
                value = "Handle created at (most recent call last):\n"
                value += tb.rstrip()
            else:
                value = repr(value)
            log_lines.append(f"{key}: {value}")

        logger.error("\n".join(log_lines), exc_info=exc_info)

    def call_exception_handler(self, context: _Context) -> None:
        """Call the current event loop's exception handler.

        The context argument is a dict containing the following keys:

        - 'message': Error message;
        - 'exception' (optional): Exception object;
        - 'future' (optional): Future instance;
        - 'task' (optional): Task instance;
        - 'handle' (optional): Handle instance;
        - 'protocol' (optional): Protocol instance;
        - 'transport' (optional): Transport instance;
        - 'socket' (optional): Socket instance;
        - 'source_traceback' (optional): Traceback of the source;
        - 'handle_traceback' (optional): Traceback of the handle;
        - 'asyncgen' (optional): Asynchronous generator that caused
                                 the exception.

        New keys maybe introduced in the future.

        Note: do not overload this method in an event loop subclass.
        For custom exception handling, use the
        `set_exception_handler()` method.
        """
        if self._exception_handler is None:
            try:
                self.default_exception_handler(context)
            except (SystemExit, KeyboardInterrupt):
                raise
            except BaseException:
                # Second protection layer for unexpected errors
                # in the default implementation, as well as for subclassed
                # event loops with overloaded "default_exception_handler".
                logger.error("Exception in default exception handler", exc_info=True)
        else:
            try:
                ctx = None
                thing = context.get("task")
                if thing is None:
                    # Even though Futures don't have a context,
                    # Task is a subclass of Future,
                    # and sometimes the 'future' key holds a Task.
                    thing = context.get("future")
                if thing is None:
                    # Handles also have a context.
                    thing = context.get("handle")
                if thing is not None and hasattr(thing, "get_context"):
                    ctx = thing.get_context()
                if ctx is not None and hasattr(ctx, "run"):
                    ctx.run(self._exception_handler, self, context)
                else:
                    self._exception_handler(self, context)
            except (SystemExit, KeyboardInterrupt):
                raise
            except BaseException as exc:
                # Exception in the user set custom exception handler.
                try:
                    # Let's try default handler.
                    self.default_exception_handler(
                        {
                            "message": "Unhandled error in exception handler",
                            "exception": exc,
                            "context": context,
                        }
                    )
                except (SystemExit, KeyboardInterrupt):
                    raise
                except BaseException:
                    # Guard 'default_exception_handler' in case it is
                    # overloaded.
                    logger.error(
                        "Exception in default exception handler "
                        "while handling an unexpected error "
                        "in custom exception handler",
                        exc_info=True,
                    )
