# SPDX-License-Identifier: Apache-2.0 OR MulanPSL-2.0
# Copyright 2026 Fantix King

from __future__ import annotations

from asyncio_tests import make_test_cases  # type: ignore[import-untyped]

import compio

SKIP_GROUPS = (
    "subprocess_protocol",
    "sock",
    "sendfile",
    "buffered_proto",
    "start_server",
    "start_tls",
    "ssl",
    "server_context",
    "server_context_ssl",
    "subprocess",
    "locks",
)

# Tests that currently hang until the underlying loop methods exist.
SKIP_TESTS = (
    "events.test_call_soon_threadsafe",
    "events.test_call_soon_threadsafe_handle_block_cancellation",
    "events.test_call_soon_threadsafe_handle_block_check_cancelled",
    "events.test_call_soon_threadsafe_handle_cancel_other_thread",
    "events.test_call_soon_threadsafe_handle_cancel_same_thread",
    "events.test_connect_accepted_socket",
    "events.test_ssl_connect_accepted_socket",
)

# Remove an entry here to TDD it (or let unittest report unexpected success).
EXPECTED_FAILURES = (
    "events.test_add_signal_handler",
    "events.test_bidirectional_pty",
    "events.test_call_soon_threadsafe_same_thread",
    "events.test_connect_accepted_socket_ssl_timeout_for_plain_socket",
    "events.test_create_connection",
    "events.test_create_connection_local_addr",
    "events.test_create_connection_local_addr_in_use",
    "events.test_create_connection_local_addr_nomatch_family",
    "events.test_create_connection_local_addr_skip_different_family",
    "events.test_create_datagram_endpoint",
    "events.test_create_datagram_endpoint_ipv6",
    "events.test_create_datagram_endpoint_sock",
    "events.test_create_server",
    "events.test_create_server_addr_in_use",
    "events.test_create_server_dual_stack",
    "events.test_create_server_multiple_hosts_ipv4",
    "events.test_create_server_multiple_hosts_ipv6",
    "events.test_create_server_reuse_port",
    "events.test_create_server_sock",
    "events.test_create_server_ssl",
    "events.test_create_server_ssl_match_failed",
    "events.test_create_server_ssl_verified",
    "events.test_create_server_ssl_verify_failed",
    "events.test_create_server_trsock",
    "events.test_create_ssl_connection",
    "events.test_create_ssl_unix_connection",
    "events.test_create_unix_connection",
    "events.test_create_unix_server",
    "events.test_create_unix_server_path_socket_error",
    "events.test_create_unix_server_ssl",
    "events.test_create_unix_server_ssl_verified",
    "events.test_create_unix_server_ssl_verify_failed",
    "events.test_datagram_close_during_write_error_calls_connection_lost",
    "events.test_datagram_close_flushes_queued_data",
    "events.test_datagram_recvfrom_connection_reset_recovers",
    "events.test_datagram_send_to_non_listening_address",
    "events.test_datagram_write_error_close_from_callback",
    "events.test_datagram_write_error_reentrant_sendto",
    "events.test_datagram_write_error_resumes_paused_protocol",
    "events.test_prompt_cancellation",
    "events.test_read_pipe",
    "events.test_read_pty_output",
    "events.test_reader_callback",
    "events.test_remove_fds_after_closing",
    "events.test_run_in_executor",
    "events.test_run_in_executor_cancel",
    "events.test_server_close",
    "events.test_signal_handling_args",
    "events.test_signal_handling_while_selecting",
    "events.test_timeout_rounding",
    "events.test_unclosed_pipe_transport",
    "events.test_write_named_fifo_unread_data",
    "events.test_write_pipe",
    "events.test_write_pipe_disconnect_on_close",
    "events.test_write_pty",
    "events.test_writelines_empty_chunk",
    "events.test_writer_callback",
)


globals().update(
    make_test_cases(
        compio.CompioLoop,
        prefix="Compio",
        skip_groups=SKIP_GROUPS,
        skip_tests=SKIP_TESTS,
        expected_failures=EXPECTED_FAILURES,
    )
)
