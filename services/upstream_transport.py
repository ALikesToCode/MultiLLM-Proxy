"""Resource-safe helpers for consuming provider HTTP responses."""

from collections.abc import Iterator

import requests

from streaming.sse import SSEEvent, iter_sse_data, iter_sse_events
from services.request_cancellation import CancellationIterator, bind_cancellation
from services.stream_cost_breaker import bind_upstream

def close_retry_response(response: requests.Response) -> None:
    """Release a retryable response without masking the original result."""
    bind_cancellation(response).close()


def iter_stream_content(response: requests.Response, *, pii_context=None) -> Iterator[bytes]:
    """Yield decoded upstream bytes as soon as the socket exposes them."""
    context = bind_cancellation(response)
    bind_upstream(context)
    source = CancellationIterator(lambda: _stream_content(response), context)
    if pii_context is None:
        return source
    from services.pii_stream import RehydratingIterator
    return RehydratingIterator(source, pii_context, event_stream=True)


def _stream_content(response: requests.Response) -> Iterator[bytes]:
    if getattr(response, "_content_consumed", False) and isinstance(
        getattr(response, "_content", None), bytes
    ):
        # The body was already read (an error body classified at dispatch); the socket
        # is drained, so replay the cached bytes.
        yield from response.iter_content(chunk_size=64 * 1024)
        return
    raw_response = getattr(response, "raw", None)
    raw_read1 = getattr(raw_response, "read1", None)
    if callable(raw_read1):
        while True:
            chunk = raw_read1(64 * 1024, decode_content=True)
            if not chunk:
                return
            yield chunk

    yield from response.iter_content(chunk_size=128)


def iter_stream_lines(response: requests.Response) -> Iterator[str]:
    """Own the stream before the first read, including preflight rejection."""
    return CancellationIterator(lambda: _stream_lines(response), bind_cancellation(response))


def _stream_lines(response: requests.Response) -> Iterator[str]:
    """Parse SSE responses incrementally, with a line-based fallback."""
    content_type = response.headers.get("content-type", "").lower()
    if content_type.startswith("text/event-stream") and hasattr(
        response,
        "iter_content",
    ):
        # A failed socket read is an interrupted handoff, not a fresh read path.
        for data_payload in iter_sse_data(_stream_content(response)):
            yield f"data: {data_payload}"
        return

    yield from response.iter_lines(decode_unicode=True)


def iter_stream_sse_events(response: requests.Response) -> Iterator[SSEEvent]:
    """Yield parsed SSE events while owning upstream cancellation and cleanup."""
    return CancellationIterator(
        lambda: _stream_sse_events(response),
        bind_cancellation(response),
    )


def _stream_sse_events(response: requests.Response) -> Iterator[SSEEvent]:
    """Parse SSE frames preserving event names and comments, with line fallback."""
    content_type = response.headers.get("content-type", "").lower()
    if content_type.startswith("text/event-stream") and hasattr(
        response,
        "iter_content",
    ):
        yield from iter_sse_events(_stream_content(response))
        return

    pending_event: str | None = None
    for raw_line in response.iter_lines(decode_unicode=True):
        if isinstance(raw_line, bytes):
            line = raw_line.decode("utf-8")
        else:
            line = str(raw_line)
        if not line:
            if pending_event is not None:
                yield SSEEvent(data="", event=pending_event)
                pending_event = None
            continue
        if line.startswith(":"):
            yield SSEEvent(data="", comments=[line[1:].lstrip()])
            continue
        field_name, separator, field_value = line.partition(":")
        if separator and field_value.startswith(" "):
            field_value = field_value[1:]
        if field_name == "event" and separator:
            if pending_event is not None:
                yield SSEEvent(data="", event=pending_event)
            pending_event = field_value
            continue
        if field_name == "data" and separator:
            yield SSEEvent(data=field_value, event=pending_event)
            pending_event = None
            continue
        if pending_event is not None:
            yield SSEEvent(data="", event=pending_event)
            pending_event = None
        yield SSEEvent(data=line, event="__raw__")
    if pending_event is not None:
        yield SSEEvent(data="", event=pending_event)
