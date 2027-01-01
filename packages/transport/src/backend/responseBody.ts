const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

// Enforce the limit before crossing the worker boundary, including when
// Content-Length is absent, incorrect, or smaller than the decoded body.
export async function readBoundedBody(response: Response): Promise<ArrayBuffer | null> {
  if (!response.body) return null;
  const reader = response.body.getReader();
  let size = 0;
  // Copy as we go so tiny views cannot retain large backing buffers or an
  // unbounded number of chunk objects. Grow only as the payload arrives.
  let body = new Uint8Array(0);
  try {
    if (Number(response.headers.get('content-length')) > MAX_RESPONSE_BYTES) {
      throw new RangeError('Response exceeds 2 MiB');
    }
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const end = size + value.byteLength;
      if (end > MAX_RESPONSE_BYTES) throw new RangeError('Response exceeds 2 MiB');
      if (body.length < end) {
        const next = new Uint8Array(Math.min(MAX_RESPONSE_BYTES, Math.max(end, body.length * 2)));
        next.set(body);
        body = next;
      }
      body.set(value, size);
      size = end;
    }
  } catch (error) {
    void reader.cancel().catch(() => undefined);
    throw error;
  } finally {
    reader.releaseLock();
  }
  return size === body.length ? body.buffer : body.buffer.slice(0, size);
}
