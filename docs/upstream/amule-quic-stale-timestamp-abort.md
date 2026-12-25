# Draft report for aMule-org: amuled aborts on an ngtcp2 assertion while uploading over QUIC

A draft of an issue for https://github.com/amule-org/amule, not yet filed. It is kept here for whoever files it.

---

**Title:** amuled aborts with `conn->log.last_ts <= ts` (ngtcp2 `conn_update_timestamp`) after a NAT callback over QUIC

**What happens**

During an upload over a NAT-T QUIC stream, amuled aborts. Its stdout shows:

```
Assertion failed: conn->log.last_ts <= ts (/tmp/ngtcp2/lib/ngtcp2_conn.c: conn_update_timestamp: 88)
```

Nothing more reaches the log file. The downloader sees the transfer stop, and both QUIC connections time out about a minute later.

The static build carries ngtcp2's assertions: the message is in the shipped binary. So this abort is what users of that build get.

**How it was seen**

aMule-org `afa6a5ca` (static build) was run against Remule through a Lugdunum NAT callback (both LowID; a fake server relays `0xA6` as `0x37`). Remule downloaded and aMule uploaded. Both preferred QUIC. Both sides dial in a callback, so there are two QUIC connections, and aMule keeps one.

- **Rate:** 3 of 12 runs, on Fedora 45 (Celeron N5095).
- **Timing:** aMule's last log line came 0.32 to 0.47 s after its `OP_ACCEPTUPLOADREQ`, with some MB already sent, and the abort followed.
- **CI:** one run in GitHub Actions (ubuntu-latest) stopped the same way: aMule's log went silent mid-transfer.

**Likely cause**

ngtcp2 requires the timestamps given to one connection never to go back.

Most calls into the engine read the clock at the call:
- datagrams and ticks pass `::GetTickCount64()`;
- `CQuicSocketTransport::Flush()` reads its clock just before `WriteStream()`.

Two calls instead pass `CQuicNgtcp2Connection::m_lastNowMs`, the time of the connection's last datagram or tick (`src/QuicNgtcp2Adapter.cpp` on master `b66cc250`):
- line 551: `m_engine->EndConnection(m_handle, *m_sink, m_address, m_port, m_lastNowMs);`
- line 695: `TryExchangeEaqn1Proof()`'s `WriteStreamData(..., m_lastNowMs)`.

Suppose `Flush()` wrote on a connection after its last datagram or tick, in a later millisecond, and the connection is then ended with notice to the peer. `EndConnection()` then hands ngtcp2 an older time than the write did. In a NAT callback, aMule ends one of the two connections right after the hello, which matches the timing above.

This is the likely path, not a proven one: the binary is stripped and the core has no symbols.

**Suggested fix**

Read the clock in those two places, as `Flush()` does. Or, for any caller, clamp a connection's timestamp to the last one given to it before calling ngtcp2, which makes the order between callers irrelevant.

**Tested**

- Reproduced only as above.
- Not tried: a patched build. Not tried: other routes, though any path that ends a connection after a fresh write could hit it.
