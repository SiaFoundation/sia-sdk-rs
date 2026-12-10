## 0.13.5 (2026-12-10)

### Features

#### Add `Sdk::shared_object_summaries`, which lists the objects attached to one of the account's sharing keys without their slabs

It returns the same `ObjectSummary` as `SharedSdk::object_summaries`, with each object's id, size, decrypted metadata and timestamps, so an owner can show what a key shares without fetching every object's slabs. The WASM and NAPI bindings expose it as `sharedObjectSummaries`, the FFI binding as `shared_object_summaries`, and the C ABI as `sia_sdk_shared_object_summaries`, which is read with the existing `sia_object_summaries_*` functions.

### Fixes

- Return `None` for encoded sizes that overflow a `u64`

#### Bound sector read responses

`bytes::Bytes` no longer implements `SiaDecodable` or `AsyncSiaDecodable`, and `RangeProof` no longer implements `SiaDecodable`. Range proofs are decoded with limits on their proof and data lengths, and a sector read stops reading once the response is larger than the requested range allows.

#### Close host connections when a host opens a stream

Add `sia_mux::dial_refusing_streams`, which treats a stream opened by the other side as a protocol violation and closes the connection. The SDK dials hosts with it, since hosts never open streams to clients.

#### Keep browser uploads moving when some hosts do not answer

In the browser, uploads stalled for minutes when some hosts never answered a WebTransport handshake. Uploads tried new hosts before ones they had measured, and in Chrome each handshake that never completes delays the next. Uploads and downloads on every platform now rank a measured host above an untried one with the same failure rate.

## 0.13.4 (2026-10-28)

### Features

- Added `PreAuthorizedKey` helpers for random key generation, seed import/export, and signing indexer creation requests.

## 0.13.3 (2026-10-27)

### Features

- Host performance metrics and the price cache are now shared across all SDK instances.

### Fixes

- Appending data now efficiently repacks the last slab when it is not full.
- Fixed an Android crash on the first HTTPS request in apps that load React Native.

## 0.13.2 (2026-10-21)

### Features

#### List object events without slabs

Add `Sdk::object_event_summaries` (`objectEventSummaries` in JavaScript), which lists the same object events as `Sdk::object_events` without the objects' slabs, making the response much smaller. Each event has an `ObjectSummary` with the object's id, size, decrypted metadata and timestamps, and paginates with the same cursor. Fetch the full object with `Sdk::object` to download it.

### Fixes

- Stop sending a chunk's trailing frame in a packet of its own

#### Fix connecting to hosts that announce an IPv6 address

An announced address is `host:port` with an IPv6 host bracketed. The siamux client split it on the last colon, which left the brackets attached to the host, and `getaddrinfo` rejects those, so every IPv6 host failed to resolve and no shard could reach it. The address is now resolved whole.

#### Fix a crash reading a slab with a host the SDK does not know

A slab whose sectors include a host missing from the SDK's host list, such as one an indexer stopped listing, crashed the download with "index out of bounds: the len is 29 but the index is 29". Sectors on unknown hosts are dropped before reading, and the array the recovered shards are stored in was sized from the sectors left rather than from the slab's shard count, while each shard is stored at its index in the slab. A read from the host at the slab's last index then wrote past the end. In a browser the panic stops the WebAssembly module, so every stream in the page froze with no error. The array is now sized from the slab's shard count.

#### Take a read's account token once the stream to the host is open

A sector read took its account token before reaching the host. When reaching the host took a long time, as in a browser delaying WebTransport connections after failed handshakes, the token expired on the way and the host rejected the read with "account token expired". The transports now take the token from the token source after the stream to the host is open.

#### Upgrade reqwest and update TLS security dependencies

Upgrade reqwest to 0.13.5, using platform certificate verification on native platforms except Android. Android uses a preconfigured Rustls client with bundled roots to avoid requiring JNI initialization. Browser builds continue using browser TLS.

Update `webpki-roots` to 1.0.10 and `rustls-webpki` to 0.103.16 in the lockfile to address RUSTSEC-2026-0381 and RUSTSEC-2026-0382.

## 0.13.1 (2026-10-10)

### Fixes

- Remove API response type configuration functions and default to CBOR with JSON fallback.

## 0.13.0 (2026-10-09)

### Breaking Changes

- Take a cutoff on `prune_slabs`

#### Return an error from `encoded_size` when data shards is zero

Zero data shards divided by zero in the core SDK. In Node that aborted the process, and in WASM it threw an opaque `unreachable` error. The bindings now return a "data shards cannot be zero" error instead. The UniFFI `encoded_size` now throws, so Swift callers need `try`.

#### Remove `Sdk::slab`

A slab id is `Slab::digest()`, derived from the sector roots rather than stored,
and no binding exposed a way to obtain one. `sdk.slab(id)` therefore took an
argument its callers could not produce. The lookup is gone from the native SDK
and from the uniffi, napi and wasm bindings, along with the `PinnedSlab` each of
them mirrored for it. `sia_storage::PinnedSlab` goes too, since nothing public
returned it once the lookup was gone.

#### Replace fixed RPC deadlines with a per-RPC idle timeout

Sector reads and writes no longer run under a fixed 90 second deadline. Each RPC now fails once its stream has gone 6 seconds without making progress, so a stalled host is dropped quickly while a slow transfer that is still moving data is allowed to finish. `RPCError::Elapsed` is removed, along with the never-constructed `UploadError::Timeout` and `DownloadError::Timeout`; a stalled RPC surfaces as a timed-out I/O error.

### Features

- Add `SharedSdk::object_summaries`, `objectSummaries` in the WASM and NAPI bindings, which lists shared objects without their slabs and returns each one's id, size, decrypted metadata and timestamps.

### Fixes

- All SDK instances now share the same underlying connection pool.
- Apply the object keystream in bulk rather than per 64-byte segment.
- Back off the download inflight limit when sector reads time out, instead of waiting for a goodput window that reads flat on a saturated link.
- Back off the inflight limit on a window with no successes.
- Keep a SiaMux dial running when the RPC that started it is cancelled, for as long as another RPC is waiting on it.
- Fail a download immediately when too few hosts are reachable
- Try every sector of the chunk the reader is waiting on at once instead of racing slow hosts in.
- Refresh the host list when an upload finds too few hosts, rather than leaving uploads failing until the next scheduled refresh.
- Request gzip or zstd compressed responses from the indexer.
- Request the host list 500 hosts at a time, the indexer's maximum, so the current network loads in one request instead of three.
- Serialize concurrent price table fetches to the same host behind a single RPC.

#### Report a whole slab free once one fills

A slab that filled exactly reported 0 bytes free instead of a whole empty slab. A caller using it 
to decide what to add next was told every further object would start a new slab.

#### Sample the download inflight controller per chunk rather than per sector read, and let it climb further before settling.

The controller also backs off when reads time out, since a saturated link reads as flat goodput rather than as a decline. Timeouts count once per host and decay as windows complete, so neither one unreachable peer nor strays spread over a long download narrows the pipeline.

#### Negotiate CBOR responses from the indexer

The SDK prefers CBOR responses from the indexer and decodes them according to their content type, with JSON fallback for older indexers. Set `Builder::with_cbor(false)` or connect with `SharedSdk::connect_with_cbor(url, seed, false)` to request JSON for easier inspection; the FFI, N-API, and WASM bindings expose the same `withCbor` builder method and `connectWithCbor` constructor. Request bodies remain JSON. Malformed CBOR responses return the new `AppApiError::Cbor` variant.

`EncryptionKey` and the encrypted keys and metadata of a `SealedObject` now serialize as byte strings in non-human-readable formats instead of strings or fixed-size tuples.

Null timestamps from the indexer decode as Go's zero time and null lists as empty lists.

## 0.12.0 (2026-09-15)

### Breaking Changes

#### Make UniFFI `upload_packed` synchronous

Creating a packed upload does not perform asynchronous work or start a Tokio
task. Call `upload_packed` directly instead of awaiting it. Operations on the
returned upload, including `add` and `finalize`, remain asynchronous.

```python
-upload = await sdk.upload_packed(options)
+upload = sdk.upload_packed(options)
```

### Features

#### Add host-query support to the bindings

Added optional `HostQuery` parameters to `Sdk.hosts` and `SharedSdk.hosts` in
the N-API and UniFFI bindings.

Native bindings expose location, protocol, country, limit, and offset filters.
WASM now exposes location filtering and continues to enforce QUIC because
browser transports do not support SiaMux. Its generated TypeScript declaration
now correctly marks every `HostQuery` field as optional.

#### Expose the optimal packed-upload size

Added `PackedUpload.optimal_data_size` to the N-API and UniFFI bindings,
matching the core SDK and WASM binding.

## 0.11.0 (2026-09-14)

### Breaking Changes

- Remove contextual fields from several error variants to reduce `Error` enum size.

#### Let a reconnecting user register a new app key

When `reconnecting()` is true, `register` / `connect_pre_authorized` no longer fail just because the recovery phrase derives a different app key; a new application key will be registered instead.

To let applications detect whether a recovery phrase matches an already-registered app key, this adds `matches_existing_app_key` (JS: `matchesExistingAppKey`).

This removes the `BuilderError::WrongRecoveryPhrase` variant.

#### Renamed the share URL methods on `Sdk`.

`Sdk::share_object` and `Sdk::shared_object` are now `Sdk::object_share_url` and `Sdk::object_from_share_url`. The bindings change to match, so `shareObject` and `sharedObject` become `objectShareUrl` and `objectFromShareUrl`.

### Features

- Added sharing keys support to the ffi and napi bindings.
- Added `Download::write_to_path` for writing a download directly to a file.

#### Added `connect_pre_authorized` for connecting with a pre-authorized key.

Applications can now bypass the interactive approval flow by connecting with a pre-authorized key that the indexer operator provisions out of band. `Builder::connect_pre_authorized(pre_authorized_key, mnemonic)` performs the connect, approval, and registration steps in one call and returns a ready SDK. The method is also exposed through the ffi, napi, and wasm bindings.

#### Added `reconnecting` to the connection approval flow.

After approval, `reconnecting()` reports whether the connect key already has an account for the application. When reconnecting, `register` and `connect_pre_authorized` fail with `WrongRecoveryPhrase` if the recovery phrase does not match the existing account.

### Fixes

- Added the HTTP status code to `AppApiError::Api` and removed the `Unauthorized` and `NotFound` variants
- Increased default API timeout for slow indexers.
- Retry failed shards up to three times before failing the download.
- Added a method for truncating objects.

#### Fixed a crash when a logger is set again from a rebuilt foreign runtime.

Setting a logger replaces the stored handle, and releasing the old one calls back into the runtime that created it. A host that tears its runtime down and sets a logger again from the new one, as a React Native dev server reload does, left that release reading freed memory and taking the process down. The previous handle is now kept instead.

## 0.10.0 (2026-08-07)

### Breaking Changes

- Add a version field to slabs.
- Added `PackedUploadoptions` for packed uploads.

### Features

- Encrypt object data per slab so each slab can be re-encrypted independently without reusing the object's data key.
- Switch sector root and range proof verifier to optimized SIMD backends.

#### Added path-based uploads behind the `fs` feature.

`Sdk::upload_path` and `PackedUpload::add_path` open a file and read it to EOF, so callers uploading from disk no longer stream every chunk across the language boundary. The feature is unavailable on wasm32; the FFI and Node bindings enable it and expose `uploadPath`/`addPath`.

#### Added `start_offset` to `UploadOptions`.

This allows objects to be rewritten without reuploading the entire object. The original object is not replaced, so both versions can be pinned simultaneously.

#### Uploads will no longer block indefinitely until completion.

Removed the progressive upload timeout and hosts are now retried a maximum of 3 times before giving up. The default 
timeout is now 1.5m per shard per attempt. This should give enough time on slow connections. Racing and prioritization
will still prioritize faster hosts after warming up.

Users can still manually timeout

### Fixes

#### Reject malformed share-link encryption keys.

The error for a bad share-link key now states it must be base64url-encoded rather than hex (the fragment was already decoded as base64url), and a fragment that does not decode to exactly 32 bytes is rejected instead of being silently zero-padded into a bogus key.

## 0.9.0 (2026-06-23)

### Breaking Changes

- Changed DownloadOptions::max_inflight from u8 to u32.

#### Added adaptive transfer concurrency

Uploads and downloads no longer take a fixed `max_inflight` concurrency limit — concurrency now adapts to network conditions automatically. Memory use is bounded directly instead, by two new options: `UploadOptions::max_buffered_slabs` and `DownloadOptions::max_buffered_chunks`, each defaulting to roughly 10% of system memory when unset. The `max_inflight` field is removed from the upload, download, and language-binding option types.

### Features

- Changed download chunking to ramp up to reduce round trips on large downloads.
- Overprovision shard downloads to reduce tail latency from slow hosts

### Fixes

- Removed rayon dependency due to panics at high concurrency

#### Made racing adaptive so that racers will not steal slots from higher priority work

For uploads, racing will only start when every shard has an attempt in flight. For downloads, racing will only start when the chunk is near the read head. The race timeout is derived from the p95 of recently completed RPCs instead of a fixed interval so only hosts well outside the normal latency spread get raced.

## 0.8.1 (2026-05-18)

### Fixes

- Bump sia_core_derive.

## 0.8.0 (2026-04-27)

### Breaking Changes

#### Rename `AppMeta` to `AppMetadata`

The uniffi struct accepted by `Builder::new` is now named `AppMetadata`, matching the Rust SDK and the WASM binding.

#### Rename `slab_size` to `optimal_data_size` where it refers to the data-only portion

Methods and fields that previously returned or stored `data_shards * SECTOR_SIZE` (the packing period for `PackedUpload`) are now named `optimal_data_size` to distinguish them from the true encoded slab size (`total_shards * SECTOR_SIZE`, which remains `slab_size`). Affects `PackedUpload::slab_size()` (Rust, FFI, NAPI) and the `slabSize` JS getter (now `optimalDataSize`).

`UploadOptions::slab_size()`, `UploadOptions::optimal_data_size()`, `PackedUpload::optimal_data_size()`, and `PackedUpload::slabs()` now return `usize` instead of `u64`.

#### Simplify `PackedUpload` binding internals

Replaced the per-upload mpsc actor with a mutex and a cancellation token. Errors from `add` and `finalize` now propagate directly instead of through a oneshot that could swallow them, and no background task is kept per upload.

`cancel` is now sync (`fn cancel(&self)`) on the FFI and NAPI bindings, dropping the `async` and `Result` return — flipping a token and aborting in-flight tasks is fast and cannot fail. WASM was already sync.

### Features

- `upload_packed` now returns a `Result` and will error if invalid options are passed to it.

#### `PackedUpload` stays usable after a reader error

If the reader passed to `add` errored mid-stream, bytes it had already buffered were silently attributed to the next object, corrupting it. Partial reads now become dead padding in the slab and subsequent objects stay aligned.

### Fixes

- Rename download close function

## 0.7.0 (2026-04-18)

### Breaking Changes

- Replaced upload/download progress channels with more detailed callbacks.

#### Download returns an AsyncRead

`SDK::download` now returns a `Download` handle implementing `AsyncRead`
instead of taking a writer. Callers pull data with `tokio::io::copy` or any
other `AsyncRead` consumer.

The `sia_storage_ffi` `SDK::download` now returns a `Download` object with
`read()` and `close()` methods instead of taking a foreign `Writer`. The
`Writer` foreign trait has been removed.

### Fixes

- Removed hardcoded 1s timeout for RPC settings when writing and reading sectors

## 0.6.1 (2026-04-06)

### Features

- Remove redundant FFI chunked download loop and delegate to the SDK directly.

## 0.6.0 (2026-04-06)

### Breaking Changes

#### Resumable uploads

`SDK::upload` now takes an `Object` parameter and appends uploaded slabs to it. This enables resumable uploads by passing the same object back to `upload` with a new reader.

For new uploads, pass `Object::default()` (Rust) or `PinnedObject::new()` (FFI). This is a breaking change to the upload API signature.

## 0.5.1 (2026-04-05)

### Features

- Download objects in chunks to improve streaming.

#### Replace PrivateKey with AppKey in public API

Replaced all uses of `PrivateKey` in the public API with `AppKey`. `PrivateKey` is no longer re-exported.

Added `UploadOptions::validate` to check erasure coding parameters for sufficient durability.

Made internal `app_client::Client` methods `pub(crate)` and moved data types (`App`, `Account`, `GeoLocation`, `HostQuery`, `ObjectsCursor`) to `lib.rs`.

Added doc strings to all public items.

### Fixes

- Simplified FFI reader and writer by polling the future instead of passing through channels and a background task.
- Update account types

## 0.5.0 (2026-03-23)

### Breaking Changes

- Renamed crate to `sia_storage_ffi`

## 0.4.0 (2026-03-18)

### Breaking Changes

- Added ephemeral key to authorization flow

### Features

- Added `ready` field to account.

## 0.3.1 (2026-03-16)

### Features

- Introduce mux crate and frame module
- Return `sia://` links from the indexd SDK.

### Fixes

- use AsyncRead/AsyncWrite traits instead of Ext variants in trait bounds
- Added cancel function to cancel inflight packed uploads.
- Fix slab length in packed object
- Improved parallelism of packed uploads.
- Progress callback will now be called as expected for packed uploads.

#### Check if we have enough hosts prior to encoding in upload_slabs

##261 by @Alrighttt

Fixes https://github.com/SiaFoundation/sia-sdk-rs/issues/251

- Added an `available_for_upload` method that returns the amount of known hosts marked `good_for_upload`.
- Added a check in `upload_slabs` that verifies we have enough good hosts prior to encoding any data. 
- Adds a variant to `QueueError` for `upload_slabs`'s new failure case. This enables testing for this new case specifically.

#### Go SDK test parity

##266 by @Alrighttt

This pull requests adds some missing test cases that exist within the Go SDK. Closes https://github.com/SiaFoundation/sia-sdk-rs/issues/220

The remaining tests that have not been ported require changes to the `SDK` struct to allow mocking the `api_client`. I will work on a solution for this.

## 0.3.0 (2026-01-28)

### Breaking Changes

- Implemented new `indexd` authentication.
- Merge SlabSlice and Slab types.
- Reduced size of shared object URLs by using base64 URL encoding for the encryption key.
- Reduced size of signed urls by shortening query parameter names and using base64 URL encoding instead of hex.
- Renamed `key` to `id` in object event and cursor.

### Features

- Add optional host filters (offset/limit/service-account/protocol/country) plus distance sort
- Fixed an issue with downloaded data not always being flushed to the passed in writer.
- Implement upload packing
- Track RPC failure rate when selecting hosts rather than raw RPCs.
- Unified the SDK logic where possible.

### Fixes

- Added missing updated_at field.
- Fix decoding failing when encrypted metadata is null or missing
- Fixed an issue with uploads stalling after resuming on some platforms.
- Fixed progress callback not being called immediately leading to incorrect reporting.
- Fixed signing when URLs have port number.
- Improved upload performance by 75%.
- Make use of goodForUpload field
- Remove service account fields
- Update object listing endpoints to use events

## 0.2.2 (2025-10-04)

### Features

- Add JSON serialization to ChainState

## 0.2.1 (2025-10-04)

### Features

- Add JSON serialization to ChainState

### Fixes

- Fix path dependency versions.

## 0.2.0 (2025-10-04)

### Breaking Changes

- Publish to cargo

### Features

- Add JSON serialization to ChainState

## 0.1.1 (2025-10-04)

### Features

- Add JSON serialization to ChainState
- Add account API endpoint to app_client and FFI implementation.
- Add object sharing.
- Add pin_slab and unpin_slab to FFI.
- Add progress callback.
- Add slab metadata to SDK
- Add slab pruning
- Remove separate range methods.
- Use randomly generated encryption keys.
- Add method for pinning multiple slabs

### Fixes

- Enable replacing log hook.
- Swap out 'time' dependency for 'chrono'.
- Use PublicKey for account key type.
