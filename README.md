# linejs-rust

An unofficial LINE client library for Rust, ported from
[linejs](https://github.com/evex-dev/linejs) (`@evex-dev/linejs`).

> [!WARNING]
> This talks to LINE's private API the way the official apps do. Using it
> may break LINE's terms of service and can get an account restricted. Use
> an account you can afford to lose.

## Crates

| Crate | What it is |
| --- | --- |
| [`linejs`](crates/linejs) | The client: login, requests, LEGY encryption, TalkService, polling |
| [`linejs-types`](crates/linejs-types) | 2520 structs and 323 enums generated from linejs's Thrift schema |
| [`linejs-thrift`](crates/linejs-thrift) | Dynamic Thrift values, binary and compact protocols |
| `linejs-codegen` | Generates `linejs-types` from `schema/linejs-thrift.json` (not published) |
| [`linejs-serve`](crates/linejs-serve) | Web client: a Rust backend for the linejs web frontend (not published) |

## Example

```rust
use linejs::types::OpType;
use linejs::{Client, Device, EncryptedFileStorage};

#[tokio::main]
async fn main() -> linejs::Result<()> {
    // The session (tokens, E2EE keys) is kept encrypted with a passphrase.
    let passphrase = std::env::var("LINEJS_PROFILE_PASSPHRASE").unwrap();
    let (storage, _) = EncryptedFileStorage::open("storage.json", &passphrase)?;
    let client = Client::builder(Device::DesktopWin).storage(storage).build()?;
    let me = client.login_with_token(&std::env::var("LINE_AUTH_TOKEN").unwrap()).await?;
    println!("logged in as {:?}", me.display_name);

    let mut poller = client.poller();
    loop {
        let op = poller.next().await?;
        if op.r#type != Some(OpType::RECEIVE_MESSAGE) {
            continue;
        }
        if let Some(msg) = op.message {
            if msg.text.as_deref() == Some("ping") {
                client.talk().reply_text(&msg, "pong").await?;
            }
        }
    }
}
```

Runnable examples:

```sh
cargo run -p linejs --example qr_login        # log in, session saved (encrypted) to storage.json
cargo run -p linejs --example echo_bot        # reuses storage.json; saves media to downloads/
cargo run -p linejs --example chat            # list friends and groups, chat with one
cargo run -p linejs --example send_file -- <mid> <path>
LINE_AUTH_TOKEN=... cargo run -p linejs --example profile
```

### Session file

The session holds the auth and refresh tokens and the E2EE private keys:
whoever reads it can read and send your messages. `EncryptedFileStorage`
keeps it encrypted with a passphrase:

- scrypt (N = 2^17, a random 16-byte salt) turns the passphrase into a
  key that wraps a random data key; AES-256-GCM seals the JSON with it,
  with a fresh IV on every save. The format is WingsuitEagle's
  `linejs-profile+enc`.
- `open` creates a missing file, and encrypts a plain one (from
  `FileStorage` or an older version) in place. `change_passphrase` wraps
  the same data key again.
- The examples take the passphrase from
  `LINEJS_PROFILE_PASSPHRASE` or ask for it.

A plain file that was synced or backed up before it was encrypted (for
example in a OneDrive folder) may still sit in that service's version
history: delete those versions, or log in again for a new token.

### QR code login

```rust
use linejs::QrLoginEvent;

let profile = client
    .login_with_qr(|event| match event {
        QrLoginEvent::QrCode(url) => println!("scan with the LINE app: {url}"),
        QrLoginEvent::PinCode(pin) => println!("enter on your phone: {pin}"),
    })
    .await?;
```

This follows linejs's `requestSQR2` (v3, the default for devices that
support it) or `requestSQR` (`QrLoginOptions { v3: Some(false), .. }`):

- The v3 flow stores a refresh token, so the session renews itself.
- The certificate it stores (`qrCert`) skips the PIN on later logins.
- The account's E2EE keys that the phone hands over are decrypted and
  stored as `e2eeKeys:<keyId>` in linejs's format, then checked against
  the server.

Unlike linejs, it does not register a new E2EE key on its own when the
phone sends none, since that changes the account's current key on the
server. Call `client.e2ee().register_key_pair()` to do it.

### E2EE (Letter Sealing)

Sending needs nothing extra. By default `send_message` sends in the
clear and, when the chat answers with an `E2EE_*` error, sends again
encrypted, as linejs does. `SendMessage::e2ee(true)` always encrypts, and
`reply_text` encrypts a reply to an encrypted message. Incoming messages
are decrypted explicitly:

```rust
let Some(mut msg) = op.message else { continue };
client.e2ee().decrypt_message(&mut msg).await?; // no-op for plain messages
println!("{}", msg.text.unwrap_or_default());
```

This covers text and location messages in 1:1 chats, groups and rooms:

- Keys are kept under linejs's storage names (`e2eeKeys:*`,
  `e2eePublicKeys:*`, `e2eeGroupKeys:*`).
- Each group key generation is fetched by id, and a group with no key yet
  gets one registered.
- Group keys that linejs created unclamped before #301 still decrypt.

The account's own keys come from QR login, so a session started from a
bare auth token cannot encrypt unless its storage already holds them.

### E2EE media

Images, GIFs, videos, audio and files go through OBS, LINE's media
server, as in linejs's `uploadMediaByE2EE` and `downloadMediaByE2EE`:

```rust
use linejs::{MediaKind, UploadMedia};

let upload = UploadMedia::new(to, MediaKind::Image, std::fs::read("cat.jpg")?).file_name("cat.jpg");
client.obs().send_media(upload).await?;

// An incoming image, video, audio or file message:
if let Some(file) = client.obs().download_media(&msg).await? {
    std::fs::write(&file.file_name, &file.data)?;
}
```

- The media is encrypted with a fresh key material: HKDF-SHA256, then
  AES-256-CTR and an HMAC-SHA256 tag. The key material travels in the
  E2EE message.
- Videos carry the tag over 128 KiB chunks, plus the `__ud-hash` object
  that LINE players check while streaming.
- Images upload a preview: the given one, or the image itself.

The file name in a downloaded message comes from the sender: strip any
directories before using it as a path.

### Web client

`linejs-serve` puts the web frontend of the linejs CLI (`line serve`, from
the WingsuitEagle fork) on a Rust backend. It answers the same API, so the
page is used unchanged; it is built into the binary.

```sh
cargo run -p linejs --example qr_login     # once: saves storage.json
cargo run -p linejs-serve                  # prints http://127.0.0.1:8787/#token=...
```

- Chat list, history, text and file messages (E2EE where the chat needs
  it), replies, reactions, unsending, read receipts, stickers, and live
  messages over Server-Sent Events.
- The page encrypts every API call, picture and event itself (ECDH P-256
  bound to the token, then AES-256-GCM), byte for byte as WingsuitEagle's
  `secure-channel.ts`; the token never crosses the wire.
- `linejs-serve encrypt` seals `storage.json` with a passphrase (scrypt,
  AES-256-GCM, WingsuitEagle's `linejs-profile+enc` format). The server
  then starts locked and every browser sign-in sends the passphrase
  through the encrypted channel (`--unlock startup` asks once at start
  instead). `linejs-serve decrypt` undoes it.
- It listens on 127.0.0.1 and speaks plain HTTP; browsers allow the page's
  encryption only on localhost or HTTPS.

Not there yet: OpenChat (Square), the MCP endpoint, HTTPS, message edits.

### Token login

`login_with_token` accepts what linejs's `authToken` option does: a bare
token, the v3 access and refresh JWTs on two lines, or JSON with
`accessToken`/`refreshToken`/`expire`. With a refresh token stored, a
`MUST_REFRESH_V3_TOKEN` error refreshes the token and retries the call.
Register `on_auth_token_update` to persist rotated tokens.

### Calling any method

The typed `Talk` methods cover the common calls. Every other method in the
schema is reachable through `Client::call` with the generated `*_args`
struct:

```rust
use linejs::thrift::Protocol;
use linejs::types::{getAllContactIds_args, Pb1_V7};

let args = getAllContactIds_args { sync_reason: Some(Pb1_V7::INTERNAL) };
let mids: Vec<String> = client.call("/S4", Protocol::Compact, "getAllContactIds", &args).await?;
```

Endpoint paths and protocols per service are listed in linejs's
`scripts/services/endpoints.json`.

## Status

Ported from linejs:

- Thrift binary (protocol 3) and compact (protocol 4), byte-for-byte equal
  to linejs's `writeThrift` and `LINEStruct` output (tested against fixtures
  it produced).
- The full type schema, with linejs field names under serde, enums
  serialized by name, and unknown enum values kept.
- Request layer: linejs headers, `x-line-next-access` rotation, exception
  mapping (`TalkException`, `SquareException`, `ChannelException`,
  `LiffException`), v3 token refresh and retry.
- LEGY encrypted gateway (AES-128-CBC, RSA-OAEP key exchange, xxhash32 MAC)
  with linejs's `auto` rule. In `auto` mode, a 404 from the gateway
  switches the client to the plain endpoint, as in the WingsuitEagle fork.
- QR code login, v1 and v3 (`ForSecure`), with PIN, certificate reuse
  and E2EE key handover.
- Auth token formats: JWT, primary tokens, auth keys.
- TalkService: `get_profile`, `sync`, `send_message`, `reply_text`,
  `unsend_message`, `send_chat_checked`, `react`, `get_recent_messages`,
  `get_contact`, `get_contacts_v2`, `get_all_contact_ids`, `get_chats`,
  `get_all_chat_mids`.
- `sync` polling (`TalkPoller`, also as a `Stream`).
- Friend and chat lists (`fetch_friends`, `fetch_joined_chats`), with
  linejs's batching and fallbacks.
- E2EE text and location messages, v2 (AES-256-GCM) and v1 to decrypt,
  with group key fetch, registration and rotation.
- E2EE media upload and download (images, GIFs, videos, audio, files),
  and plain media download (`Obs::fetch_media` handles both).
  The E2EE crypto is tested against fixtures made from linejs's formulas.
- `MemoryStorage`, `FileStorage` in linejs's file format, and
  `EncryptedFileStorage` (passphrase, scrypt and AES-256-GCM).

Not ported yet: plain (non-E2EE) media upload, sending stickers, email
login, Square, LEGY push, Timeline, LIFF and calls.

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --all
```

The types are generated from linejs's runtime schema
(`packages/types/thrift.ts`). To update them from a linejs checkout:

```sh
node scripts/dump-schema.mjs ../linejs/packages/types/thrift.ts > schema/linejs-thrift.json
cargo run -p linejs-codegen
```

A test fails if `generated.rs` no longer matches the schema.

## License

MIT. Based on linejs by Evex Developers; see [LICENSE](LICENSE).
