# WingsuitEagle-Rust

Clients for LINE written in Rust, on the
[linerust](https://github.com/XinBow99/linerust) library (a Rust port of
[linejs](https://github.com/evex-dev/linejs)).

> [!WARNING]
> This talks to LINE's private API the way the official apps do. Using it
> may break LINE's terms of service and can get an account restricted. Use
> an account you can afford to lose.

## Crates

| Crate | What it is |
| --- | --- |
| [`linejs-serve`](crates/linejs-serve) | Web client: a Rust backend for the linejs web frontend |
| [`linejs-desktop`](crates/linejs-desktop) | Desktop client (Tauri): its own page, notifications, tray |
| [`linejs-chat`](crates/linejs-chat) | The chat model the clients share: chat list, message logs, sending, live messages |

The library comes from linerust as a git dependency (see `Cargo.toml`);
`Cargo.lock` pins its commit. `cargo update -p linerust` moves to its latest
`main`.

## Desktop client

`linejs-desktop` is a Tauri app with its own page (`crates/linejs-desktop/ui`,
plain HTML, CSS and JavaScript, no build step). The LINE session stays in
Rust; the page reaches it through Tauri commands and events, never over the
network.

```sh
cargo run -p linejs-desktop
```

- Unlock with the session file's passphrase (or set one on first start),
  then log in by QR code inside the app if there is no session yet.
- Chats split into friends and groups, search, history, text, replies,
  reactions, unsending, files (picked, dropped on the window, or pasted
  with Ctrl+V, such as a screenshot), pictures, videos, stickers, profile
  photos, and read receipts ("已讀", or "已讀 N" in groups).
- Desktop notifications for new messages; closing the window keeps the
  app in the tray.
- The session file is `storage.json` in the app's data folder
  (`%APPDATA%io.github.xinbow99.wingsuiteagle` on Windows). The unlock
  screen can switch to another file, such as the one `linejs-serve login`
  saved; `LINEJS_STORAGE` overrides both. Do not run the web and desktop
  clients on one file at the same time.

On Linux, Tauri needs WebKitGTK and its development packages; see Tauri's
prerequisites.

## Web client

`linejs-serve` puts the web frontend of the linejs CLI (`line serve`, from
the WingsuitEagle fork) on a Rust backend. It answers the same API, so the
page is used unchanged; it is built into the binary.

```sh
cargo run -p linejs-serve -- login     # once: QR code login, saves storage.json
cargo run -p linejs-serve              # prints http://127.0.0.1:8787/#token=...
```

- Chat list, history, text and file messages (E2EE where the chat needs
  it), replies, reactions, unsending, read receipts, stickers, and live
  messages over Server-Sent Events.
- The page encrypts every API call, picture and event itself (ECDH P-256
  bound to the token, then AES-256-GCM), byte for byte as WingsuitEagle's
  `secure-channel.ts`; the token never crosses the wire.
- `login` logs in as DESKTOPMAC by default (`--device` picks another).
  LINE keeps one session per device type, so logging in as a type you use
  elsewhere logs that one out.

### Session file

`storage.json` holds the auth and refresh tokens and the E2EE private
keys, encrypted with a passphrase (linerust's `EncryptedFileStorage`:
scrypt with a random salt, then AES-256-GCM).

- The server starts locked and every browser sign-in sends the passphrase
  through the encrypted channel. `--unlock startup` asks once at start
  instead, from `LINEJS_PROFILE_PASSPHRASE` or a prompt.
- A plain session file from an older version is encrypted on first start.
  `linejs-serve change-passphrase` changes the passphrase.
- A plain file that was synced or backed up before it was encrypted (for
  example in a OneDrive folder) may still sit in that service's version
  history: delete those versions, or log in again for a new token.

The server listens on 127.0.0.1 and speaks plain HTTP; browsers allow the
page's encryption only on localhost or HTTPS.

Not there yet: OpenChat (Square), the MCP endpoint, HTTPS, message edits.

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --all
```

To work on the library alongside, clone linerust next to this repository
and point Cargo at it in `.cargo/config.toml` (not committed):

```toml
[patch."https://github.com/XinBow99/linerust"]
linerust = { path = "../linerust/crates/linerust" }
```

## Credits

- [linejs](https://github.com/evex-dev/linejs) by Evex Developers: linerust
  is a Rust port of it.
- [WingsuitEagle](https://github.com/XinBow99/WingsuitEagle), a fork of
  linejs: the web frontend in `crates/linejs-serve/web` is its `line serve`
  page, and the secure channel and session format follow it.

## License

MIT, as linejs. See [LICENSE](LICENSE).
