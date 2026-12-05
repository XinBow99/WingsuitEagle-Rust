// @ts-check
// Browser half of the linejs web encryption (the server half is
// src/server/secure-channel.ts; the two must stay compatible).
//
// Sign-in is an ECDH P-256 exchange whose session key also depends on the
// server token, so the token never crosses the wire and only a server that
// knows it can answer. Afterwards every API call is one sealed POST to
// /api/rpc and every live event arrives sealed: AES-256-GCM, with a purpose
// string as additional data so frames cannot be replayed in another role.
// No DOM access here, so Node can run it too (the tests do).

export const PROTOCOL = "linejs-web/1";
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const ECDH = { name: "ECDH", namedCurve: "P-256" };

export class ChannelError extends Error {
	/** @param {number} status @param {string} message */
	constructor(status, message) {
		super(message);
		this.name = "ChannelError";
		this.status = status;
	}
}

/** Whether this page may use WebCrypto at all (it needs HTTPS or localhost). */
export function encryptionAvailable() {
	return Boolean(globalThis.isSecureContext !== false && globalThis.crypto?.subtle);
}

/** @param {Uint8Array} bytes */
export function toBase64(bytes) {
	let binary = "";
	for (let index = 0; index < bytes.length; index += 0x8000) {
		binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000));
	}
	return btoa(binary);
}

/** @param {string} text */
export function fromBase64(text) {
	const binary = atob(text);
	const bytes = new Uint8Array(binary.length);
	for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
	return bytes;
}

/** @param {...Uint8Array} parts */
function concat(...parts) {
	const out = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
	let offset = 0;
	for (const part of parts) {
		out.set(part, offset);
		offset += part.length;
	}
	return out;
}

/** @param {CryptoKey} key @param {Uint8Array<ArrayBuffer>} plaintext @param {string} aad */
export async function seal(key, plaintext, aad) {
	const iv = crypto.getRandomValues(new Uint8Array(12));
	const sealed = await crypto.subtle.encrypt(
		{ name: "AES-GCM", iv, additionalData: encoder.encode(aad) },
		key,
		plaintext,
	);
	return concat(iv, new Uint8Array(sealed));
}

/** @param {CryptoKey} key @param {Uint8Array<ArrayBuffer>} frame @param {string} aad */
export async function open(key, frame, aad) {
	if (frame.length < 28) throw new ChannelError(0, "Sealed frame is too short.");
	try {
		const plain = await crypto.subtle.decrypt(
			{ name: "AES-GCM", iv: frame.subarray(0, 12), additionalData: encoder.encode(aad) },
			key,
			frame.subarray(12),
		);
		return new Uint8Array(plain);
	} catch {
		throw new ChannelError(0, "Could not decrypt: wrong key or tampered data.");
	}
}

/** `u32 header length || header JSON || body`. @param {unknown} header @param {Uint8Array} [body] */
export function encodeFrame(header, body = new Uint8Array()) {
	const json = encoder.encode(JSON.stringify(header));
	const length = new Uint8Array(4);
	new DataView(length.buffer).setUint32(0, json.length);
	return concat(length, json, body);
}

/** @param {Uint8Array} frame */
export function decodeFrame(frame) {
	if (frame.length < 4) throw new ChannelError(0, "Frame is too short.");
	const length = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(0);
	if (4 + length > frame.length) throw new ChannelError(0, "Frame header is truncated.");
	const header = JSON.parse(decoder.decode(frame.subarray(4, 4 + length)));
	return { header, body: frame.subarray(4 + length) };
}

/**
 * @typedef {(path: string, init: RequestInit) => Promise<Response>} Fetcher
 */

/** @param {Response} response */
async function failure(response) {
	const data = await response.json().catch(() => null);
	return new ChannelError(
		response.status,
		data?.error?.message ?? `Request failed (${response.status})`,
	);
}

/** @param {Fetcher} fetcher @param {string} path @param {unknown} body */
async function postJson(fetcher, path, body) {
	const response = await fetcher(path, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify(body),
		credentials: "same-origin",
	});
	if (!response.ok) throw await failure(response);
	return await response.json();
}

/**
 * Run the handshake and return the session key. The server sets the session
 * cookie on success. Throws when the token is wrong, or when the other side
 * could not prove it knows the token as well.
 * @param {string} token
 * @param {Fetcher} [fetcher]
 * @returns {Promise<CryptoKey>}
 */
export async function handshake(token, fetcher = fetch) {
	const pair = /** @type {CryptoKeyPair} */ (
		await crypto.subtle.generateKey(ECDH, false, ["deriveBits"])
	);
	const clientKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
	const hello = await postJson(fetcher, "/api/session/handshake", {
		clientKey: toBase64(clientKey),
	});
	const serverKey = fromBase64(String(hello.serverKey));
	const handshakeId = String(hello.handshakeId);
	const serverPublic = await crypto.subtle.importKey("raw", serverKey, ECDH, false, []);
	const shared = await crypto.subtle.deriveBits(
		{ name: "ECDH", public: serverPublic },
		pair.privateKey,
		256,
	);
	const salt = await crypto.subtle.digest("SHA-256", encoder.encode(`${PROTOCOL} token:${token}`));
	const material = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
	const key = await crypto.subtle.deriveKey(
		{
			name: "HKDF",
			hash: "SHA-256",
			salt,
			info: concat(encoder.encode(`${PROTOCOL} session`), clientKey, serverKey),
		},
		material,
		{ name: "AES-GCM", length: 256 },
		// Not extractable: script can use the key but never read it out.
		false,
		["encrypt", "decrypt"],
	);
	const proof = await seal(
		key,
		encoder.encode("client"),
		`${PROTOCOL} confirm-client ${handshakeId}`,
	);
	const confirmed = await postJson(fetcher, "/api/session/confirm", {
		handshakeId,
		proof: toBase64(proof),
	});
	try {
		await open(
			key,
			fromBase64(String(confirmed.proof)),
			`${PROTOCOL} confirm-server ${handshakeId}`,
		);
	} catch {
		throw new ChannelError(0, "The server could not prove it knows the token.");
	}
	return key;
}

/**
 * @typedef {{ status: number, headers: Record<string, string>, body: Uint8Array }} SecureResponse
 */

/** Encrypted API calls and events for one signed-in page. */
export class SecureChannel {
	#key;
	#fetch;
	#lastSeq = 0;
	#lastEvent = 0;

	/** @param {CryptoKey} key @param {Fetcher} [fetcher] */
	constructor(key, fetcher = fetch) {
		this.#key = key;
		// Called as a plain function: window.fetch refuses any other `this`.
		this.#fetch = (/** @type {string} */ path, /** @type {RequestInit} */ init) =>
			fetcher(path, init);
	}

	/** Microseconds since the epoch, strictly increasing. */
	#nextSeq() {
		const now = Math.floor((performance.timeOrigin + performance.now()) * 1000);
		this.#lastSeq = Math.max(this.#lastSeq + 1, now);
		return this.#lastSeq;
	}

	/**
	 * @param {string} method
	 * @param {string} path
	 * @param {{ headers?: Record<string, string>, body?: Uint8Array }} [options]
	 * @returns {Promise<SecureResponse>}
	 */
	async request(method, path, options = {}) {
		const seq = this.#nextSeq();
		const frame = encodeFrame({ seq, method, path, headers: options.headers ?? {} }, options.body);
		const response = await this.#fetch("/api/rpc", {
			method: "POST",
			headers: { "Content-Type": "application/octet-stream" },
			body: /** @type {BodyInit} */ (await seal(this.#key, frame, `${PROTOCOL} req`)),
			credentials: "same-origin",
		});
		if (!response.ok) throw await failure(response);
		const plain = await open(
			this.#key,
			new Uint8Array(await response.arrayBuffer()),
			`${PROTOCOL} res ${seq}`,
		);
		const { header, body } = decodeFrame(plain);
		if (header.seq !== seq) throw new ChannelError(0, "Response does not match the request.");
		return { status: Number(header.status), headers: header.headers ?? {}, body };
	}

	/** Call when a new event stream opens: its counter starts again. */
	resetEvents() {
		this.#lastEvent = 0;
	}

	/**
	 * Decrypt one `secure` event. Events that repeat or go backwards are refused.
	 * @param {string} data base64 from the event stream
	 * @returns {Promise<{ type: string, data: any }>}
	 */
	async openEvent(data) {
		const plain = await open(this.#key, fromBase64(data), `${PROTOCOL} evt`);
		const event = JSON.parse(decoder.decode(plain));
		if (!Number.isSafeInteger(event.n) || event.n <= this.#lastEvent) {
			throw new ChannelError(0, "Replayed event.");
		}
		this.#lastEvent = event.n;
		return { type: String(event.type), data: event.data };
	}
}
