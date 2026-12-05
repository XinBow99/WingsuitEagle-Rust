// @ts-check
// WingsuitEagle, the linejs web frontend. It only displays what the `line serve` backend returns:
// JSON from /api/* and live updates from the /api/events Server-Sent Events stream.
// Every piece of LINE text is written with textContent; nothing is parsed as HTML.
// When the server asks for it (the default), every API call, picture and event
// travels through the encrypted channel in secure.js instead of plain JSON.

import { hasMarkup, parseMarkdown, renderMarkdown } from "./markdown.js";
import { ChannelError, encryptionAvailable, handshake, SecureChannel } from "./secure.js";

/**
 * @typedef {{ mid: string, name: string, kind: "user" | "group" | "square", unread: number, lastActivity: number, lastText?: string }} Conversation
 * @typedef {{ ref: number, chatMid: string, id?: string, at: number, senderMid: string, sender: string, body: string, contentType: string, mine: boolean, edited: boolean, media: boolean, sticker?: { id: string, animated: boolean }, replyTo?: { id: string, ref?: number, senderMid?: string, sender?: string, body?: string } }} Message
 */

const REACTION_EMOJI = /** @type {Record<string, string>} */ ({
	NICE: "👍",
	LOVE: "❤️",
	FUN: "😆",
	AMAZING: "😮",
	SAD: "😢",
	OMG: "😱",
});
const APP_NAME = "WingsuitEagle";
const KIND_LABEL = { user: "Friend", group: "Group", square: "OpenChat" };
/** Consecutive posts by one sender within this window share a thread line. */
const JOIN_WINDOW_MS = 10 * 60 * 1000;

const state = {
	/** @type {{ mid?: string, displayName?: string }} */
	me: {},
	/** @type {Map<string, Conversation>} */
	conversations: new Map(),
	/** @type {Map<string, Message[]>} */
	messages: new Map(),
	kind: "all",
	filter: "",
	/** @type {string | null} */
	active: null,
	/** @type {Message | null} */
	replyTo: null,
	/** @type {string[]} */
	reactions: [],
	square: false,
	/** @type {EventSource | null} */
	events: null,
	disconnected: false,
	/** @type {"app" | "none"} What the server asked for in /api/config. */
	encryption: "none",
	/**
	 * "browser": the server's profile is locked and every sign-in must send its
	 * passphrase. The session key is then never stored, so each visit asks again.
	 * @type {"browser" | "none"}
	 */
	unlock: "none",
	/** @type {SecureChannel | null} */
	channel: null,
};

/** @param {string} id */
function $(id) {
	const element = document.getElementById(id);
	if (!element) throw new Error(`#${id} is missing`);
	return element;
}

const ui = {
	signin: $("signin"),
	signinForm: /** @type {HTMLFormElement} */ ($("signin-form")),
	signinToken: /** @type {HTMLInputElement} */ ($("signin-token")),
	signinUnlock: $("signin-unlock"),
	signinPassphrase: /** @type {HTMLInputElement} */ ($("signin-passphrase")),
	signinSubmit: /** @type {HTMLButtonElement} */ ($("signin-submit")),
	signinError: $("signin-error"),
	app: $("app"),
	meAvatar: $("me-avatar"),
	connection: $("connection"),
	signout: $("signout"),
	filter: /** @type {HTMLInputElement} */ ($("filter")),
	kindSquare: $("kind-square"),
	chatList: $("chat-list"),
	chatEmpty: $("chat-empty"),
	thread: $("thread"),
	back: $("back"),
	chatTitle: $("chat-title"),
	chatMeta: $("chat-meta"),
	refresh: $("refresh"),
	scroller: $("scroller"),
	placeholder: $("placeholder"),
	messages: $("messages"),
	composer: /** @type {HTMLFormElement} */ ($("composer")),
	composerAvatar: $("composer-avatar"),
	input: /** @type {HTMLTextAreaElement} */ ($("composer-input")),
	send: /** @type {HTMLButtonElement} */ ($("send")),
	fileInput: /** @type {HTMLInputElement} */ ($("file-input")),
	attachments: $("attachments"),
	replyPreview: $("reply-preview"),
	replyWho: $("reply-who"),
	replyText: $("reply-text"),
	replyCancel: $("reply-cancel"),
	dropHint: $("drop-hint"),
	picker: $("reaction-picker"),
	pickerButtons: $("reaction-buttons"),
	confirm: /** @type {HTMLDialogElement} */ ($("confirm")),
	confirmText: $("confirm-text"),
	viewer: /** @type {HTMLDialogElement} */ ($("viewer")),
	settingsOpen: $("settings-open"),
	settings: /** @type {HTMLDialogElement} */ ($("settings")),
	settingsClose: $("settings-close"),
	mcpStatus: $("mcp-status"),
	mcpList: $("mcp-list"),
	mcpCreated: $("mcp-created"),
	mcpSnippets: $("mcp-snippets"),
	mcpDone: $("mcp-done"),
	mcpForm: /** @type {HTMLFormElement} */ ($("mcp-form")),
	mcpName: /** @type {HTMLInputElement} */ ($("mcp-name")),
	mcpPicker: $("mcp-picker"),
	mcpChatFilter: /** @type {HTMLInputElement} */ ($("mcp-chat-filter")),
	mcpPicked: $("mcp-picked"),
	mcpChatOptions: $("mcp-chat-options"),
	mcpError: $("mcp-error"),
	mcpCreate: /** @type {HTMLButtonElement} */ ($("mcp-create")),
	viewerStage: $("viewer-stage"),
	viewerCount: $("viewer-count"),
	viewerClose: $("viewer-close"),
	viewerDownload: $("viewer-download"),
	viewerPrev: $("viewer-prev"),
	viewerNext: $("viewer-next"),
	toasts: $("toasts"),
	announcer: $("announcer"),
};

// ------------------------------------------------------------------ helpers

class ApiError extends Error {
	/** @param {number} status @param {string} message */
	constructor(status, message) {
		super(message);
		this.status = status;
	}
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * @typedef {{ method?: string, json?: unknown, body?: Blob, headers?: Record<string, string> }} ApiOptions
 * @typedef {{ status: number, header: (name: string) => string | undefined, bytes: Uint8Array }} ApiResponse
 */

/**
 * One API call, through the encrypted channel when there is one, as plain
 * HTTP otherwise.
 * @param {string} path
 * @param {ApiOptions} [options]
 * @returns {Promise<ApiResponse>}
 */
async function send(path, options = {}) {
	const method = options.method ?? "GET";
	/** @type {Record<string, string>} */
	const headers = { ...options.headers };
	if (options.json !== undefined) headers["Content-Type"] = "application/json";
	if (state.channel) {
		const body =
			options.json !== undefined
				? encoder.encode(JSON.stringify(options.json))
				: options.body
					? new Uint8Array(await options.body.arrayBuffer())
					: undefined;
		try {
			const response = await state.channel.request(method, path, {
				headers,
				...(body ? { body } : {}),
			});
			/** @type {Record<string, string>} */
			const lower = {};
			for (const [name, value] of Object.entries(response.headers)) {
				lower[name.toLowerCase()] = value;
			}
			return { status: response.status, header: (name) => lower[name], bytes: response.body };
		} catch (error) {
			if (!(error instanceof ChannelError)) throw error;
			// Status 0: the reply did not decrypt, so this page's key is not the session's.
			throw new ApiError(error.status || 401, error.message);
		}
	}
	const response = await fetch(path, {
		method,
		headers,
		credentials: "same-origin",
		...(options.json !== undefined
			? { body: JSON.stringify(options.json) }
			: options.body
				? { body: options.body }
				: {}),
	});
	return {
		status: response.status,
		header: (name) => response.headers.get(name) ?? undefined,
		bytes: new Uint8Array(await response.arrayBuffer()),
	};
}

/** @param {ApiResponse} response */
function failure(response) {
	let message = `Request failed (${response.status})`;
	try {
		message = JSON.parse(decoder.decode(response.bytes))?.error?.message ?? message;
	} catch {
		// Keep the generic message.
	}
	return new ApiError(response.status, message);
}

/** JSON API call. @param {string} path @param {ApiOptions} [options] */
async function api(path, options = {}) {
	let response;
	try {
		response = await send(path, options);
		if (response.status >= 400) throw failure(response);
	} catch (error) {
		if (error instanceof ApiError && error.status === 401) showSignIn();
		throw error;
	}
	if (response.status === 204 || !response.bytes.length) return undefined;
	return JSON.parse(decoder.decode(response.bytes));
}

/** Binary API call (media, stickers). @param {string} path */
async function apiBlob(path) {
	const response = await send(path);
	if (response.status >= 400) throw failure(response);
	const filename = /filename="([^"]+)"/.exec(response.header("content-disposition") ?? "")?.[1];
	return {
		blob: new Blob([/** @type {BlobPart} */ (response.bytes)], {
			type: response.header("content-type") ?? "",
		}),
		filename,
	};
}

// --------------------------------------------------------- media sources

/** Object URLs of decrypted media by API path, oldest first. */
const mediaUrls = /** @type {Map<string, Promise<string>>} */ (new Map());
const MEDIA_CACHE_SIZE = 150;

/**
 * A URL the page can show for an API media path: the path itself over plain
 * HTTP, a `blob:` URL of the decrypted bytes over the encrypted channel.
 * @param {string} path
 */
function mediaUrl(path) {
	if (!state.channel) return Promise.resolve(path);
	const cached = mediaUrls.get(path);
	if (cached) {
		mediaUrls.delete(path);
		mediaUrls.set(path, cached);
		return cached;
	}
	const pending = apiBlob(path).then(({ blob }) => URL.createObjectURL(blob));
	mediaUrls.set(path, pending);
	pending.catch(() => {
		if (mediaUrls.get(path) === pending) mediaUrls.delete(path);
	});
	while (mediaUrls.size > MEDIA_CACHE_SIZE) {
		const [oldest, url] = /** @type {[string, Promise<string>]} */ (
			mediaUrls.entries().next().value
		);
		mediaUrls.delete(oldest);
		url.then(URL.revokeObjectURL, () => {});
	}
	return pending;
}

function clearMediaUrls() {
	for (const url of mediaUrls.values()) url.then(URL.revokeObjectURL, () => {});
	mediaUrls.clear();
}

/** Encrypted pictures are fetched when they come near the screen. */
const pendingSources = /** @type {WeakMap<Element, { path: string, onError?: () => void }>} */ (
	new WeakMap()
);
const lazySources = new IntersectionObserver(
	(entries) => {
		for (const entry of entries) {
			if (!entry.isIntersecting) continue;
			lazySources.unobserve(entry.target);
			const pending = pendingSources.get(entry.target);
			if (!pending) continue;
			mediaUrl(pending.path).then(
				(url) => {
					/** @type {HTMLImageElement} */ (entry.target).src = url;
				},
				() => pending.onError?.(),
			);
		}
	},
	{ rootMargin: "800px 0px" },
);

/** @param {HTMLImageElement} img @param {string} path @param {() => void} [onError] */
function setSource(img, path, onError) {
	if (onError) img.addEventListener("error", onError, { once: true });
	if (!state.channel) {
		img.src = path;
		return;
	}
	pendingSources.set(img, { path, ...(onError ? { onError } : {}) });
	lazySources.observe(img);
}

/** @param {Message} message */
async function downloadMedia(message) {
	try {
		const { blob, filename } = await apiBlob(`/api/messages/${message.ref}/media?download`);
		const url = URL.createObjectURL(blob);
		const link = el("a");
		link.href = url;
		link.download = filename ?? `line-${message.ref}`;
		link.click();
		window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
	} catch (error) {
		showError(error);
	}
}

// ---------------------------------------------------------------- key store

/**
 * The session key lives in IndexedDB as a non-extractable CryptoKey, so a
 * reload keeps the session without the token while script can never read the
 * key bytes out. Signing out deletes it.
 * @template T
 * @param {IDBTransactionMode} mode
 * @param {(store: IDBObjectStore) => IDBRequest<T>} action
 * @returns {Promise<T>}
 */
async function keyStore(mode, action) {
	const db = await new Promise((resolve, reject) => {
		const request = indexedDB.open("linejs-web", 1);
		request.onupgradeneeded = () => request.result.createObjectStore("keys");
		request.onsuccess = () => resolve(request.result);
		request.onerror = () => reject(request.error);
	});
	try {
		return await new Promise((resolve, reject) => {
			const transaction = /** @type {IDBDatabase} */ (db).transaction("keys", mode);
			const request = action(transaction.objectStore("keys"));
			transaction.oncomplete = () => resolve(request.result);
			transaction.onerror = () => reject(transaction.error);
		});
	} finally {
		/** @type {IDBDatabase} */ (db).close();
	}
}

const loadKey = () =>
	keyStore(
		"readonly",
		(store) => /** @type {IDBRequest<CryptoKey | undefined>} */ (store.get("session")),
	);
/** @param {CryptoKey} key */
const saveKey = (key) => keyStore("readwrite", (store) => store.put(key, "session"));
const forgetKey = () => keyStore("readwrite", (store) => store.delete("session"));

/**
 * @template {keyof HTMLElementTagNameMap} K
 * @param {K} tag
 * @param {string} [className]
 * @param {string} [text]
 * @returns {HTMLElementTagNameMap[K]}
 */
function el(tag, className, text) {
	const element = document.createElement(tag);
	if (className) element.className = className;
	if (text !== undefined) element.textContent = text;
	return element;
}

/** Whether a modal dialog (unsend confirmation, media viewer, settings) is open. */
function modalOpen() {
	return ui.confirm.open || ui.viewer.open || ui.settings.open;
}

/** @param {string} name @param {string} [className] */
function icon(name, className) {
	const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
	svg.setAttribute("aria-hidden", "true");
	if (className) svg.setAttribute("class", className);
	const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
	use.setAttribute("href", `#i-${name}`);
	svg.append(use);
	return svg;
}

const segmenter = new Intl.Segmenter(undefined, { granularity: "grapheme" });

/** @param {string} text */
function hueOf(text) {
	let hash = 0;
	for (const char of text) hash = (hash * 31 + (char.codePointAt(0) ?? 0)) >>> 0;
	return hash % 360;
}

/** @param {HTMLElement} target @param {string} name @param {string} seed @param {boolean} [mine] */
function paintAvatar(target, name, seed, mine = false) {
	const first = segmenter.segment(name.trim()).containing(0)?.segment ?? "?";
	target.textContent = first.toUpperCase();
	target.style.setProperty("--hue", String(hueOf(seed)));
	target.classList.toggle("mine", mine);
}

/** @param {string} name @param {string} seed @param {boolean} [mine] */
function avatar(name, seed, mine = false) {
	const span = el("span", "avatar");
	span.setAttribute("aria-hidden", "true");
	paintAvatar(span, name, seed, mine);
	return span;
}

const clock = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });
const shortDate = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" });
const longDate = new Intl.DateTimeFormat(undefined, { dateStyle: "full" });
const relative = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

/** @param {number} at */
function dayKey(at) {
	const date = new Date(at);
	return `${date.getFullYear()}-${date.getMonth()}-${date.getDate()}`;
}

/** @param {number} at */
function dayLabel(at) {
	const today = new Date();
	today.setHours(0, 0, 0, 0);
	const day = new Date(at);
	day.setHours(0, 0, 0, 0);
	const diff = Math.round((day.getTime() - today.getTime()) / 86_400_000);
	if (diff === 0 || diff === -1) return relative.format(diff, "day");
	return longDate.format(at);
}

/** Compact time for the chat list: a clock for today, a date otherwise. @param {number} at */
function listTime(at) {
	if (!at) return "";
	return dayKey(at) === dayKey(Date.now()) ? clock.format(at) : shortDate.format(at);
}

const URL_PATTERN = /https?:\/\/[^\s<>"'`]+[^\s<>"'`.,;:!?)\]}]/g;

/** Body text with http(s) links made clickable. @param {string} text */
function linkify(text) {
	const fragment = document.createDocumentFragment();
	let last = 0;
	for (const match of text.matchAll(URL_PATTERN)) {
		const index = match.index ?? 0;
		/** @type {URL | null} */
		let url = null;
		try {
			url = new URL(match[0]);
		} catch {
			continue;
		}
		if (url.protocol !== "http:" && url.protocol !== "https:") continue;
		fragment.append(text.slice(last, index));
		const link = el("a", "", match[0]);
		link.href = url.href;
		link.target = "_blank";
		link.rel = "noopener noreferrer";
		fragment.append(link);
		last = index + match[0].length;
	}
	fragment.append(text.slice(last));
	return fragment;
}

/** @param {string} text */
function announce(text) {
	const notify = /** @type {any} */ (document).ariaNotify;
	if (typeof notify === "function") {
		notify.call(document, text);
		return;
	}
	ui.announcer.textContent = text;
}

// ------------------------------------------------------------------- toasts

/**
 * Non-blocking notification. Message toasts dismiss themselves after a while
 * (the same information stays in the chat list); errors stay until closed.
 * @param {{ title: string, text?: string, seed?: string, open?: () => void, error?: boolean }} options
 */
function toast(options) {
	if (modalOpen()) return; // Never behind a modal dialog.
	const item = el("div", `toast${options.error ? " error" : ""}`);
	item.append(options.seed ? avatar(options.title, options.seed) : el("span"));
	const text = el("div", "toast-text");
	text.append(el("strong", "", options.title));
	if (options.text) text.append(el("span", "", options.text));
	if (options.open) {
		const open = options.open;
		const button = el("button", "toast-open");
		button.type = "button";
		button.append(text);
		button.addEventListener("click", () => {
			close();
			open();
		});
		item.append(button);
	} else {
		item.append(text);
	}
	const closeButton = el("button", "icon-button small");
	closeButton.type = "button";
	closeButton.append(icon("close"), el("span", "visually-hidden", "Dismiss notification"));
	closeButton.addEventListener("click", () => close());
	item.append(closeButton);

	ui.toasts.append(item);
	while (ui.toasts.children.length > 4) ui.toasts.firstElementChild?.remove();
	showToasts();
	announce(`${options.title}${options.text ? `: ${options.text}` : ""}`);

	/** @type {number | undefined} */
	let timer;
	const schedule = () => {
		if (options.error) return;
		clearTimeout(timer);
		timer = window.setTimeout(() => {
			// Do not pull a toast away from under the keyboard or pointer.
			if (item.matches(":focus-within, :hover")) schedule();
			else close();
		}, 7000);
	};
	schedule();

	function close() {
		clearTimeout(timer);
		const hadFocus = item.contains(document.activeElement);
		const next = item.nextElementSibling ?? item.previousElementSibling;
		item.remove();
		if (hadFocus) {
			const target = next?.querySelector("button") ?? ui.input;
			/** @type {HTMLElement} */ (target).focus();
		}
		if (!ui.toasts.children.length) hideToasts();
	}
}

const supportsPopover = Object.hasOwn(HTMLElement.prototype, "popover");
// Without the Popover API the overlays fall back to plain hidden/visible blocks.
if (!supportsPopover) ui.picker.hidden = true;

function showToasts() {
	if (supportsPopover && !ui.toasts.matches(":popover-open")) ui.toasts.showPopover();
}

function hideToasts() {
	if (supportsPopover && ui.toasts.matches(":popover-open")) ui.toasts.hidePopover();
}

/** @param {unknown} error */
function showError(error) {
	if (error instanceof ApiError && error.status === 401) return;
	toast({
		title: "Something went wrong",
		text: error instanceof Error ? error.message : String(error),
		error: true,
	});
}

// ------------------------------------------------------------------ sign in

function showSignIn(message = "") {
	state.events?.close();
	state.events = null;
	if (state.channel) {
		// The server no longer knows this key; it is of no further use.
		state.channel = null;
		clearMediaUrls();
		forgetKey().catch(() => {});
	}
	ui.app.hidden = true;
	ui.signin.hidden = false;
	ui.signinError.textContent = message;
	ui.signinPassphrase.value = "";
	if (state.unlock === "browser" && ui.signinToken.value) ui.signinPassphrase.focus();
	else ui.signinToken.focus();
}

/**
 * Start a session. With app encryption the token only feeds the key
 * exchange; it is never sent. Without it, the token is posted once (over
 * HTTPS, ideally) and traded for an HttpOnly cookie. When the server's
 * profile is locked, the passphrase follows through the encrypted channel.
 * @param {string} token
 * @param {string} [passphrase]
 */
async function signIn(token, passphrase = "") {
	if (state.encryption === "app") {
		const key = await handshake(token);
		state.channel = new SecureChannel(key);
		if (state.unlock === "browser") {
			const response = await send("/api/unlock", { method: "POST", json: { passphrase } }).catch(
				(error) => ({ error }),
			);
			if ("error" in response || response.status >= 400) {
				state.channel = null;
				await fetch("/api/session", { method: "DELETE", credentials: "same-origin" }).catch(
					() => {},
				);
				throw "error" in response ? response.error : failure(response);
			}
			// Not saved: the key dies with this page, so the next visit asks again.
			return;
		}
		// Private windows may refuse IndexedDB; the session then lasts until reload.
		await saveKey(key).catch(() => {});
		return;
	}
	const response = await send("/api/session", { method: "POST", json: { token } });
	if (response.status >= 400) throw failure(response);
}

ui.signinForm.addEventListener("submit", async (event) => {
	event.preventDefault();
	ui.signinError.textContent = "";
	const passphrase = ui.signinPassphrase.value;
	ui.signinPassphrase.value = "";
	ui.signinSubmit.disabled = true;
	// The first unlock also connects to LINE and loads the chats: it takes a moment.
	ui.signinSubmit.textContent = state.unlock === "browser" ? "Unlocking…" : "Signing in…";
	try {
		await signIn(ui.signinToken.value, passphrase);
		ui.signinToken.value = "";
		await start();
	} catch (error) {
		ui.signinError.textContent = error instanceof Error ? error.message : String(error);
		if (state.unlock === "browser" && ui.signinToken.value) ui.signinPassphrase.focus();
	} finally {
		ui.signinSubmit.disabled = false;
		ui.signinSubmit.textContent = "Continue";
	}
});

// A locked server wants the passphrase on every visit: end the server-side
// session as the page goes away (reload, close, navigation).
window.addEventListener("pagehide", () => {
	if (state.unlock !== "browser" || !state.channel) return;
	void fetch("/api/session", {
		method: "DELETE",
		credentials: "same-origin",
		keepalive: true,
	}).catch(() => {});
});
window.addEventListener("pageshow", (event) => {
	// Restored from the back/forward cache after pagehide ended the session:
	// drop the key and everything decrypted with it, then ask again.
	if (!event.persisted || state.unlock !== "browser" || !state.channel) return;
	state.conversations.clear();
	state.messages.clear();
	showSignIn("Enter the passphrase again to continue.");
});

ui.signout.addEventListener("click", async () => {
	// The session endpoint is outside the encrypted channel: it only drops the cookie.
	await fetch("/api/session", { method: "DELETE", credentials: "same-origin" }).catch(() => {});
	state.conversations.clear();
	state.messages.clear();
	showSignIn("Signed out.");
});

// -------------------------------------------------------------------- state

/** @param {Conversation} conversation */
function upsertConversation(conversation) {
	state.conversations.set(conversation.mid, conversation);
}

/** @param {Message} message */
function rememberMessage(message) {
	const log = state.messages.get(message.chatMid);
	if (!log) return "skipped";
	const index = log.findIndex((item) => item.ref === message.ref);
	if (index >= 0) {
		if (JSON.stringify(log[index]) === JSON.stringify(message)) return "same";
		log[index] = message;
		return "updated";
	}
	log.push(message);
	if (log.length > 1 && log[log.length - 2].at > message.at) {
		log.sort((a, b) => a.at - b.at);
		return "reordered";
	}
	return "appended";
}

async function loadState() {
	const data = await api("/api/state");
	state.me = data.me ?? {};
	state.square = Boolean(data.square);
	state.reactions = data.reactions ?? [];
	if (typeof data.maxUploadBytes === "number") maxUploadBytes = data.maxUploadBytes;
	state.conversations.clear();
	for (const conversation of data.conversations) upsertConversation(conversation);
	ui.kindSquare.hidden = !state.square;
	paintAvatar(ui.meAvatar, state.me.displayName || "Me", state.me.mid || "me", true);
	paintAvatar(ui.composerAvatar, state.me.displayName || "Me", state.me.mid || "me", true);
	ui.meAvatar.title = state.me.displayName ?? "";
	renderReactionPicker();
}

// --------------------------------------------------------------- chat list

function visibleConversations() {
	const needle = state.filter.trim().toLowerCase();
	return [...state.conversations.values()]
		.filter((item) => state.kind === "all" || item.kind === state.kind)
		.filter((item) => !needle || item.name.toLowerCase().includes(needle))
		.sort(
			(a, b) =>
				b.lastActivity - a.lastActivity || b.unread - a.unread || a.name.localeCompare(b.name),
		);
}

function renderChatList() {
	const focusedMid = /** @type {HTMLElement | null} */ (
		document.activeElement?.closest?.(".chat-link") ?? null
	)?.dataset.mid;
	const rows = visibleConversations();
	const items = rows.map((conversation) => {
		const item = el("li");
		const link = el("button", `chat-link${conversation.unread ? " unread" : ""}`);
		link.type = "button";
		link.dataset.mid = conversation.mid;
		if (conversation.mid === state.active) link.setAttribute("aria-current", "page");
		link.append(avatar(conversation.name, conversation.mid));
		link.append(el("span", "chat-name", conversation.name));
		const time = el("time", "chat-time", listTime(conversation.lastActivity));
		if (conversation.lastActivity)
			time.dateTime = new Date(conversation.lastActivity).toISOString();
		link.append(time);
		link.append(
			el("span", "chat-preview", conversation.lastText ?? KIND_LABEL[conversation.kind] ?? ""),
		);
		if (conversation.unread) {
			const badge = el("span", "chat-badge", String(conversation.unread));
			badge.append(el("span", "visually-hidden", " unread"));
			link.append(badge);
		}
		item.append(link);
		return item;
	});
	ui.chatList.replaceChildren(...items);
	ui.chatEmpty.hidden = rows.length > 0;
	if (focusedMid) {
		/** @type {HTMLElement | null} */ (
			ui.chatList.querySelector(`[data-mid="${CSS.escape(focusedMid)}"]`)
		)?.focus();
	}
	renderCounts();
}

function renderCounts() {
	/** @type {Record<string, number>} */
	const counts = { all: 0, user: 0, group: 0, square: 0 };
	for (const conversation of state.conversations.values()) {
		if (!conversation.unread) continue;
		counts.all += conversation.unread;
		counts[conversation.kind] = (counts[conversation.kind] ?? 0) + conversation.unread;
	}
	for (const badge of document.querySelectorAll(".kind-count")) {
		const kind = /** @type {HTMLElement} */ (badge).dataset.kind ?? "all";
		const count = counts[kind] ?? 0;
		badge.textContent = count ? (count > 99 ? "99+" : String(count)) : "";
	}
	document.title = counts.all ? `(${counts.all}) ${APP_NAME}` : APP_NAME;
}

for (const radio of document.querySelectorAll('input[name="kind"]')) {
	radio.addEventListener("change", () => {
		state.kind = /** @type {HTMLInputElement} */ (radio).value;
		renderChatList();
	});
}

ui.filter.addEventListener("input", () => {
	state.filter = ui.filter.value;
	renderChatList();
});

ui.filter.addEventListener("keydown", (event) => {
	if (event.key === "Escape") {
		ui.filter.value = "";
		state.filter = "";
		renderChatList();
	} else if (event.key === "ArrowDown") {
		event.preventDefault();
		/** @type {HTMLElement | null} */ (ui.chatList.querySelector(".chat-link"))?.focus();
	}
});

ui.chatList.addEventListener("click", (event) => {
	const row = /** @type {HTMLElement} */ (event.target).closest(".chat-link");
	const mid = row instanceof HTMLElement ? row.dataset.mid : undefined;
	if (mid) navigate(mid);
});

// Arrow keys move between chats in the list.
ui.chatList.addEventListener("keydown", (event) => {
	if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
	const links = [
		.../** @type {NodeListOf<HTMLElement>} */ (ui.chatList.querySelectorAll(".chat-link")),
	];
	const index = links.indexOf(/** @type {HTMLElement} */ (document.activeElement));
	if (index < 0) return;
	event.preventDefault();
	const next = links[index + (event.key === "ArrowDown" ? 1 : -1)];
	if (next) next.focus();
	else if (event.key === "ArrowUp") ui.filter.focus();
});

// ------------------------------------------------------------------ thread

/** @param {Message} message @param {Message | undefined} previous */
function joins(message, previous) {
	return Boolean(
		previous &&
		previous.senderMid === message.senderMid &&
		dayKey(previous.at) === dayKey(message.at) &&
		message.at - previous.at < JOIN_WINDOW_MS,
	);
}

/**
 * A message's text. Text that uses Markdown (HackMD flavour) is laid out;
 * everything else is shown as before, line breaks and links included.
 * @param {Message} message @param {boolean} isLabel
 * @returns {HTMLElement}
 */
function renderBody(message, isLabel) {
	if (!isLabel && message.contentType === "NONE") {
		const blocks = parseMarkdown(message.body);
		if (hasMarkup(blocks)) {
			const body = el("div", "post-body markdown");
			body.append(renderMarkdown(blocks, { math: renderMath, code: highlightCode }));
			return body;
		}
	}
	const body = el("p", `post-body${isLabel ? " label" : ""}`);
	body.append(linkify(message.body));
	return body;
}

// ------------------------------------------------- math and code (on demand)

const KATEX_URL = "/vendor/katex/katex.mjs";
const KATEX_CSS = "/vendor/katex/katex.min.css";
const HIGHLIGHT_URL = "/vendor/highlight.min.js";
/** Longer code blocks are left uncoloured. */
const HIGHLIGHT_LIMIT = 50_000;

/** @type {Promise<any> | undefined} */
let katexLoading;
/** @type {Promise<any> | undefined} */
let highlighterLoading;

/** KaTeX and its stylesheet, loaded the first time a message has math. */
function loadKatex() {
	katexLoading ??= (async () => {
		const sheet = el("link");
		sheet.rel = "stylesheet";
		sheet.href = KATEX_CSS;
		document.head.append(sheet);
		return (await import(KATEX_URL)).default;
	})();
	return katexLoading;
}

function loadHighlighter() {
	highlighterLoading ??= import(HIGHLIGHT_URL).then((module) => module.default);
	return highlighterLoading;
}

/**
 * Typeset TeX in place. KaTeX builds DOM nodes itself (no HTML strings), and
 * `trust: false` keeps \href, \url and friends from making links.
 * @param {HTMLElement} node @param {string} tex @param {boolean} display
 */
function renderMath(node, tex, display) {
	loadKatex().then(
		(katex) => {
			const holder = el(display ? "div" : "span");
			katex.render(tex, holder, {
				displayMode: display,
				throwOnError: false,
				output: "htmlAndMathml",
				trust: false,
				strict: "ignore",
				maxSize: 20,
				maxExpand: 500,
			});
			node.replaceChildren(...holder.childNodes);
			node.classList.add("typeset");
		},
		() => {}, // Without KaTeX the TeX source stays.
	);
}

/**
 * Colour a code block. highlight.js only returns HTML strings, which the page's
 * Trusted Types policy forbids, so its token tree is turned into spans instead.
 * @param {HTMLElement} node @param {string} code @param {string} lang
 */
function highlightCode(node, code, lang) {
	if (code.length > HIGHLIGHT_LIMIT) return;
	loadHighlighter().then(
		(hljs) => {
			if (!hljs.getLanguage(lang)) return;
			const root = hljs.highlight(code, { language: lang, ignoreIllegals: true })._emitter
				?.rootNode;
			if (root) node.replaceChildren(tokens(root));
		},
		() => {},
	);
}

/** @param {{ children: Array<string | { scope?: string, children: any[] }> }} node */
function tokens(node) {
	const fragment = document.createDocumentFragment();
	for (const child of node.children) {
		if (typeof child === "string") {
			fragment.append(child);
		} else {
			const span = el("span", child.scope ? `hl-${child.scope.split(".")[0]}` : "");
			span.append(tokens(child));
			fragment.append(span);
		}
	}
	return fragment;
}

/** @param {Message} message @param {boolean} continued */
function renderPost(message, continued) {
	const item = el("li", `post${continued ? " continued" : ""}`);
	item.id = `post-${message.ref}`;
	item.dataset.ref = String(message.ref);
	item.dataset.sender = message.senderMid;
	item.dataset.at = String(message.at);
	const avatarName = message.mine ? state.me.displayName || message.sender : message.sender;
	item.append(avatar(avatarName, message.senderMid, message.mine));

	const head = el("div", "post-head");
	head.append(el("span", "who", message.sender));
	const time = el("time", "", clock.format(message.at));
	time.dateTime = new Date(message.at).toISOString();
	head.append(time);
	if (message.edited) head.append(el("span", "edited", "· edited"));
	item.append(head);
	if (message.replyTo) item.append(renderQuote(message));

	const isLabel = message.contentType !== "NONE" && /^\[.*\]$/.test(message.body);
	// "[Image]" or "[Sticker]" adds nothing next to the picture itself.
	const showsMedia =
		Boolean(message.sticker) ||
		(message.media && ["IMAGE", "VIDEO", "AUDIO"].includes(message.contentType));
	if (message.sticker) item.append(renderSticker(message));
	if (!(isLabel && showsMedia)) {
		const body = renderBody(message, isLabel);
		if (continued) {
			// The head is hidden; keep the sender and time available to assistive tech.
			body.prepend(
				el("span", "visually-hidden", `${message.sender}, ${clock.format(message.at)}: `),
			);
		}
		item.append(body);
	}

	if (message.media) {
		const src = `/api/messages/${message.ref}/media`;
		if (message.contentType === "IMAGE") {
			// A button, so the picture opens in the viewer from the keyboard too.
			const open = el("button", "post-media-open");
			open.type = "button";
			open.dataset.viewer = "image";
			open.setAttribute("aria-label", `View image from ${message.sender}`);
			const img = el("img", "post-media");
			setSource(img, src);
			img.alt = `Image from ${message.sender}`;
			img.loading = "lazy";
			img.decoding = "async";
			open.append(img);
			item.append(open);
		} else if (message.contentType === "VIDEO") {
			// Videos play in the viewer; over the encrypted channel the whole file is
			// decrypted first, so that waits for the click.
			const open = el("button", "post-video");
			open.type = "button";
			open.dataset.viewer = "video";
			open.append(icon("play", "post-video-play"), el("span", "", "Video"));
			open.setAttribute("aria-label", `Play video from ${message.sender}`);
			item.append(open);
		} else if (message.contentType === "AUDIO") {
			item.append(renderPlayer("audio", src));
		}
	}

	const actions = el("div", "post-actions");
	actions.setAttribute("role", "toolbar");
	actions.setAttribute("aria-label", `Actions for message from ${message.sender}`);
	actions.append(actionButton("reply", "Reply", "reply"));
	actions.append(actionButton("heart", "React", "react"));
	if (message.media && state.channel) {
		// Encrypted media has to be decrypted by the page before it can be saved.
		actions.append(actionButton("download", "Download", "download"));
	} else if (message.media) {
		const link = el("a", "icon-button small download");
		link.href = `/api/messages/${message.ref}/media?download`;
		link.download = "";
		link.append(icon("download"), el("span", "visually-hidden", "Download"));
		link.title = "Download";
		actions.append(link);
	}
	if (message.mine) actions.append(actionButton("unsend", "Unsend", "unsend"));
	item.append(actions);
	return item;
}

/**
 * "Replying to Mina: original text". When the original is loaded, the quote
 * is a button that scrolls to it; older originals only get a label.
 * @param {Message} message
 */
function renderQuote(message) {
	const reply = /** @type {NonNullable<Message["replyTo"]>} */ (message.replyTo);
	const known = reply.ref !== undefined;
	const toMe = known && Boolean(state.me.mid) && reply.senderMid === state.me.mid;
	const quote = el(known ? "button" : "div", `post-reply${toMe ? " to-me" : ""}`);
	const text = el("span", "post-reply-text");
	const who = toMe ? "you" : (reply.sender ?? "");
	text.append(
		el("span", "post-reply-who", known ? `Replying to ${who}` : "Replying to an earlier message"),
	);
	if (known && reply.body) text.append(el("span", "post-reply-body", reply.body));
	quote.append(icon("reply"), text);
	if (quote instanceof HTMLButtonElement) {
		quote.type = "button";
		quote.title = "Show the original message";
		quote.addEventListener("click", () => jumpToPost(/** @type {number} */ (reply.ref)));
	}
	return quote;
}

/** Scroll a post into view and flash it. @param {number} ref */
function jumpToPost(ref) {
	const target = document.getElementById(`post-${ref}`);
	if (!target) {
		toast({ title: "The original message is no longer loaded." });
		return;
	}
	target.scrollIntoView({ block: "center", behavior: reducedMotion.matches ? "auto" : "smooth" });
	target.classList.remove("highlight");
	// Restart the animation when the same post is shown twice in a row.
	void target.offsetWidth;
	target.classList.add("highlight");
	target.tabIndex = -1;
	target.focus({ preventScroll: true });
}

/**
 * A sticker, fetched through the backend. Animated stickers (APNG) play unless
 * the reader asked for reduced motion, in which case the still image is used.
 * @param {Message} message
 */
function renderSticker(message) {
	const sticker = /** @type {NonNullable<Message["sticker"]>} */ (message.sticker);
	const animated = sticker.animated && !reducedMotion.matches;
	const path = `/api/stickers/${encodeURIComponent(sticker.id)}${animated ? "?animated" : ""}`;
	const picture = el("picture", "post-sticker");
	const img = el("img");
	// "[Sticker: hello]" carries the sticker's own description.
	const description = /^\[Sticker: (.+)\]$/.exec(message.body)?.[1];
	img.alt = description ? `Sticker: ${description}` : `Sticker from ${message.sender}`;
	img.loading = "lazy";
	img.decoding = "async";
	img.width = 160;
	img.height = 160;
	setSource(img, path, () => {
		// Unavailable (expired or region-locked): fall back to the text label.
		picture.replaceWith(el("p", "post-body label", message.body));
	});
	picture.append(img);
	return picture;
}

const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");

/**
 * A video or audio player. Over the encrypted channel the whole file has to be
 * fetched and decrypted first, so that waits for a click instead of happening
 * for every message on screen.
 * @param {"video" | "audio"} kind
 * @param {string} src
 */
function renderPlayer(kind, src) {
	const player = el(kind, "post-media");
	player.controls = true;
	player.preload = "none";
	if (!state.channel) {
		player.src = src;
		return player;
	}
	const button = el("button", "media-load");
	button.type = "button";
	const label = el("span", "", kind === "video" ? "Load video" : "Load audio");
	button.append(icon("download"), label);
	button.addEventListener("click", async () => {
		button.disabled = true;
		label.textContent = "Decrypting…";
		try {
			player.src = await mediaUrl(src);
			button.replaceWith(player);
			player.focus();
			player.play().catch(() => {});
		} catch (error) {
			button.disabled = false;
			label.textContent = kind === "video" ? "Load video" : "Load audio";
			showError(error);
		}
	});
	return button;
}

/** @param {string} iconName @param {string} label @param {string} action */
function actionButton(iconName, label, action) {
	const button = el("button", `icon-button small ${action}`);
	button.type = "button";
	button.dataset.action = action;
	button.title = label;
	button.append(icon(iconName), el("span", "visually-hidden", label));
	return button;
}

/** @param {Message} message */
function renderDay(message) {
	const item = el("li", "day");
	item.setAttribute("role", "separator");
	item.dataset.day = dayKey(message.at);
	item.append(el("span", "", dayLabel(message.at)));
	return item;
}

function nearBottom() {
	const { scrollTop, scrollHeight, clientHeight } = ui.scroller;
	return scrollHeight - scrollTop - clientHeight < 120;
}

function scrollToBottom() {
	ui.scroller.scrollTop = ui.scroller.scrollHeight;
	stuckToBottom = true;
}

/**
 * Whether the reader is at the newest message. While true, content that grows
 * later (images and videos finishing loading) keeps the view pinned to the end.
 */
let stuckToBottom = true;
ui.scroller.addEventListener(
	"scroll",
	() => {
		stuckToBottom = nearBottom();
	},
	{ passive: true },
);
new ResizeObserver(() => {
	if (stuckToBottom) ui.scroller.scrollTop = ui.scroller.scrollHeight;
}).observe(ui.messages);

/** Re-render the whole open thread. */
function renderThread() {
	const log = state.active ? (state.messages.get(state.active) ?? []) : [];
	/** @type {HTMLElement[]} */
	const nodes = [];
	/** @type {HTMLElement | null} */
	let previousNode = null;
	log.forEach((message, index) => {
		const previous = log[index - 1];
		if (!previous || dayKey(previous.at) !== dayKey(message.at)) nodes.push(renderDay(message));
		const continued = joins(message, previous);
		if (continued && previousNode) previousNode.dataset.joined = "";
		const node = renderPost(message, continued);
		nodes.push(node);
		previousNode = node;
	});
	ui.messages.replaceChildren(...nodes);
}

/** Add one new message at the end of the open thread. @param {Message} message */
function appendPost(message) {
	const log = state.messages.get(message.chatMid) ?? [];
	const previous = log[log.length - 2];
	const stick = stuckToBottom || nearBottom() || message.mine;
	if (!previous || dayKey(previous.at) !== dayKey(message.at)) {
		ui.messages.append(renderDay(message));
	}
	const continued = joins(message, previous);
	const node = renderPost(message, continued);
	node.classList.add("fresh");
	if (continued) {
		const last = /** @type {HTMLElement | null} */ (
			ui.messages.querySelector(".post:last-of-type")
		);
		if (last) last.dataset.joined = "";
	}
	ui.messages.append(node);
	if (stick) scrollToBottom();
}

function renderHeader() {
	const conversation = state.active ? state.conversations.get(state.active) : undefined;
	ui.composer.hidden = !conversation;
	ui.refresh.hidden = !conversation;
	ui.placeholder.hidden = Boolean(conversation);
	ui.messages.hidden = !conversation;
	if (!conversation) {
		ui.chatTitle.textContent = "Pick a conversation";
		ui.chatMeta.textContent = "";
		return;
	}
	ui.chatTitle.textContent = conversation.name;
	ui.chatMeta.textContent = KIND_LABEL[conversation.kind] ?? "";
}

/** @param {string} mid */
async function openChat(mid, refresh = false) {
	if (state.active !== mid) clearAttachments();
	state.active = mid;
	setReply(null);
	ui.app.dataset.view = "chat";
	if (!state.conversations.has(mid)) {
		upsertConversation({ mid, name: mid, kind: "user", unread: 0, lastActivity: 0 });
	}
	renderHeader();
	renderChatList();
	if (!state.messages.has(mid) || refresh) {
		ui.chatMeta.textContent = "Loading…";
		try {
			const data = await api(
				`/api/chats/${encodeURIComponent(mid)}/messages${refresh ? "?refresh" : ""}`,
			);
			if (state.active !== mid) return;
			upsertConversation(data.conversation);
			state.messages.set(mid, data.messages);
		} catch (error) {
			if (state.active === mid) {
				ui.chatMeta.textContent = "";
				showError(error);
			}
			return;
		}
	}
	renderHeader();
	renderThread();
	scrollToBottom();
	markRead();
}

function closeChat() {
	clearAttachments();
	state.active = null;
	ui.app.dataset.view = "list";
	renderHeader();
	renderChatList();
}

let readTimer = 0;
/** Tell the backend we saw the open chat, if the page is actually being looked at. */
function markRead() {
	const mid = state.active;
	const conversation = mid ? state.conversations.get(mid) : undefined;
	if (!mid || !conversation?.unread || document.visibilityState !== "visible") return;
	clearTimeout(readTimer);
	readTimer = window.setTimeout(() => {
		api(`/api/chats/${encodeURIComponent(mid)}/read`, { method: "POST" }).catch(showError);
	}, 400);
}

document.addEventListener("visibilitychange", markRead);

/**
 * The open chat is kept in history.state, not in the URL: the address bar,
 * bookmarks and screenshots never show whom you are talking to, while Back,
 * Forward and reload still work (history.state survives a reload in the tab).
 */
function routedChat() {
	const chat = history.state?.chat;
	return typeof chat === "string" ? chat : null;
}

/** Open a chat (or the list, with null) as a new history entry. @param {string | null} mid */
function navigate(mid) {
	if (mid === routedChat() && mid === state.active) return;
	history.pushState({ chat: mid }, "", location.pathname);
	route();
}

function route() {
	const mid = routedChat();
	if (mid && mid !== state.active) void openChat(mid);
	else if (!mid && state.active) closeChat();
}

window.addEventListener("popstate", route);

ui.refresh.addEventListener("click", () => {
	if (state.active) void openChat(state.active, true);
});

// ------------------------------------------------------------- post actions

/** @param {number} ref */
function findMessage(ref) {
	return state.active
		? state.messages.get(state.active)?.find((message) => message.ref === ref)
		: undefined;
}

ui.messages.addEventListener("click", (event) => {
	const target = /** @type {HTMLElement} */ (event.target);
	const media = target.closest("[data-viewer]");
	if (media instanceof HTMLElement) {
		openViewer(media);
		return;
	}
	const copy = target.closest(".md-copy");
	if (copy instanceof HTMLButtonElement) {
		void copyCode(copy);
		return;
	}
	const button = target.closest("button[data-action]");
	if (!(button instanceof HTMLButtonElement)) return;
	const post = /** @type {HTMLElement} */ (button.closest(".post"));
	const message = findMessage(Number(post.dataset.ref));
	if (!message) return;
	const action = button.dataset.action;
	if (action === "reply") {
		setReply(message);
		ui.input.focus();
	} else if (action === "react") {
		openPicker(message, button);
	} else if (action === "unsend") {
		void confirmUnsend(message);
	} else if (action === "download") {
		void downloadMedia(message);
	}
});

/** @param {HTMLButtonElement} button */
async function copyCode(button) {
	try {
		await navigator.clipboard.writeText(button.dataset.code ?? "");
		button.textContent = "Copied";
		window.setTimeout(() => (button.textContent = "Copy"), 1500);
	} catch (error) {
		showError(error);
	}
}

// ---------------------------------------------------------------- settings

/**
 * @typedef {{ id: string, name: string, scopes: ("read" | "send")[], chats: string[] | null, createdAt: number, lastUsedAt: number | null, fixed?: boolean }} McpConnection
 */

const settings = {
	/** @type {Set<string>} Chats picked for a new connection. */
	picked: new Set(),
	/** @type {string | null} The connection whose Revoke was pressed once. */
	confirming: null,
};
const PICKER_LIMIT = 80;
/** @type {Record<string, string>} */
const SCOPE_LABEL = { read: "Read", send: "Send text", send_image: "Send images" };

ui.settingsOpen.addEventListener("click", () => {
	ui.mcpError.textContent = "";
	ui.settings.showModal();
	void loadMcp();
});
ui.settingsClose.addEventListener("click", () => ui.settings.close());
ui.settings.addEventListener("close", () => {
	// The one-time link must not linger on screen once the dialog is closed.
	ui.mcpCreated.hidden = true;
	ui.mcpSnippets.replaceChildren();
	ui.mcpForm.hidden = false;
	settings.confirming = null;
});
ui.settings.addEventListener("click", (event) => {
	if (event.target === ui.settings) ui.settings.close();
});

/** @param {number | null} at */
function since(at) {
	if (!at) return "never used";
	const minutes = Math.round((Date.now() - at) / 60_000);
	if (minutes < 1) return "used just now";
	if (minutes < 60) return `used ${minutes} min ago`;
	const hours = Math.round(minutes / 60);
	if (hours < 48) return `used ${hours} h ago`;
	return `used ${new Date(at).toLocaleDateString()}`;
}

async function loadMcp() {
	ui.mcpStatus.textContent = "Loading…";
	try {
		const data =
			/** @type {{ available: boolean, url: string | null, connections: McpConnection[] }} */ (
				await api("/api/mcp")
			);
		ui.mcpStatus.textContent = data.available
			? `Clients connect to ${data.url}/<token>, on this computer only.`
			: "The MCP endpoint is off, so links made here cannot connect yet. Start line serve without --no-mcp-endpoint, or with a free --mcp-port.";
		ui.mcpStatus.dataset.state = data.available ? "on" : "off";
		renderMcpList(data.connections);
	} catch (error) {
		ui.mcpStatus.textContent = "";
		showError(error);
	}
}

/** @param {string[] | null} chats */
function describeChats(chats) {
	if (!chats) return "every chat";
	const names = chats.map((mid) => state.conversations.get(mid)?.name ?? mid);
	return names.length <= 3
		? names.join(", ")
		: `${names.slice(0, 3).join(", ")} and ${names.length - 3} more`;
}

/** @param {McpConnection[]} connections */
function renderMcpList(connections) {
	ui.mcpList.replaceChildren(
		...connections.map((connection) => {
			const item = el("li", "mcp-item");
			const info = el("div", "mcp-info");
			const title = el("p", "mcp-name", connection.name);
			for (const scope of connection.scopes) {
				title.append(
					" ",
					el("span", `mcp-badge${scope === "read" ? "" : " send"}`, SCOPE_LABEL[scope] ?? scope),
				);
			}
			info.append(
				title,
				el(
					"p",
					"muted",
					`${describeChats(connection.chats)} · created ${new Date(connection.createdAt).toLocaleDateString()} · ${since(connection.lastUsedAt)}`,
				),
			);
			item.append(info);
			if (connection.fixed) {
				item.append(el("span", "muted mcp-fixed", "--mcp"));
			} else {
				const revoke = el(
					"button",
					`pill${settings.confirming === connection.id ? " danger" : ""}`,
					settings.confirming === connection.id ? "Revoke now" : "Revoke",
				);
				revoke.type = "button";
				revoke.dataset.revoke = connection.id;
				revoke.setAttribute("aria-label", `Revoke ${connection.name}`);
				item.append(revoke);
			}
			return item;
		}),
	);
	if (!connections.length) ui.mcpList.append(el("li", "muted mcp-empty", "No connections yet."));
}

ui.mcpList.addEventListener("click", async (event) => {
	const button = /** @type {HTMLElement} */ (event.target).closest("[data-revoke]");
	if (!(button instanceof HTMLButtonElement)) return;
	const id = button.dataset.revoke ?? "";
	// Two presses: the first arms the button, the second revokes.
	if (settings.confirming !== id) {
		settings.confirming = id;
		button.textContent = "Revoke now";
		button.classList.add("danger");
		return;
	}
	button.disabled = true;
	try {
		await api(`/api/mcp/connections/${encodeURIComponent(id)}`, { method: "DELETE" });
		settings.confirming = null;
		announce("Connection revoked.");
		await loadMcp();
	} catch (error) {
		button.disabled = false;
		showError(error);
	}
});

for (const radio of ui.mcpForm.querySelectorAll('input[name="mcp-chats"]')) {
	radio.addEventListener("change", () => {
		const some =
			/** @type {HTMLInputElement} */ (ui.mcpForm.querySelector('input[name="mcp-chats"]:checked'))
				.value === "some";
		ui.mcpPicker.hidden = !some;
		if (some) renderChatOptions();
	});
}
ui.mcpChatFilter.addEventListener("input", () => renderChatOptions());

/** The chats to pick from: matching the search, picked ones first. */
function renderChatOptions() {
	const query = ui.mcpChatFilter.value.trim().toLowerCase();
	const all = [...state.conversations.values()];
	const matching = all.filter(
		(conversation) => !query || conversation.name.toLowerCase().includes(query),
	);
	matching.sort(
		(a, b) =>
			Number(settings.picked.has(b.mid)) - Number(settings.picked.has(a.mid)) ||
			b.lastActivity - a.lastActivity ||
			a.name.localeCompare(b.name),
	);
	ui.mcpChatOptions.replaceChildren(
		...matching.slice(0, PICKER_LIMIT).map((conversation) => {
			const item = el("li");
			const label = el("label", "mcp-choice");
			const box = el("input");
			box.type = "checkbox";
			box.value = conversation.mid;
			box.checked = settings.picked.has(conversation.mid);
			label.append(
				box,
				el("span", "", conversation.name),
				el("span", "muted", KIND_LABEL[conversation.kind]),
			);
			item.append(label);
			return item;
		}),
	);
	if (matching.length > PICKER_LIMIT) {
		ui.mcpChatOptions.append(
			el("li", "muted", `${matching.length - PICKER_LIMIT} more: search to find them.`),
		);
	}
	ui.mcpPicked.textContent = settings.picked.size
		? `Picked: ${describeChats([...settings.picked])}`
		: "Pick at least one chat.";
}

ui.mcpChatOptions.addEventListener("change", (event) => {
	const box = /** @type {HTMLInputElement} */ (event.target);
	if (box.checked) settings.picked.add(box.value);
	else settings.picked.delete(box.value);
	ui.mcpPicked.textContent = settings.picked.size
		? `Picked: ${describeChats([...settings.picked])}`
		: "Pick at least one chat.";
});

ui.mcpForm.addEventListener("submit", async (event) => {
	event.preventDefault();
	ui.mcpError.textContent = "";
	const name = ui.mcpName.value.trim();
	const scopes = [...ui.mcpForm.querySelectorAll('input[name="mcp-scope"]:checked')].map(
		(box) => /** @type {HTMLInputElement} */ (box).value,
	);
	const some =
		/** @type {HTMLInputElement} */ (ui.mcpForm.querySelector('input[name="mcp-chats"]:checked'))
			.value === "some";
	if (!name) return void (ui.mcpError.textContent = "Give the connection a name.");
	if (!scopes.length) return void (ui.mcpError.textContent = "Choose what it may do.");
	if (some && !settings.picked.size)
		return void (ui.mcpError.textContent = "Pick at least one chat.");
	ui.mcpCreate.disabled = true;
	try {
		const created =
			/** @type {{ connection: McpConnection, token: string, url: string | null }} */ (
				await api("/api/mcp/connections", {
					method: "POST",
					json: { name, scopes, chats: some ? [...settings.picked] : null },
				})
			);
		showCreated(created);
		ui.mcpForm.reset();
		settings.picked.clear();
		ui.mcpPicker.hidden = true;
		await loadMcp();
	} catch (error) {
		ui.mcpError.textContent = error instanceof Error ? error.message : String(error);
	} finally {
		ui.mcpCreate.disabled = false;
	}
});

/**
 * Show the new connection's link once, with ready-to-paste setups for the
 * common clients.
 * @param {{ connection: McpConnection, token: string, url: string | null }} created
 */
function showCreated({ connection, token, url }) {
	const link = url ?? `http://127.0.0.1:8788/mcp/${token}`;
	const id =
		connection.name
			.toLowerCase()
			.replace(/[^a-z0-9]+/g, "-")
			.replace(/^-|-$/g, "") || "line";
	const key = `line-${id}`.replace(/^line-line/, "line").slice(0, 40);
	const snippets = [
		{ title: "Link", text: link },
		{ title: "Claude Code", text: `claude mcp add --transport http ${key} ${link}` },
		{
			title: "Codex · ~/.codex/config.toml",
			text: `[mcp_servers.${key.replace(/-/g, "_")}]\nurl = "${link}"`,
		},
		{
			title: "Other clients · JSON",
			text: JSON.stringify({ mcpServers: { [key]: { type: "http", url: link } } }, null, 2),
		},
	];
	ui.mcpSnippets.replaceChildren(
		...snippets.map(({ title, text }) => {
			const block = el("div", "mcp-snippet");
			const bar = el("div", "mcp-snippet-bar");
			const copy = el("button", "pill small", "Copy");
			copy.type = "button";
			copy.dataset.code = text;
			copy.setAttribute("aria-label", `Copy ${title}`);
			bar.append(el("span", "", title), copy);
			const pre = el("pre");
			pre.append(el("code", "", text));
			block.append(bar, pre);
			return block;
		}),
	);
	ui.mcpCreated.hidden = false;
	ui.mcpForm.hidden = true;
	ui.mcpDone.focus();
}

ui.mcpSnippets.addEventListener("click", (event) => {
	const button = /** @type {HTMLElement} */ (event.target).closest("button[data-code]");
	if (button instanceof HTMLButtonElement) void copyCode(button);
});
ui.mcpDone.addEventListener("click", () => {
	ui.mcpCreated.hidden = true;
	ui.mcpSnippets.replaceChildren();
	ui.mcpForm.hidden = false;
});

// ------------------------------------------------------------ media viewer

/**
 * Full-screen viewer for the chat's pictures and videos, like Threads: close
 * at the top left, arrows at the far left and right that wrap around, ←/→
 * and swipes to step, Esc or a click beside the picture to close.
 */
const viewer = {
	/** @type {HTMLElement[]} The chat's media tiles, in thread order. */
	items: [],
	index: 0,
	/** Bumped on every step, so a slow decrypt cannot show a stale item. */
	token: 0,
	/** @type {Message | undefined} */
	message: undefined,
};

/** @param {HTMLElement} tile */
function openViewer(tile) {
	viewer.items = [
		.../** @type {NodeListOf<HTMLElement>} */ (ui.messages.querySelectorAll("[data-viewer]")),
	];
	viewer.index = Math.max(0, viewer.items.indexOf(tile));
	const single = viewer.items.length < 2;
	ui.viewerPrev.hidden = single;
	ui.viewerNext.hidden = single;
	if (!ui.viewer.open) ui.viewer.showModal();
	void showViewerItem();
}

/** @param {number} delta */
function stepViewer(delta) {
	const count = viewer.items.length;
	if (count < 2) return;
	viewer.index = (viewer.index + delta + count) % count;
	void showViewerItem();
}

/** The media path and message behind a tile in the thread. @param {HTMLElement} tile */
function tileMessage(tile) {
	const post = /** @type {HTMLElement | null} */ (tile.closest(".post"));
	return findMessage(Number(post?.dataset.ref));
}

async function showViewerItem() {
	const token = ++viewer.token;
	const tile = viewer.items[viewer.index];
	const message = tile ? tileMessage(tile) : undefined;
	clearViewerStage();
	if (!tile || !message) return;
	viewer.message = message;
	ui.viewerCount.textContent =
		viewer.items.length > 1 ? `${viewer.index + 1} / ${viewer.items.length}` : "";
	const path = `/api/messages/${message.ref}/media`;

	if (tile.dataset.viewer === "image") {
		const thumb = tile.querySelector("img");
		const img = el("img", "viewer-media");
		img.alt = thumb?.alt ?? "";
		img.decoding = "async";
		ui.viewerStage.append(img);
		// The thumbnail already has the decrypted picture when it was on screen.
		const src = thumb?.currentSrc || (await mediaUrl(path).catch(() => ""));
		if (token !== viewer.token) return;
		if (src) img.src = src;
		else
			ui.viewerStage.replaceChildren(el("p", "viewer-note", "This picture could not be loaded."));
	} else {
		const note = el("p", "viewer-note", state.channel ? "Decrypting video…" : "Loading video…");
		ui.viewerStage.append(note);
		try {
			const src = await mediaUrl(path);
			if (token !== viewer.token) return;
			const video = el("video", "viewer-media");
			video.controls = true;
			video.playsInline = true;
			video.src = src;
			ui.viewerStage.replaceChildren(video);
			video.play().catch(() => {});
		} catch (error) {
			if (token !== viewer.token) return;
			note.textContent = "This video could not be loaded.";
			showError(error);
		}
	}
	preloadNeighbours();
}

/** Decrypt the pictures on either side, so stepping to them is instant. */
function preloadNeighbours() {
	if (!state.channel || viewer.items.length < 2) return;
	for (const delta of [1, -1]) {
		const count = viewer.items.length;
		const tile = viewer.items[(viewer.index + delta + count) % count];
		const message = tile?.dataset.viewer === "image" ? tileMessage(tile) : undefined;
		if (message) mediaUrl(`/api/messages/${message.ref}/media`).catch(() => {});
	}
}

function clearViewerStage() {
	for (const video of ui.viewerStage.querySelectorAll("video")) video.pause();
	ui.viewerStage.replaceChildren();
}

ui.viewerClose.addEventListener("click", () => ui.viewer.close());
ui.viewerPrev.addEventListener("click", () => stepViewer(-1));
ui.viewerNext.addEventListener("click", () => stepViewer(1));
ui.viewerDownload.addEventListener("click", () => {
	if (viewer.message) void downloadMedia(viewer.message);
});
ui.viewer.addEventListener("close", () => {
	viewer.token++;
	clearViewerStage();
	viewer.items = [];
	viewer.message = undefined;
});
// A click on the dark area around the picture closes, as on Threads.
ui.viewer.addEventListener("click", (event) => {
	if (swiped) {
		swiped = false; // the click that ends a swipe
		return;
	}
	if (event.target === ui.viewer || event.target === ui.viewerStage) ui.viewer.close();
});
ui.viewer.addEventListener("keydown", (event) => {
	// A focused video keeps its own arrow keys for seeking.
	if (/** @type {HTMLElement} */ (event.target).closest("video")) return;
	if (event.key === "ArrowLeft") {
		event.preventDefault();
		stepViewer(-1);
	} else if (event.key === "ArrowRight") {
		event.preventDefault();
		stepViewer(1);
	}
});
// Swipe left or right on a touch screen.
let swipeStart = /** @type {{ x: number, y: number } | null} */ (null);
let swiped = false;
ui.viewerStage.addEventListener("pointerdown", (event) => {
	swiped = false;
	swipeStart = event.pointerType === "touch" ? { x: event.clientX, y: event.clientY } : null;
});
ui.viewerStage.addEventListener("pointerup", (event) => {
	if (!swipeStart) return;
	const dx = event.clientX - swipeStart.x;
	const dy = event.clientY - swipeStart.y;
	swipeStart = null;
	if (Math.abs(dx) > 50 && Math.abs(dx) > Math.abs(dy) * 1.5) {
		swiped = true;
		stepViewer(dx < 0 ? 1 : -1);
	}
});

/** @param {Message | null} message */
function setReply(message) {
	state.replyTo = message;
	ui.replyPreview.hidden = !message;
	if (message) {
		ui.replyWho.textContent = message.sender;
		ui.replyText.textContent = message.body;
	}
}

ui.replyCancel.addEventListener("click", () => {
	setReply(null);
	ui.input.focus();
});

/** @type {{ message: Message, opener: HTMLElement } | null} */
let picking = null;

function renderReactionPicker() {
	ui.pickerButtons.replaceChildren(
		...state.reactions.map((type) => {
			const button = el("button");
			button.type = "button";
			button.dataset.reaction = type;
			button.append(el("span", "emoji", REACTION_EMOJI[type] ?? "★"));
			button.append(el("span", "name", type.charAt(0) + type.slice(1).toLowerCase()));
			button.setAttribute("aria-label", type.toLowerCase());
			return button;
		}),
	);
}

/** @param {Message} message @param {HTMLElement} opener */
function openPicker(message, opener) {
	picking = { message, opener };
	if (supportsPopover) ui.picker.showPopover();
	else ui.picker.hidden = false;
	/** @type {HTMLElement | null} */ (ui.pickerButtons.querySelector("button"))?.focus();
}

function closePicker() {
	if (supportsPopover && ui.picker.matches(":popover-open")) ui.picker.hidePopover();
	if (!supportsPopover) ui.picker.hidden = true;
	const opener = picking?.opener;
	picking = null;
	opener?.focus();
}

ui.pickerButtons.addEventListener("click", async (event) => {
	const button = /** @type {HTMLElement} */ (event.target).closest("button[data-reaction]");
	if (!(button instanceof HTMLButtonElement) || !picking) return;
	const { message } = picking;
	const type = button.dataset.reaction ?? "NICE";
	closePicker();
	try {
		await api(`/api/messages/${message.ref}/reactions`, { method: "POST", json: { type } });
		toast({ title: `Reacted ${REACTION_EMOJI[type] ?? ""}`, text: message.body });
	} catch (error) {
		showError(error);
	}
});

ui.pickerButtons.addEventListener("keydown", (event) => {
	if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
	const buttons = [...ui.pickerButtons.querySelectorAll("button")];
	const index = buttons.indexOf(/** @type {HTMLButtonElement} */ (document.activeElement));
	const next =
		buttons[(index + (event.key === "ArrowRight" ? 1 : -1) + buttons.length) % buttons.length];
	next?.focus();
});

ui.picker.addEventListener("toggle", (event) => {
	if (/** @type {ToggleEvent} */ (event).newState === "closed" && picking) {
		const opener = picking.opener;
		picking = null;
		opener.focus();
	}
});

/** @param {Message} message */
async function confirmUnsend(message) {
	ui.confirmText.textContent = message.body;
	ui.confirm.returnValue = "cancel";
	ui.confirm.showModal();
	const answer = await new Promise((resolve) => {
		ui.confirm.addEventListener("close", () => resolve(ui.confirm.returnValue), { once: true });
	});
	if (answer !== "ok") return;
	try {
		await api(`/api/messages/${message.ref}`, { method: "DELETE" });
	} catch (error) {
		showError(error);
	}
}

// ---------------------------------------------------------------- composer

/**
 * Files waiting in the composer (pasted, dropped, or picked). They are only
 * sent when the user posts, so a stray Ctrl+V never sends anything by itself.
 * @typedef {{ id: number, file: File, url?: string, status: "ready" | "sending" | "failed" }} Attachment
 */
/** @type {Attachment[]} */
let attachments = [];
let attachmentSeq = 0;
let maxUploadBytes = 50 * 1024 * 1024;
const sizeFormat = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });

/** @param {number} bytes */
function formatSize(bytes) {
	if (bytes < 1024) return `${bytes} B`;
	if (bytes < 1024 * 1024) return `${sizeFormat.format(bytes / 1024)} KB`;
	return `${sizeFormat.format(bytes / 1024 / 1024)} MB`;
}

/** Clipboard images arrive as "image.png"; give them a name worth keeping. @param {File} file */
function namePasted(file) {
	if (file.name && file.name !== "image.png" && file.name !== "blob") return file;
	const stamp = new Date().toISOString().slice(0, 19).replace(/[-:]/g, "").replace("T", "-");
	const extension = file.type.split("/")[1]?.replace("jpeg", "jpg").replace(/\W.*/, "") || "png";
	return new File([file], `pasted-${stamp}.${extension}`, { type: file.type });
}

/** @param {Iterable<File>} files @param {"paste" | "drop" | "pick"} source */
function stageFiles(files, source) {
	if (!state.active) return;
	let added = 0;
	for (const original of files) {
		const file = source === "paste" ? namePasted(original) : original;
		if (file.size > maxUploadBytes) {
			toast({
				title: "File is too large",
				text: `${file.name} is ${formatSize(file.size)}; the limit is ${formatSize(maxUploadBytes)}.`,
				error: true,
			});
			continue;
		}
		if (!file.size) continue;
		attachments.push({
			id: ++attachmentSeq,
			file,
			url: file.type.startsWith("image/") ? URL.createObjectURL(file) : undefined,
			status: "ready",
		});
		added += 1;
	}
	if (!added) return;
	renderAttachments();
	ui.input.focus();
	announce(
		added === 1
			? `${attachments.at(-1)?.file.name} attached. Press Enter to send.`
			: `${added} files attached. Press Enter to send.`,
	);
}

/** @param {number} id */
function removeAttachment(id) {
	const item = attachments.find((entry) => entry.id === id);
	if (item?.url) URL.revokeObjectURL(item.url);
	attachments = attachments.filter((entry) => entry.id !== id);
	renderAttachments();
}

function clearAttachments() {
	for (const item of attachments) if (item.url) URL.revokeObjectURL(item.url);
	attachments = [];
	renderAttachments();
}

function renderAttachments() {
	ui.attachments.hidden = attachments.length === 0;
	ui.input.placeholder = attachments.length
		? "Add a message, or press Enter to send"
		: "Start a reply…";
	ui.attachments.replaceChildren(
		...attachments.map((item) => {
			const figure = el("figure", `attachment ${item.status}`);
			figure.dataset.id = String(item.id);
			if (item.url) {
				const img = el("img");
				img.src = item.url;
				img.alt = "";
				figure.append(img);
			} else {
				figure.classList.add("file");
				figure.append(icon("file"));
			}
			const caption = el("figcaption");
			caption.append(el("span", "attachment-name", item.file.name));
			caption.append(
				el(
					"span",
					"attachment-size",
					item.status === "sending"
						? "Sending…"
						: item.status === "failed"
							? "Failed — post to retry"
							: formatSize(item.file.size),
				),
			);
			figure.append(caption);
			const remove = el("button", "attachment-remove");
			remove.type = "button";
			remove.disabled = item.status === "sending";
			remove.append(icon("close"), el("span", "visually-hidden", `Remove ${item.file.name}`));
			remove.addEventListener("click", () => {
				removeAttachment(item.id);
				ui.input.focus();
			});
			figure.append(remove);
			return figure;
		}),
	);
}

/** @param {string} mid @param {File} file */
async function uploadFile(mid, file) {
	await api(`/api/chats/${encodeURIComponent(mid)}/media`, {
		method: "POST",
		body: file,
		headers: {
			"Content-Type": file.type || "application/octet-stream",
			"X-Filename": encodeURIComponent(file.name),
		},
	});
}

/**
 * Files on the clipboard. Text wins when both are present (spreadsheets and
 * word processors put a picture of the selection next to its text), unless the
 * text is empty.
 * @param {DataTransfer | null} data
 */
function clipboardFiles(data) {
	if (!data) return [];
	const files = [...data.files];
	if (!files.length) {
		for (const item of data.items) {
			if (item.kind !== "file") continue;
			const file = item.getAsFile();
			if (file) files.push(file);
		}
	}
	if (!files.length) return [];
	if (data.getData("text/plain").trim()) return [];
	return files;
}

document.addEventListener("paste", (event) => {
	if (!state.active || ui.app.hidden || modalOpen()) return;
	const target = /** @type {HTMLElement} */ (event.target);
	// The search box and sign-in field keep normal paste behaviour.
	if (target.closest("input:not([type=file])")) return;
	const files = clipboardFiles(event.clipboardData);
	if (!files.length) return;
	event.preventDefault();
	stageFiles(files, "paste");
});

ui.input.addEventListener("keydown", (event) => {
	if (event.key === "Escape" && state.replyTo) {
		event.preventDefault();
		setReply(null);
		return;
	}
	// Backspace in an empty box takes back the last attachment.
	if (event.key === "Backspace" && !ui.input.value && attachments.length) {
		const last = attachments.at(-1);
		if (last && last.status !== "sending") {
			event.preventDefault();
			removeAttachment(last.id);
		}
		return;
	}
	if (event.key === "Enter" && !event.shiftKey) {
		event.preventDefault();
		// An Enter that confirms IME composition (Chinese, Japanese, ...) must not send.
		if (event.isComposing || event.keyCode === 229) return;
		ui.composer.requestSubmit();
	}
});

ui.composer.addEventListener("submit", async (event) => {
	event.preventDefault();
	const mid = state.active;
	const text = ui.input.value;
	if (!mid || (!text.trim() && !attachments.length) || ui.send.disabled) return;
	ui.send.disabled = true;
	ui.composer.setAttribute("aria-busy", "true");
	try {
		// Files first, in the order they were attached, then the text.
		// removeAttachment() replaces the array, so this loop keeps the original list.
		for (const item of attachments) {
			item.status = "sending";
			renderAttachments();
			try {
				await uploadFile(mid, item.file);
			} catch (error) {
				item.status = "failed";
				renderAttachments();
				throw error;
			}
			removeAttachment(item.id);
		}
		if (text.trim()) {
			const data = await api(`/api/chats/${encodeURIComponent(mid)}/messages`, {
				method: "POST",
				json: { text, ...(state.replyTo ? { replyTo: state.replyTo.ref } : {}) },
			});
			ui.input.value = "";
			setReply(null);
			if (data?.message) receive({ message: data.message, conversation: undefined, edited: false });
		}
	} catch (error) {
		showError(error);
	} finally {
		ui.send.disabled = false;
		ui.composer.removeAttribute("aria-busy");
		ui.input.focus();
	}
});

ui.fileInput.addEventListener("change", () => {
	const files = [...(ui.fileInput.files ?? [])];
	ui.fileInput.value = "";
	stageFiles(files, "pick");
});

let dragDepth = 0;
ui.thread.addEventListener("dragenter", (event) => {
	if (!state.active || !event.dataTransfer?.types.includes("Files")) return;
	dragDepth += 1;
	ui.dropHint.hidden = false;
});
ui.thread.addEventListener("dragleave", () => {
	dragDepth = Math.max(0, dragDepth - 1);
	if (!dragDepth) ui.dropHint.hidden = true;
});
ui.thread.addEventListener("dragover", (event) => {
	if (state.active && event.dataTransfer?.types.includes("Files")) event.preventDefault();
});
ui.thread.addEventListener("drop", (event) => {
	dragDepth = 0;
	ui.dropHint.hidden = true;
	const files = [...(event.dataTransfer?.files ?? [])];
	if (!files.length || !state.active) return;
	event.preventDefault();
	stageFiles(files, "drop");
});

ui.back.addEventListener("click", () => {
	navigate(null);
	/** @type {HTMLElement | null} */ (ui.chatList.querySelector(".chat-link"))?.focus();
});

// Global shortcuts: `/` searches, Alt+↑/↓ switches chats.
document.addEventListener("keydown", (event) => {
	if (modalOpen()) return;
	const target = /** @type {HTMLElement} */ (event.target);
	const typing = target.closest("input, textarea, [contenteditable]");
	if (event.key === "/" && !typing && !event.ctrlKey && !event.metaKey) {
		event.preventDefault();
		ui.filter.focus();
		ui.filter.select();
	} else if (event.altKey && (event.key === "ArrowDown" || event.key === "ArrowUp")) {
		const rows = visibleConversations();
		const index = rows.findIndex((item) => item.mid === state.active);
		const next = rows[index + (event.key === "ArrowDown" ? 1 : -1)];
		if (next) {
			event.preventDefault();
			navigate(next.mid);
		}
	}
});

// ------------------------------------------------------------- live events

/**
 * @param {{ message: Message, conversation?: Conversation, edited: boolean }} event
 */
function receive({ message, conversation, edited }) {
	if (conversation) upsertConversation(conversation);
	const result = rememberMessage(message);
	const isActive = message.chatMid === state.active;
	if (isActive) {
		if (result === "appended") appendPost(message);
		else if (result === "updated" || result === "reordered") renderThread();
		if (!message.mine) markRead();
	} else if (!message.mine && !edited) {
		const chat = state.conversations.get(message.chatMid);
		const title =
			chat && chat.name !== message.sender ? `${message.sender} · ${chat.name}` : message.sender;
		toast({
			title,
			text: message.body,
			seed: message.senderMid,
			open: () => navigate(message.chatMid),
		});
	}
	renderChatList();
}

/** @param {"connecting" | "live" | "offline"} status */
function setConnection(status) {
	ui.connection.dataset.state = status;
	ui.connection.textContent =
		status === "live"
			? state.channel
				? "Live · encrypted"
				: "Live"
			: status === "offline"
				? "Reconnecting"
				: "Connecting";
	ui.connection.title = state.channel
		? "API calls, pictures and events are encrypted between this page and the server."
		: location.protocol === "https:"
			? "Protected by HTTPS."
			: "Not encrypted.";
}

/** Live event handlers by event type; each gets the parsed event data. */
const eventHandlers = /** @type {Record<string, (data: any) => void>} */ ({
	message: (data) => receive(data),
	conversation: (data) => {
		upsertConversation(data);
		renderChatList();
	},
	removed: ({ ref, chatMid }) => {
		const log = state.messages.get(chatMid);
		if (log)
			state.messages.set(
				chatMid,
				log.filter((message) => message.ref !== ref),
			);
		if (chatMid === state.active) renderThread();
		if (state.replyTo?.ref === ref) setReply(null);
	},
	call: () => toast({ title: "Incoming call", text: "Answer it in the LINE app." }),
	notice: ({ text, level }) =>
		toast({
			title: level === "error" ? "Backend error" : "Notice",
			text,
			error: level === "error",
		}),
});

function connectEvents() {
	state.events?.close();
	const source = new EventSource("/api/events");
	state.events = source;
	const channel = state.channel;
	if (channel) {
		// Sealed events decrypt asynchronously; a queue keeps them in order.
		let queue = Promise.resolve();
		source.addEventListener("secure", (event) => {
			queue = queue
				.then(async () => {
					if (state.events !== source) return;
					const { type, data } = await channel.openEvent(event.data);
					eventHandlers[type]?.(data);
				})
				.catch(() => {
					if (state.events === source) showSignIn("The encrypted session ended. Sign in again.");
				});
		});
	} else {
		for (const [type, handler] of Object.entries(eventHandlers)) {
			source.addEventListener(type, (event) => handler(JSON.parse(event.data)));
		}
	}
	source.addEventListener("open", () => {
		channel?.resetEvents();
		setConnection("live");
		if (state.disconnected) {
			state.disconnected = false;
			void resync();
		}
	});
	source.addEventListener("error", async () => {
		setConnection("offline");
		state.disconnected = true;
		if (source.readyState !== EventSource.CLOSED) return; // The browser retries by itself.
		// A refused stream (for example an expired session) is not retried automatically.
		const signedIn = await fetch("/api/session").then(
			(response) => response.status === 204,
			() => true,
		);
		if (!signedIn) showSignIn("Your session ended. Sign in again.");
		else window.setTimeout(() => state.events === source && connectEvents(), 3000);
	});
}

/** After a reconnect, fetch what may have been missed. */
async function resync() {
	try {
		await loadState();
		renderChatList();
		if (state.active) {
			const mid = state.active;
			state.messages.delete(mid);
			await openChat(mid);
		}
	} catch (error) {
		showError(error);
	}
}

// -------------------------------------------------------------------- boot

async function start() {
	ui.signin.hidden = true;
	ui.app.hidden = false;
	setConnection("connecting");
	await loadState();
	renderChatList();
	renderHeader();
	connectEvents();
	route();
}

async function boot() {
	const config = await fetch("/api/config")
		.then((response) => response.json())
		.catch(() => ({}));
	state.encryption = config.encryption === "app" ? "app" : "none";
	state.unlock = config.unlock === "browser" ? "browser" : "none";
	ui.signinUnlock.hidden = state.unlock !== "browser";
	ui.signinPassphrase.required = state.unlock === "browser";
	if (state.encryption === "app" && !encryptionAvailable()) {
		// WebCrypto only exists on HTTPS pages and localhost.
		showSignIn(
			"This server encrypts everything, and the browser only allows that on HTTPS or localhost. Open it over HTTPS (line serve --tls-cert … --tls-key …).",
		);
		ui.signinForm.inert = true;
		return;
	}
	const params = new URLSearchParams(location.hash.slice(1));
	const token = params.get("token");
	if (location.hash) {
		// The fragment never reaches the server, but it stays in the address bar
		// and history: clear it before anything else. An old #chat= link is
		// carried over into history.state.
		history.replaceState(
			{ chat: params.get("chat") ?? routedChat() },
			"",
			`${location.pathname}${location.search}`,
		);
	}
	if (state.unlock === "browser") {
		// Nothing is resumed: a key left over from an earlier mode is dropped too.
		await forgetKey().catch(() => {});
		if (token) ui.signinToken.value = token;
		showSignIn();
		return;
	}
	if (token) {
		try {
			await signIn(token);
		} catch (error) {
			showSignIn(error instanceof Error ? error.message : String(error));
			return;
		}
	}
	const signedIn = await fetch("/api/session").then((response) => response.status === 204);
	if (signedIn && state.encryption === "app" && !state.channel) {
		const key = await loadKey().catch(() => undefined);
		if (key) state.channel = new SecureChannel(key);
	}
	if (!signedIn || (state.encryption === "app" && !state.channel)) {
		showSignIn();
		return;
	}
	try {
		await start();
	} catch (error) {
		showError(error);
	}
}

void boot();
