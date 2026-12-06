// WingsuitEagle's page. Everything LINE goes through Rust: `invoke` for
// commands, `listen` for events, and the `linemedia:` scheme for pictures.
const { invoke, convertFileSrc } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const $ = (id) => document.getElementById(id);
const MEDIA = convertFileSrc("", "linemedia");
const REACTIONS = [
	["NICE", "👍", "讚"],
	["LOVE", "❤️", "愛心"],
	["FUN", "😆", "好笑"],
	["AMAZING", "😲", "驚訝"],
	["SAD", "😢", "難過"],
	["OMG", "😱", "天啊"],
];
const timeFormat = new Intl.DateTimeFormat("zh-TW", { hour: "2-digit", minute: "2-digit", hour12: false });
const dayFormat = new Intl.DateTimeFormat("zh-TW", { month: "long", day: "numeric", weekday: "short" });
const shortDay = new Intl.DateTimeFormat("zh-TW", { month: "numeric", day: "numeric" });

const state = {
	me: null,
	chats: new Map(),
	active: null,
	refs: new Set(),
	/** Messages typed but not yet confirmed by LINE, by chat. */
	drafts: new Map(),
	lastDay: null,
	lastSender: null,
	replyTo: null,
	reactTarget: null,
	notify: localStorage.getItem("notify") !== "0",
	kind: localStorage.getItem("kind") ?? "all",
};

// ---- helpers ----

function el(tag, props = {}, ...children) {
	const node = document.createElement(tag);
	for (const [key, value] of Object.entries(props)) {
		if (value === undefined || value === null || value === false) continue;
		if (key === "class") node.className = value;
		else if (key === "dataset") Object.assign(node.dataset, value);
		else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
		else if (key in node && typeof value !== "string") node[key] = value;
		else node.setAttribute(key, value === true ? "" : value);
	}
	node.append(...children.filter((c) => c !== null && c !== undefined));
	return node;
}

let toastTimer;
function toast(message) {
	const box = $("toast");
	box.textContent = String(message);
	clearTimeout(toastTimer);
	toastTimer = setTimeout(() => (box.textContent = ""), 5000);
}

function show(screen) {
	for (const id of ["gate", "login", "app"]) $(id).hidden = id !== screen;
}

/** A round avatar: the profile photo, over the name's initial. */
function avatar(name, mid, picture, size) {
	let hash = 0;
	for (const ch of mid ?? "") hash = (hash * 31 + ch.charCodeAt(0)) % 360;
	const initial = [...(name || "?").trim()][0] ?? "?";
	const node = el("span", { class: size ? `avatar ${size}` : "avatar", "aria-hidden": "true" }, initial.toUpperCase());
	// Through the CSSOM: the CSP refuses style attributes.
	node.style.setProperty("--hue", String(hash));
	if (picture) {
		const img = el("img", { src: media(`p/${picture.replace(/^\/+/, "")}`), alt: "", loading: "lazy", decoding: "async" });
		img.addEventListener("error", () => img.remove(), { once: true });
		node.append(img);
	}
	return node;
}

function sameDay(a, b) {
	return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
}

function listTime(ms) {
	if (!ms) return "";
	const date = new Date(ms);
	return sameDay(date, new Date()) ? timeFormat.format(date) : shortDay.format(date);
}

const media = (path) => MEDIA + path;

/** Text with its links made clickable; links open in the browser. */
function richText(parent, text) {
	const pattern = /https?:\/\/[^\s<>"'「」（）]+/g;
	let last = 0;
	for (const match of text.matchAll(pattern)) {
		const url = match[0].replace(/[.,!?;:)\]]+$/, "");
		parent.append(text.slice(last, match.index));
		const link = el("a", { href: url }, url);
		link.addEventListener("click", (event) => {
			event.preventDefault();
			invoke("open_url", { url }).catch(toast);
		});
		parent.append(link);
		last = match.index + url.length;
	}
	parent.append(text.slice(last));
}

/** A modal yes/no question. */
function ask(title, body, ok = "確定") {
	const dialog = $("confirm");
	$("confirm-title").textContent = title;
	$("confirm-body").textContent = body;
	$("confirm-ok").textContent = ok;
	dialog.returnValue = "";
	return new Promise((resolve) => {
		dialog.addEventListener(
			"close",
			() => {
				resolve(dialog.returnValue === "ok");
				dialog.returnValue = "";
			},
			{ once: true },
		);
		dialog.showModal();
	});
}

// ---- start ----

async function boot() {
	try {
		const status = await invoke("status");
		if (!status.unlocked) return showGate(status);
		if (!status.loggedIn) return showLogin();
		return showApp();
	} catch (error) {
		show("gate");
		$("gate-error").textContent = String(error);
	}
}

// ---- unlock ----

let gateMode = "encrypted";

function showGate(status) {
	gateMode = status.file;
	const creating = gateMode !== "encrypted";
	$("gate-title").textContent = { missing: "建立工作階段", plain: "加密工作階段" }[gateMode] ?? "解鎖";
	$("gate-hint").textContent = {
		missing: "設定一組密碼來加密你的 LINE 工作階段（權杖與加密金鑰）。至少 8 個字元；忘記就無法找回。",
		plain: "這個工作階段檔案目前是明文。設定一組密碼，把它加密後再使用。",
	}[gateMode] ?? "輸入工作階段檔案的密碼。";
	$("unlock-btn").textContent = { missing: "建立", plain: "加密並解鎖" }[gateMode] ?? "解鎖";
	$("confirm-row").hidden = !creating;
	$("pass").autocomplete = creating ? "new-password" : "current-password";
	$("gate-path").textContent = status.path;
	$("gate-error").textContent = "";
	show("gate");
	$("pass").focus();
}

$("unlock-form").addEventListener("submit", async (event) => {
	event.preventDefault();
	const passphrase = $("pass").value;
	const error = $("gate-error");
	if (gateMode !== "encrypted") {
		if ([...passphrase].length < 8) return void (error.textContent = "密碼至少要 8 個字元。");
		if (passphrase !== $("pass2").value) return void (error.textContent = "兩次輸入的密碼不一樣。");
	}
	const button = $("unlock-btn");
	const label = button.textContent;
	button.disabled = true;
	button.textContent = "處理中…";
	error.textContent = "";
	try {
		const result = await invoke("unlock", { passphrase });
		$("pass").value = $("pass2").value = "";
		if (result.opened === "migrated") toast("已把工作階段檔案加密。");
		if (result.loggedIn) await showApp();
		else showLogin(result.error);
	} catch (e) {
		error.textContent = String(e);
		$("pass").select();
	} finally {
		button.disabled = false;
		button.textContent = label;
	}
});

$("choose-file").addEventListener("click", async () => {
	try {
		if (await invoke("choose_storage")) await boot();
	} catch (e) {
		$("gate-error").textContent = String(e);
	}
});

// ---- QR login ----

function showLogin(note) {
	$("login-note").hidden = !note;
	$("login-note").textContent = note ?? "";
	$("qr-box").hidden = $("pin-box").hidden = true;
	$("login-error").textContent = "";
	show("login");
	$("login-start").focus();
}

listen("login-qr", (event) => {
	$("qr").src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(event.payload.svg);
	$("qr-box").hidden = false;
	$("pin-box").hidden = true;
});

listen("login-pin", (event) => {
	$("pin").textContent = event.payload;
	$("pin-box").hidden = false;
	$("qr-box").hidden = true;
});

$("login-start").addEventListener("click", async () => {
	const start = $("login-start");
	start.disabled = $("device").disabled = true;
	$("login-cancel").hidden = false;
	$("login-error").textContent = "";
	try {
		await invoke("login_qr", { device: $("device").value });
		await showApp();
	} catch (e) {
		$("login-error").textContent = String(e);
		$("qr-box").hidden = $("pin-box").hidden = true;
	} finally {
		start.disabled = $("device").disabled = false;
		$("login-cancel").hidden = true;
	}
});

$("login-cancel").addEventListener("click", () => invoke("cancel_login"));

async function lockApp() {
	await invoke("lock_session");
	state.active = null;
	state.chats.clear();
	state.drafts.clear();
	$("chat-list").replaceChildren();
	$("messages").replaceChildren();
	await boot();
}

$("login-lock").addEventListener("click", lockApp);

// ---- chat list ----

async function showApp() {
	show("app");
	await invoke("set_notifications", { enabled: state.notify });
	$("toggle-notify").setAttribute("aria-checked", String(state.notify));
	const { me, conversations } = await invoke("chats");
	state.me = me;
	$("me-name").textContent = me.name;
	$("me-avatar").replaceWith(Object.assign(avatar(me.name, me.mid, me.picture), { id: "me-avatar" }));
	state.chats = new Map(conversations.map((c) => [c.mid, c]));
	renderList();
	if (!state.active) showEmpty();
}

function renderList() {
	const list = $("chat-list");
	const focused = document.activeElement?.closest?.("#chat-list button")?.dataset.mid;
	const filter = $("search").value.trim().toLowerCase();
	renderKinds();
	const chats = [...state.chats.values()]
		.filter((c) => state.kind === "all" || c.kind === state.kind)
		.filter((c) => !filter || c.name.toLowerCase().includes(filter))
		.sort((a, b) => b.lastActivity - a.lastActivity || a.name.localeCompare(b.name));
	list.replaceChildren(
		...chats.map((c) =>
			el(
				"li",
				{},
				el(
					"button",
					{
						type: "button",
						dataset: { mid: c.mid },
						"aria-current": c.mid === state.active ? "true" : null,
						onclick: () => openChat(c.mid),
					},
					avatar(c.name, c.mid, c.picture),
					el("span", { class: "name" }, c.name),
					el("span", { class: "time" }, listTime(c.lastActivity)),
					el("span", { class: "last" }, c.lastText ?? (c.kind === "group" ? "群組" : "")),
					c.unread ? el("span", { class: "badge", "aria-label": `${c.unread} 則未讀` }, String(c.unread)) : null,
				),
			),
		),
	);
	if (!chats.length) {
		const empty = filter ? "沒有符合的聊天" : { user: "沒有好友", group: "沒有群組" }[state.kind] ?? "沒有聊天";
		list.append(el("li", { class: "list-empty" }, empty));
	}
	if (focused) list.querySelector(`button[data-mid="${CSS.escape(focused)}"]`)?.focus();
}

/** The friends / groups filter, with unread totals. */
function renderKinds() {
	for (const button of $("kinds").querySelectorAll("button")) {
		const kind = button.dataset.kind;
		const unread = [...state.chats.values()]
			.filter((c) => kind === "all" || c.kind === kind)
			.reduce((sum, c) => sum + (c.unread || 0), 0);
		const label = { all: "全部", user: "好友", group: "群組" }[kind];
		button.setAttribute("aria-pressed", String(kind === state.kind));
		button.replaceChildren(label, unread ? el("span", { class: "badge", "aria-label": `${unread} 則未讀` }, String(unread)) : "");
	}
}

$("kinds").addEventListener("click", (event) => {
	const button = event.target.closest("button[data-kind]");
	if (!button) return;
	state.kind = button.dataset.kind;
	localStorage.setItem("kind", state.kind);
	renderList();
});

$("search").addEventListener("input", renderList);
$("search").addEventListener("keydown", (event) => {
	if (event.key === "Enter" && !event.isComposing && event.keyCode !== 229) {
		$("chat-list").querySelector("button")?.click();
	}
});

// ---- messages ----

function showEmpty() {
	$("empty").hidden = false;
	$("chat-head").hidden = $("messages").hidden = $("composer").hidden = true;
	invoke("set_viewing", { mid: null });
}

async function openChat(mid, refresh = false) {
	const chat = state.chats.get(mid);
	state.active = mid;
	clearReply();
	renderList();
	$("empty").hidden = true;
	$("chat-head").hidden = $("messages").hidden = $("composer").hidden = false;
	$("chat-name").textContent = chat?.name ?? "";
	$("chat-avatar").replaceWith(Object.assign(avatar(chat?.name, mid, chat?.picture), { id: "chat-avatar" }));
	$("chat-kind").textContent = chat?.kind === "group" ? "群組" : "";
	$("messages").replaceChildren(el("li", { class: "day" }, "載入中…"));
	invoke("set_viewing", { mid });
	try {
		const { conversation, messages } = await invoke("open_chat", { mid, refresh });
		if (state.active !== mid) return;
		state.chats.set(mid, conversation);
		renderMessages(messages);
		$("input").focus();
		await markRead(mid);
	} catch (e) {
		if (state.active === mid) $("messages").replaceChildren(el("li", { class: "day" }, `載入失敗：${e}`));
	}
}

$("reload").addEventListener("click", () => state.active && openChat(state.active, true));

async function markRead(mid) {
	const chat = state.chats.get(mid);
	if (!chat?.unread) return;
	chat.unread = 0;
	renderList();
	try {
		await invoke("mark_read", { mid });
	} catch (e) {
		console.warn("mark_read", e);
	}
}

function renderMessages(messages) {
	state.refs.clear();
	state.lastDay = null;
	state.lastSender = null;
	$("messages").replaceChildren();
	for (const message of messages) appendMessage(message, false);
	// What is still on its way stays at the bottom.
	const drafts = state.drafts.get(state.active) ?? [];
	for (const draft of drafts) appendMessage(draft, false);
	const list = $("messages");
	list.scrollTop = list.scrollHeight;
	if (!messages.length && !drafts.length) list.append(el("li", { class: "day" }, "還沒有訊息"));
}

function appendMessage(message, scroll = true) {
	if (state.refs.has(message.ref)) return;
	state.refs.add(message.ref);
	const list = $("messages");
	const nearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 120;
	const date = new Date(message.at);
	if (!state.lastDay || !sameDay(state.lastDay, date)) {
		list.append(el("li", { class: "day" }, dayFormat.format(date)));
		state.lastDay = date;
		state.lastSender = null;
	}
	const first = state.lastSender !== message.senderMid;
	state.lastSender = message.senderMid;
	list.append(messageItem(message, first));
	if (scroll && (nearBottom || message.mine)) list.scrollTop = list.scrollHeight;
}

/** One message; `first` when it starts a run from its sender. */
function messageItem(m, first = true) {
	const group = state.chats.get(m.chatMid)?.kind === "group";
	const item = el("li", { class: m.mine ? "msg mine" : "msg", dataset: { ref: m.ref } });
	if (!m.mine) {
		item.classList.add("theirs");
		if (first) item.classList.add("first");
		item.append(first ? avatar(m.sender, m.senderMid, m.senderPicture, "small") : el("span", { class: "avatar-gap" }));
		if (group && first) item.append(el("span", { class: "who" }, m.sender));
	}
	const bubble = el("div", { class: "bubble" });
	if (m.replyTo) {
		const who = m.replyTo.sender ?? "";
		bubble.append(el("span", { class: "quote" }, m.replyTo.body ? `${who}：${m.replyTo.body}` : "回覆較早的訊息"));
	}
	if (m.sticker) {
		bubble.classList.add("bare");
		const path = `s/${m.sticker.id}${m.sticker.animated ? "?animated" : ""}`;
		bubble.append(el("img", { class: "sticker", src: media(path), alt: "貼圖", loading: "lazy" }));
	} else if (m.media) {
		bubble.append(mediaContent(m, bubble));
	} else {
		richText(bubble, m.body);
	}
	const time = timeFormat.format(new Date(m.at));
	const meta = el("span", { class: "meta" }, status(m), el("span", {}, m.edited ? `${time} · 已編輯` : time));
	if (m.sending) item.classList.add("sending");
	if (m.failed) item.classList.add("failed");
	item.append(bubble, meta, actions(m));
	return item;
}

/** Above the time: a small spinner while sending, retry when it failed, else the read receipt. */
function status(m) {
	if (m.sending) return el("progress", { class: "spinner", "aria-label": "傳送中" });
	if (m.failed) {
		return el(
			"span",
			{ class: "retry" },
			el("span", { class: "error" }, "未送出"),
			el("button", { type: "button", class: "link", onclick: () => retry(m) }, "重試"),
			el("button", { type: "button", class: "link", onclick: () => discard(m) }, "刪除"),
		);
	}
	return el("span", { class: "read" }, readLabel(m.chatMid, m.readCount));
}

/** "已讀" in a 1:1 chat, "已讀 3" in a group; nothing before anyone reads. */
function readLabel(chatMid, count) {
	if (!count) return "";
	return state.chats.get(chatMid)?.kind === "group" ? `已讀 ${count}` : "已讀";
}

function mediaContent(m, bubble) {
	const src = media(`m/${m.ref}`);
	switch (m.contentType) {
		case "IMAGE": {
			bubble.classList.add("bare");
			return el(
				"button",
				{ type: "button", class: "photo-btn", "aria-label": "放大圖片", onclick: () => view(m, src) },
				el("img", { class: "photo", src, alt: m.body || "圖片", loading: "lazy" }),
			);
		}
		case "VIDEO":
			bubble.classList.add("bare");
			return el("video", { class: "photo", src, controls: true, preload: "metadata" });
		case "AUDIO":
			return el("audio", { src, controls: true, preload: "none" });
		default:
			return el("button", { type: "button", class: "file-btn", onclick: () => save(m.ref) }, `📄 ${m.body}（儲存…）`);
	}
}

function actions(m) {
	const bar = el("div", { class: "actions", role: "toolbar", "aria-label": "訊息動作" });
	if (m.id) bar.append(el("button", { type: "button", onclick: () => startReply(m) }, "回覆"));
	if (m.id) {
		bar.append(
			el(
				"button",
				{
					type: "button",
					"aria-haspopup": "menu",
					onclick: (event) => openReactions(m, event.currentTarget, event.detail === 0),
				},
				"回應",
			),
		);
	}
	if (m.media) bar.append(el("button", { type: "button", onclick: () => save(m.ref) }, "儲存"));
	if (m.mine && m.id) bar.append(el("button", { type: "button", onclick: () => unsend(m) }, "收回"));
	return bar;
}

// ---- message actions ----

function startReply(m) {
	state.replyTo = m;
	$("reply-who").textContent = m.mine ? "自己" : m.sender;
	$("reply-text").textContent = m.body;
	$("reply-bar").hidden = false;
	$("input").focus();
}

function clearReply() {
	state.replyTo = null;
	$("reply-bar").hidden = true;
}

$("reply-cancel").addEventListener("click", () => {
	clearReply();
	$("input").focus();
});

const reactMenu = $("react-menu");
$("react-items").append(
	...REACTIONS.map(([type, emoji, label]) =>
		el("button", { type: "button", "aria-label": label, title: label, onclick: () => react(type) }, emoji),
	),
);

function openReactions(m, trigger, fromKeyboard) {
	state.reactTarget = m;
	reactMenu.showPopover({ source: trigger });
	if (fromKeyboard) reactMenu.querySelector("button")?.focus();
}

async function react(type) {
	const target = state.reactTarget;
	reactMenu.hidePopover();
	if (!target) return;
	try {
		await invoke("react", { reference: target.ref, reaction: type });
		toast("已送出回應");
	} catch (e) {
		toast(e);
	}
}

async function unsend(m) {
	if (!(await ask("收回這則訊息？", "對方將看不到這則訊息。", "收回"))) return;
	try {
		await invoke("unsend", { reference: m.ref });
		document.querySelector(`.msg[data-ref="${m.ref}"]`)?.remove();
		state.refs.delete(m.ref);
		toast("已收回");
	} catch (e) {
		toast(e);
	}
}

async function save(reference) {
	try {
		if (await invoke("save_media", { reference })) toast("已儲存");
	} catch (e) {
		toast(e);
	}
}

const viewer = $("viewer");
function view(m, src) {
	$("viewer-img").src = src;
	$("viewer-img").alt = m.body || "圖片";
	viewer.dataset.ref = m.ref;
	viewer.returnValue = "";
	viewer.showModal();
}
viewer.addEventListener("close", () => {
	if (viewer.returnValue === "save") save(Number(viewer.dataset.ref));
	viewer.returnValue = "";
});

// ---- sending ----

const input = $("input");
input.addEventListener("keydown", (event) => {
	if (event.key === "Enter" && !event.shiftKey) {
		event.preventDefault();
		if (event.isComposing || event.keyCode === 229) return;
		$("composer").requestSubmit();
	}
});

// The message shows at once, marked as sending; LINE gets the messages one
// at a time, in the order they were typed.
$("composer").addEventListener("submit", (event) => {
	event.preventDefault();
	const mid = state.active;
	const text = input.value;
	if (!mid || !text.trim()) return;
	const reply = state.replyTo;
	input.value = "";
	clearReply();
	input.focus();
	const draft = {
		ref: `draft-${++draftCount}`,
		chatMid: mid,
		mine: true,
		sending: true,
		senderMid: state.me?.mid,
		sender: state.me?.name,
		at: Date.now(),
		body: text,
		replyId: reply?.id ?? null,
		replyTo: reply ? { sender: reply.mine ? "自己" : reply.sender, body: reply.body } : null,
	};
	const drafts = state.drafts.get(mid) ?? [];
	state.drafts.set(mid, [...drafts, draft]);
	if (state.active === mid) {
		if (!state.refs.size) $("messages").replaceChildren();
		appendMessage(draft);
	}
	touchChat(mid, draft.at, text);
	queue(draft);
});

let draftCount = 0;
/** One queue per chat: in order there, without a slow chat holding up the others. */
const outboxes = new Map();

function queue(draft) {
	const mid = draft.chatMid;
	const next = (outboxes.get(mid) ?? Promise.resolve()).then(() => deliver(draft));
	outboxes.set(mid, next);
	next.then(() => {
		if (outboxes.get(mid) === next) outboxes.delete(mid);
	});
}

async function deliver(draft) {
	try {
		const message = await invoke("send_text", { mid: draft.chatMid, text: draft.body, replyTo: draft.replyId });
		forget(draft);
		const node = draftNode(draft);
		if (state.refs.has(message.ref)) {
			// The live event already showed it.
			node?.remove();
		} else if (node) {
			state.refs.add(message.ref);
			node.replaceWith(messageItem(message));
		} else if (state.active === draft.chatMid) {
			appendMessage(message);
		}
		touchChat(draft.chatMid, message.at, message.body);
	} catch (e) {
		draft.sending = false;
		draft.failed = true;
		draftNode(draft)?.replaceWith(messageItem(draft));
		toast(`訊息未送出：${e}`);
	}
}

function retry(draft) {
	// It goes to the bottom, after what was sent meanwhile.
	draftNode(draft)?.remove();
	state.refs.delete(draft.ref);
	forget(draft);
	Object.assign(draft, { sending: true, failed: false, at: Date.now() });
	state.drafts.set(draft.chatMid, [...(state.drafts.get(draft.chatMid) ?? []), draft]);
	if (state.active === draft.chatMid) appendMessage(draft);
	queue(draft);
}

function discard(draft) {
	draftNode(draft)?.remove();
	forget(draft);
}

function forget(draft) {
	state.refs.delete(draft.ref);
	const left = (state.drafts.get(draft.chatMid) ?? []).filter((d) => d !== draft);
	if (left.length) state.drafts.set(draft.chatMid, left);
	else state.drafts.delete(draft.chatMid);
}

function draftNode(draft) {
	return state.active === draft.chatMid ? document.querySelector(`.msg[data-ref="${draft.ref}"]`) : null;
}

function touchChat(mid, at, text) {
	const chat = state.chats.get(mid);
	if (chat) Object.assign(chat, { lastActivity: at, lastText: text });
	renderList();
}

async function sendFiles(paths) {
	const mid = state.active;
	if (!mid) return;
	try {
		toast("傳送中…");
		const count = await invoke("send_files", { mid, paths });
		toast(count ? `已傳送 ${count} 個檔案` : "");
	} catch (e) {
		toast(e);
	}
}

$("attach").addEventListener("click", () => sendFiles(null));

// ---- pasting ----

const MAX_UPLOAD = 50 * 1024 * 1024;

/** A pasted file's name: clipboard images are often just "image.png". */
function pastedName(file, index) {
	if (file.name && file.name !== "image.png") return file.name;
	const ext = { "image/png": "png", "image/jpeg": "jpg", "image/gif": "gif", "image/webp": "webp" }[file.type] ?? "png";
	const stamp = new Date().toISOString().replace(/\D/g, "").slice(0, 14);
	return `paste-${stamp}${index ? `-${index + 1}` : ""}.${ext}`;
}

/** Shows what was pasted and sends it once confirmed. */
async function confirmPaste(files) {
	const mid = state.active;
	const dialog = $("paste");
	const urls = [];
	$("paste-to").textContent = `給 ${state.chats.get(mid)?.name ?? ""}`;
	$("paste-items").replaceChildren(
		...files.map((file, i) => {
			if (file.type.startsWith("image/")) {
				const url = URL.createObjectURL(file);
				urls.push(url);
				return el("img", { src: url, alt: pastedName(file, i) });
			}
			return el("div", { class: "file" }, `📄 ${file.name || "檔案"}（${Math.ceil(file.size / 1024)} KB）`);
		}),
	);
	dialog.returnValue = "";
	const ok = await new Promise((resolve) => {
		dialog.addEventListener("close", () => resolve(dialog.returnValue === "ok"), { once: true });
		dialog.showModal();
	});
	dialog.returnValue = "";
	$("paste-items").replaceChildren();
	for (const url of urls) URL.revokeObjectURL(url);
	if (!ok) return;
	toast("傳送中…");
	let sent = 0;
	for (const [i, file] of files.entries()) {
		if (file.size > MAX_UPLOAD) {
			toast(`${file.name || "檔案"} 超過 50 MiB。`);
			continue;
		}
		try {
			const bytes = new Uint8Array(await file.arrayBuffer());
			await invoke("send_pasted", bytes, {
				headers: { "x-chat": mid, "x-filename": encodeURIComponent(pastedName(file, i)) },
			});
			sent++;
		} catch (e) {
			toast(e);
			return;
		}
	}
	if (sent) toast(sent === 1 ? "已傳送" : `已傳送 ${sent} 個檔案`);
}

// Files or pictures on the clipboard are sent; text pastes as usual.
document.addEventListener("paste", (event) => {
	if ($("app").hidden || !state.active || document.querySelector("dialog[open]")) return;
	const files = [...(event.clipboardData?.files ?? [])];
	if (!files.length) return;
	event.preventDefault();
	confirmPaste(files);
});

window.__TAURI__.webview.getCurrentWebview().onDragDropEvent(async (event) => {
	const { type, paths } = event.payload;
	const drop = $("drop");
	if ($("app").hidden || !state.active) return;
	if (type === "enter" || type === "over") drop.hidden = false;
	else if (type === "leave") drop.hidden = true;
	else if (type === "drop") {
		drop.hidden = true;
		if (!paths?.length) return;
		const names = paths.map((p) => p.split(/[\\/]/).pop()).join("、");
		const name = state.chats.get(state.active)?.name ?? "";
		if (await ask(`傳送 ${paths.length} 個檔案給 ${name}？`, names, "傳送")) sendFiles(paths);
	}
});

// ---- live events ----

listen("message", (event) => {
	const { message, conversation } = event.payload;
	state.chats.set(conversation.mid, conversation);
	if (state.active === message.chatMid) {
		appendMessage(message);
		if (!message.mine && document.hasFocus()) markRead(message.chatMid);
	}
	renderList();
});

listen("read", (event) => {
	const { chatMid, counts } = event.payload;
	if (state.active !== chatMid) return;
	for (const { ref, readCount } of counts) {
		const label = document.querySelector(`.msg[data-ref="${ref}"] .read`);
		if (label) label.textContent = readLabel(chatMid, readCount);
	}
});

listen("notice", (event) => toast(event.payload));

window.addEventListener("focus", () => {
	if (state.active) markRead(state.active);
});

// ---- settings menu ----

const settingsMenu = $("settings-menu");
settingsMenu.addEventListener("toggle", (event) => {
	$("settings-btn").setAttribute("aria-expanded", String(event.newState === "open"));
	if (event.newState === "open" && openedByKeyboard) settingsMenu.querySelector("button")?.focus();
	openedByKeyboard = false;
});
let openedByKeyboard = false;
$("settings-btn").addEventListener("keydown", (event) => {
	if (["Enter", " ", "ArrowDown"].includes(event.key)) openedByKeyboard = true;
	if (event.key === "ArrowDown" && !settingsMenu.matches(":popover-open")) {
		event.preventDefault();
		$("settings-btn").click();
	}
});

$("toggle-notify").addEventListener("click", async (event) => {
	state.notify = !state.notify;
	localStorage.setItem("notify", state.notify ? "1" : "0");
	event.currentTarget.setAttribute("aria-checked", String(state.notify));
	await invoke("set_notifications", { enabled: state.notify });
	setTimeout(() => settingsMenu.hidePopover(), 300);
});

$("lock-btn").addEventListener("click", () => {
	settingsMenu.hidePopover();
	lockApp();
});

// Arrow keys in menus where focusgroup is not built in.
if (!("focusGroup" in HTMLElement.prototype)) {
	for (const group of document.querySelectorAll('[focusgroup~="menu"]')) {
		group.setAttribute("role", "menu");
		for (const item of group.querySelectorAll("button:not([role])")) item.setAttribute("role", "menuitem");
		group.addEventListener(
			"keydown",
			(event) => {
				const keys = group.closest(".react-menu")
					? ["ArrowRight", "ArrowLeft", "Home", "End"]
					: ["ArrowDown", "ArrowUp", "Home", "End"];
				if (!keys.includes(event.key)) return;
				const items = [...group.querySelectorAll("button")].filter((b) => !b.disabled);
				const current = items.indexOf(document.activeElement);
				if (current < 0) return;
				const next =
					event.key === "Home"
						? 0
						: event.key === "End"
							? items.length - 1
							: (current + (event.key === keys[1] ? -1 : 1) + items.length) % items.length;
				event.preventDefault();
				items[next].focus({ preventScroll: true });
			},
			true,
		);
	}
}

boot();
