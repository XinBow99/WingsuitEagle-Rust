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
	/** The user's own chat folders: { id, name, mids }. */
	folders: loadFolders(),
	/** Group members, by chat, fetched once: promises of { mid, name, picture }. */
	members: new Map(),
	/** Members picked with @ in the composer: { mid, name }. */
	picked: [],
	/** The open group's announcements, newest first. */
	announcements: [],
	/** The chat this window shows alone (a chat window), else false. */
	solo: null,
	/** Chats open in windows of their own. */
	windows: new Set(),
};
const REACTION_INFO = Object.fromEntries(REACTIONS.map(([type, emoji, label]) => [type, { emoji, label }]));

function loadFolders() {
	try {
		const folders = JSON.parse(localStorage.getItem("folders") ?? "[]");
		return Array.isArray(folders)
			? folders.filter((f) => f && typeof f.id === "string" && typeof f.name === "string" && Array.isArray(f.mids))
			: [];
	} catch {
		return [];
	}
}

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

/** The library's labels for what is not text, as the page says them. */
const LABELS = {
	Image: "圖片",
	Video: "影片",
	Audio: "語音訊息",
	Sticker: "貼圖",
	File: "檔案",
	Location: "位置資訊",
	Contact: "聯絡資訊",
	Call: "通話",
	Gift: "禮物",
	Post: "貼文",
	"Rich message": "圖文訊息",
	"Flex message": "互動訊息",
	Link: "連結",
	"Encrypted message": "加密訊息（無法解密）",
};

/** "[File: a.pdf]" → "[檔案] a.pdf", "[Image]" → "[圖片]"; anything else as it is. */
function localLabel(text) {
	if (text === "[Unsent]") return "訊息已收回";
	const match = /^\[([A-Za-z ]+)(?:: ([^\]]*))?\](?: (.*))?$/s.exec(text ?? "");
	if (!match || !(match[1] in LABELS)) return text ?? "";
	const detail = [match[2], match[3]].filter(Boolean).join(" ");
	return detail ? `[${LABELS[match[1]]}] ${detail}` : `[${LABELS[match[1]]}]`;
}

function formatSize(bytes) {
	if (!bytes) return "";
	const units = ["B", "KB", "MB", "GB"];
	let size = bytes;
	let unit = 0;
	while (size >= 1024 && unit < units.length - 1) {
		size /= 1024;
		unit++;
	}
	return `${size >= 10 || unit === 0 ? Math.round(size) : size.toFixed(1)} ${units[unit]}`;
}

/** A message's text: links clickable, mentions highlighted (ours more so). */
function messageText(parent, text, mentions = []) {
	let cursor = 0;
	for (const mention of mentions) {
		const at = text.indexOf(mention.text, cursor);
		if (at < 0) continue;
		richText(parent, text.slice(cursor, at));
		parent.append(el("span", { class: mention.me ? "mention me" : "mention" }, mention.text));
		cursor = at + mention.text.length;
	}
	richText(parent, text.slice(cursor));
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
		state.solo ??= (await invoke("window_chat")) ?? false;
		const status = await invoke("status");
		// A chat window lives only while the main window is unlocked.
		if (state.solo && !(status.unlocked && status.loggedIn)) return void invoke("close_window");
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
	if (state.solo) return showSolo();
	state.windows = new Set(await invoke("open_chat_windows"));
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
	if (!kinds().some((k) => k.kind === state.kind)) state.kind = "all";
	renderKinds();
	const chats = [...state.chats.values()]
		.filter((c) => inKind(c, state.kind))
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
						title: state.windows.has(c.mid) ? "已在獨立視窗開啟" : "按兩下在獨立視窗開啟",
						onclick: () => (state.windows.has(c.mid) ? popOut(c.mid) : openChat(c.mid)),
						ondblclick: () => popOut(c.mid),
					},
					avatar(c.name, c.mid, c.picture),
					el(
						"span",
						{ class: "name" },
						c.name,
						state.windows.has(c.mid) ? el("span", { class: "windowed", "aria-label": "（在獨立視窗）" }, " ⧉") : null,
					),
					el("span", { class: "time" }, listTime(c.lastActivity)),
					el("span", { class: "last" }, listText(c)),
					c.unread || c.mentioned
						? el(
								"span",
								{ class: "badges" },
								c.mentioned ? el("span", { class: "badge mention-badge", "aria-label": "有人提及你", title: "有人提及你" }, "@") : null,
								c.unread ? el("span", { class: "badge", "aria-label": `${c.unread} 則未讀` }, String(c.unread)) : null,
							)
						: null,
				),
			),
		),
	);
	if (!chats.length) {
		const folder = folderOf(state.kind);
		const empty = filter
			? "沒有符合的聊天"
			: folder
				? "這個資料夾還沒有聊天"
				: ({ user: "沒有好友", group: "沒有群組" }[state.kind] ?? "沒有聊天");
		list.append(
			el(
				"li",
				{ class: "list-empty" },
				empty,
				folder && !filter
					? el("button", { type: "button", class: "link", onclick: () => openFolderDialog(folder) }, "加入聊天…")
					: null,
			),
		);
	}
	if (focused) list.querySelector(`button[data-mid="${CSS.escape(focused)}"]`)?.focus();
}

/** The last message in the list; one taken back shows as such. */
function listText(c) {
	return c.lastText != null ? localLabel(c.lastText) : c.kind === "group" ? "群組" : "";
}

// ---- folders ----

const folderOf = (kind) => (kind.startsWith("f:") ? state.folders.find((f) => `f:${f.id}` === kind) : undefined);

/** The filters: everything, friends, groups, then the user's folders. */
function kinds() {
	return [
		{ kind: "all", label: "全部" },
		{ kind: "user", label: "好友" },
		{ kind: "group", label: "群組" },
		...state.folders.map((f) => ({ kind: `f:${f.id}`, label: f.name, folder: f })),
	];
}

function inKind(chat, kind) {
	if (kind === "all") return true;
	if (kind === "user" || kind === "group") return chat.kind === kind;
	return folderOf(kind)?.mids.includes(chat.mid) ?? false;
}

/** The filter buttons, with unread totals. Rebuilt only when the folders change, so focus stays. */
function renderKinds() {
	const box = $("kinds");
	const all = kinds();
	if (box.children.length !== all.length || all.some((k, i) => box.children[i].dataset.kind !== k.kind)) {
		box.replaceChildren(
			...all.map((k) =>
				el("button", {
					type: "button",
					dataset: { kind: k.kind },
					title: k.folder ? "再按一次或按右鍵可編輯" : null,
				}),
			),
		);
	}
	for (const [i, k] of all.entries()) {
		const button = box.children[i];
		const unread = [...state.chats.values()].filter((c) => inKind(c, k.kind)).reduce((sum, c) => sum + (c.unread || 0), 0);
		button.setAttribute("aria-pressed", String(k.kind === state.kind));
		button.replaceChildren(
			el("span", { class: "label" }, k.label),
			unread ? el("span", { class: "badge", "aria-label": `${unread} 則未讀` }, String(unread)) : "",
		);
	}
}

function selectKind(kind) {
	state.kind = kind;
	localStorage.setItem("kind", kind);
	renderList();
	$("kinds")
		.querySelector(`[data-kind="${CSS.escape(kind)}"]`)
		?.scrollIntoView({ block: "nearest", inline: "nearest", container: "nearest" });
}

$("kinds").addEventListener("click", (event) => {
	const button = event.target.closest("button[data-kind]");
	if (!button) return;
	const folder = folderOf(button.dataset.kind);
	// A second press on the selected folder edits it.
	if (folder && button.dataset.kind === state.kind) return openFolderDialog(folder);
	selectKind(button.dataset.kind);
});

$("kinds").addEventListener("contextmenu", (event) => {
	const folder = folderOf(event.target.closest("button[data-kind]")?.dataset.kind ?? "");
	if (!folder) return;
	event.preventDefault();
	openFolderDialog(folder);
});

$("add-folder").addEventListener("click", () => openFolderDialog());

const folderDialog = $("folder-dialog");
/** The folder being edited (null for a new one), and the chats ticked. */
let editing = null;
let ticked = new Set();

function openFolderDialog(folder = null) {
	editing = folder;
	ticked = new Set(folder?.mids ?? []);
	$("folder-title").textContent = folder ? "編輯資料夾" : "新增資料夾";
	$("folder-name").value = folder?.name ?? "";
	$("folder-search").value = "";
	$("folder-delete").hidden = !folder;
	renderFolderChats();
	folderDialog.returnValue = "";
	folderDialog.showModal();
}

function renderFolderChats() {
	const filter = $("folder-search").value.trim().toLowerCase();
	const chats = [...state.chats.values()]
		.filter((c) => !filter || c.name.toLowerCase().includes(filter))
		.sort((a, b) => a.name.localeCompare(b.name));
	$("folder-chats").replaceChildren(
		...chats.map((c) => {
			const box = el("input", { type: "checkbox", checked: ticked.has(c.mid) });
			box.addEventListener("change", () => (box.checked ? ticked.add(c.mid) : ticked.delete(c.mid)));
			return el(
				"label",
				{ class: "folder-chat" },
				box,
				avatar(c.name, c.mid, c.picture, "small"),
				el("span", { class: "name" }, c.name),
				el("span", { class: "muted small" }, c.kind === "group" ? "群組" : "好友"),
			);
		}),
	);
	if (!chats.length) $("folder-chats").append(el("p", { class: "muted small" }, "沒有符合的聊天"));
}

$("folder-search").addEventListener("input", renderFolderChats);
// Enter in the search box filters; it does not save.
$("folder-search").addEventListener("keydown", (event) => {
	if (event.key === "Enter") event.preventDefault();
});

folderDialog.addEventListener("close", () => {
	const saved = folderDialog.returnValue === "save";
	folderDialog.returnValue = "";
	if (!saved) return;
	const name = $("folder-name").value.trim() || "資料夾";
	const mids = [...ticked];
	if (editing) Object.assign(editing, { name, mids });
	else {
		editing = { id: crypto.randomUUID(), name, mids };
		state.folders.push(editing);
	}
	saveFolders();
	selectKind(`f:${editing.id}`);
});

$("folder-delete").addEventListener("click", async () => {
	const folder = editing;
	if (!folder || !(await ask(`刪除資料夾「${folder.name}」？`, "只會刪除這個資料夾，裡面的聊天不受影響。", "刪除"))) return;
	state.folders = state.folders.filter((f) => f !== folder);
	saveFolders();
	folderDialog.close("deleted");
	if (state.kind === `f:${folder.id}`) selectKind("all");
	else renderList();
});

function saveFolders() {
	localStorage.setItem("folders", JSON.stringify(state.folders));
	syncMcpScope();
}

$("search").addEventListener("input", renderList);
$("search").addEventListener("keydown", (event) => {
	if (event.key === "Enter" && !event.isComposing && event.keyCode !== 229) {
		$("chat-list").querySelector("button")?.click();
	}
});

// ---- messages ----

function showEmpty() {
	$("empty").hidden = false;
	$("chat-head").hidden = $("messages").hidden = $("composer").hidden = $("announce").hidden = true;
	invoke("set_viewing", { mid: null });
}

async function openChat(mid, refresh = false) {
	const chat = state.chats.get(mid);
	state.active = mid;
	clearReply();
	closeMentions();
	state.picked = [];
	for (const pop of [readersPop, $("announce-pop")]) if (pop.matches(":popover-open")) pop.hidePopover();
	state.announcements = [];
	$("announce").hidden = true;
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
		loadAnnouncements(mid);
		await markRead(mid);
	} catch (e) {
		if (state.active === mid) $("messages").replaceChildren(el("li", { class: "day" }, `載入失敗：${e}`));
	}
}

/** A chat window: the one chat, without the list. */
async function showSolo() {
	document.documentElement.classList.add("solo");
	const { me, conversations } = await invoke("chats");
	state.me = me;
	state.chats = new Map(conversations.map((c) => [c.mid, c]));
	document.title = state.chats.get(state.solo)?.name ?? document.title;
	await openChat(state.solo);
}

/** Moves a chat into a window of its own, or brings that window forward. */
async function popOut(mid) {
	try {
		await invoke("open_chat_window", { mid });
	} catch (e) {
		return toast(e);
	}
	state.windows.add(mid);
	if (state.active === mid) {
		state.active = null;
		showEmpty();
	}
	renderList();
}

$("popout").addEventListener("click", () => state.active && popOut(state.active));

listen("chat-windows", (event) => {
	state.windows = new Set(event.payload);
	renderList();
});

listen("conversation", (event) => {
	const conversation = event.payload;
	if (!state.chats.has(conversation.mid)) return;
	state.chats.set(conversation.mid, conversation);
	renderList();
});

$("reload").addEventListener("click", () => state.active && openChat(state.active, true));

async function markRead(mid) {
	const chat = state.chats.get(mid);
	if (!chat?.unread && !chat?.mentioned) return;
	chat.unread = 0;
	chat.mentioned = false;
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
	const item = el("li", { class: m.mine ? "msg mine" : "msg", dataset: m.id ? { ref: m.ref, id: m.id } : { ref: m.ref } });
	if (!m.mine) {
		item.classList.add("theirs");
		if (first) item.classList.add("first");
		item.append(first ? avatar(m.sender, m.senderMid, m.senderPicture, "small") : el("span", { class: "avatar-gap" }));
		if (group && first) item.append(el("span", { class: "who" }, m.sender));
	}
	const bubble = el("div", { class: "bubble" });
	const time = timeFormat.format(new Date(m.at));
	if (m.unsent) {
		bubble.classList.add("unsent");
		bubble.append("訊息已收回");
		item.append(bubble, el("span", { class: "meta" }, el("span", {}, time)));
		return item;
	}
	if (m.replyTo) {
		const who = m.replyTo.sender ?? "";
		const body = m.replyTo.unsent ? "訊息已收回" : localLabel(m.replyTo.body);
		bubble.append(el("span", { class: "quote" }, body ? `${who}：${body}` : "回覆較早的訊息"));
	}
	if (m.sticker) {
		bubble.classList.add("bare");
		const path = `s/${m.sticker.id}${m.sticker.animated ? "?animated" : ""}`;
		bubble.append(el("img", { class: "sticker", src: media(path), alt: "貼圖", loading: "lazy" }));
	} else if (m.media) {
		bubble.append(mediaContent(m, bubble));
	} else {
		messageText(bubble, m.body, m.mentions);
	}
	const meta = el("span", { class: "meta" }, status(m), el("span", {}, m.edited ? `${time} · 已編輯` : time));
	if (m.sending) item.classList.add("sending");
	if (m.failed) item.classList.add("failed");
	item.append(bubble, ...[reactionsBar(m.ref, m.reactions)].filter(Boolean), meta, actions(m));
	return item;
}

/** Puts a new version of a message where the old one is, keeping its place in a run. */
function replaceMessage(m) {
	const node = document.querySelector(`.msg[data-ref="${CSS.escape(String(m.ref))}"]`);
	if (!node) return;
	node.replaceWith(messageItem(m, !node.classList.contains("theirs") || node.classList.contains("first")));
}

// ---- reactions ----

/** The reactions under a message: one chip per kind, ours pressed; a press toggles ours. */
function reactionsBar(ref, reactions) {
	if (!reactions?.length) return null;
	return el(
		"div",
		{ class: "reactions", role: "group", "aria-label": "回應" },
		...reactions.map((r) => {
			const info = REACTION_INFO[r.type];
			const who = [...(r.mine ? ["你"] : []), ...r.names].join("、");
			return el(
				"button",
				{
					type: "button",
					class: "chip",
					dataset: { type: r.type },
					"aria-pressed": String(r.mine),
					"aria-label": `${info.label} ${r.count}：${who}`,
					title: `${info.label}：${who}`,
					onclick: () => toggleReaction(ref, r.type),
				},
				`${info.emoji} ${r.count}`,
			);
		}),
	);
}

function setReactions(ref, reactions) {
	const node = document.querySelector(`.msg[data-ref="${CSS.escape(String(ref))}"]`);
	if (!node) return;
	node.querySelector(":scope > .reactions")?.remove();
	const bar = reactionsBar(ref, reactions);
	if (bar) node.querySelector(":scope > .bubble").after(bar);
}

/** Our reaction to a message, as shown. */
const myReaction = (ref) =>
	document.querySelector(`.msg[data-ref="${CSS.escape(String(ref))}"] .reactions [aria-pressed="true"]`)?.dataset.type;

/** Reacts with `type`, or takes it back if it is already ours. */
async function toggleReaction(ref, type) {
	const reaction = myReaction(ref) === type ? "UNDO" : type;
	try {
		setReactions(ref, await invoke("react", { reference: Number(ref), reaction }));
	} catch (e) {
		toast(e);
	}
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
	const label = readLabel(m.chatMid, m.readCount);
	if (!m.mine || state.chats.get(m.chatMid)?.kind !== "group") return el("span", { class: "read" }, label);
	// In a group the count opens the list of who has read it.
	return el(
		"button",
		{
			type: "button",
			class: "read",
			"aria-controls": "readers",
			"aria-expanded": "false",
			onclick: (event) => openReaders(m, event.currentTarget, event.detail === 0),
		},
		label,
	);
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
		default: {
			const name = m.fileName ?? localLabel(m.body);
			const size = formatSize(m.fileSize);
			return el(
				"button",
				{ type: "button", class: "file-btn", title: "儲存檔案…", onclick: () => save(m.ref) },
				el("span", { class: "file-icon", "aria-hidden": "true" }, "📄"),
				el("span", { class: "file-name" }, name),
				size ? el("span", { class: "file-size" }, size) : null,
			);
		}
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
	const group = state.chats.get(m.chatMid)?.kind === "group";
	if (group && m.id && m.contentType === "NONE" && !m.sticker) {
		bar.append(el("button", { type: "button", onclick: () => announceMessage(m) }, "設為公告"));
	}
	if (m.mine && m.id) bar.append(el("button", { type: "button", onclick: () => unsend(m) }, "收回"));
	return bar;
}

// ---- message actions ----

function startReply(m) {
	state.replyTo = m;
	$("reply-who").textContent = m.mine ? "自己" : m.sender;
	$("reply-text").textContent = localLabel(m.body);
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
	if (target) await toggleReaction(target.ref, type);
}

// ---- announcements ----

async function loadAnnouncements(mid) {
	if (state.chats.get(mid)?.kind !== "group") return;
	try {
		const list = await invoke("announcements", { mid });
		if (state.active !== mid) return;
		state.announcements = list;
		renderAnnouncements();
	} catch (e) {
		console.warn("announcements", e);
	}
}

const announcePop = $("announce-pop");

function renderAnnouncements() {
	const list = state.announcements;
	$("announce").hidden = !list.length;
	if (!list.length) {
		if (announcePop.matches(":popover-open")) announcePop.hidePopover();
		return;
	}
	const [newest] = list;
	$("announce-open").textContent = newest.text || "公告";
	$("announce-open").title = newest.messageId ? "跳到這則訊息" : "查看公告";
	$("announce-more").textContent = list.length > 1 ? `${list.length} ▾` : "▾";
	$("announce-more").setAttribute("aria-label", `所有公告（${list.length} 則）`);
	$("announce-list").replaceChildren(
		...list.map((a) =>
			el(
				"li",
				{},
				el("p", { class: "text" }, a.text || "公告"),
				el("p", { class: "muted small" }, `${a.creator} · ${shortDay.format(new Date(a.at))}`),
				el(
					"div",
					{ class: "row" },
					a.messageId
						? el("button", { type: "button", class: "quiet", onclick: () => jumpTo(a.messageId) }, "跳到訊息")
						: null,
					el("button", { type: "button", class: "quiet danger", onclick: () => removeAnnouncement(a) }, "移除"),
				),
			),
		),
	);
}

$("announce-open").addEventListener("click", () => {
	const [newest] = state.announcements;
	if (newest?.messageId) jumpTo(newest.messageId);
	else $("announce-more").click();
});

$("announce-more").addEventListener("click", (event) => {
	if (announcePop.matches(":popover-open")) return announcePop.hidePopover();
	announcePop.showPopover({ source: event.currentTarget });
});

announcePop.addEventListener("toggle", (event) => {
	$("announce-more").setAttribute("aria-expanded", String(event.newState === "open"));
});

/** Scrolls to a message by its LINE id and flashes it. */
function jumpTo(id) {
	if (announcePop.matches(":popover-open")) announcePop.hidePopover();
	const node = document.querySelector(`.msg[data-id="${CSS.escape(id)}"]`);
	if (!node) return toast("這則訊息不在目前載入的訊息裡。");
	const smooth = matchMedia("(prefers-reduced-motion: no-preference)").matches;
	node.scrollIntoView({ block: "center", behavior: smooth ? "smooth" : "instant" });
	node.classList.remove("flash");
	// Restart the animation if it is still running.
	void node.offsetWidth;
	node.classList.add("flash");
	node.addEventListener("animationend", () => node.classList.remove("flash"), { once: true });
}

async function announceMessage(m) {
	try {
		await invoke("announce", { reference: m.ref });
		toast("已設為公告");
		await loadAnnouncements(m.chatMid);
	} catch (e) {
		toast(e);
	}
}

async function removeAnnouncement(a) {
	const mid = state.active;
	announcePop.hidePopover();
	if (!(await ask("移除這則公告？", a.text, "移除"))) return;
	try {
		await invoke("remove_announcement", { mid, seq: a.seq });
		toast("已移除公告");
		await loadAnnouncements(mid);
	} catch (e) {
		toast(e);
	}
}

// ---- who has read a message ----

const readersPop = $("readers");
/** The message whose readers are shown: { ref, chatMid, trigger }. */
let readersFor = null;

function openReaders(m, trigger, fromKeyboard) {
	if (readersPop.matches(":popover-open")) {
		const same = readersFor?.trigger === trigger;
		readersPop.hidePopover();
		if (same) return;
	}
	readersFor = { ref: m.ref, chatMid: m.chatMid, trigger };
	$("readers-title").textContent = trigger.textContent;
	$("readers-list").replaceChildren(el("li", { class: "muted" }, "載入中…"));
	readersPop.showPopover({ source: trigger });
	trigger.setAttribute("aria-expanded", "true");
	if (fromKeyboard) $("readers-list").focus();
	loadReaders();
}

async function loadReaders() {
	const target = readersFor;
	if (!target) return;
	const list = $("readers-list");
	try {
		const people = await invoke("readers", { reference: target.ref });
		if (readersFor !== target) return;
		$("readers-title").textContent = `已讀 ${people.length} 人`;
		list.replaceChildren(
			...people.map((p) => el("li", {}, avatar(p.name, p.mid, p.picture, "small"), el("span", { class: "name" }, p.name))),
		);
		if (!people.length) list.replaceChildren(el("li", { class: "muted" }, "還沒有人讀過"));
	} catch (e) {
		if (readersFor === target) list.replaceChildren(el("li", { class: "error" }, String(e)));
	}
}

readersPop.addEventListener("toggle", (event) => {
	if (event.newState !== "closed") return;
	readersFor?.trigger.setAttribute("aria-expanded", "false");
	readersFor = null;
});

async function unsend(m) {
	if (!(await ask("收回這則訊息？", "對方將看不到這則訊息。", "收回"))) return;
	try {
		replaceMessage(await invoke("unsend", { reference: m.ref }));
		const chat = state.chats.get(m.chatMid);
		if (chat && document.querySelector("#messages > .msg:last-child")?.dataset.ref === String(m.ref)) {
			chat.lastText = "[Unsent]";
			renderList();
		}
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
	if (mentionKey(event)) return;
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
	const mentions = mentionsIn(text);
	input.value = "";
	clearReply();
	closeMentions();
	state.picked = [];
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
		mentions: mentions.map(({ text, mid }) => ({ text, mid, me: false })),
		mentionArgs: mentions.map(({ mid, start, end }) => ({ mid, start, end })),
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

// ---- mentions ----

const mentionPop = $("mention-pop");
const mentionList = $("mention-list");
/** While picking: where "@query" is in the composer (UTF-16 offsets), the choices, and the highlighted one. */
let mentionAt = null;
let mentionItems = [];
let mentionActive = 0;

function membersOf(mid) {
	if (!state.members.has(mid)) {
		const loading = invoke("members", { mid });
		loading.catch(() => state.members.delete(mid));
		state.members.set(mid, loading);
	}
	return state.members.get(mid);
}

/** Opens, updates or closes the member list as the text before the caret changes. */
async function updateMentions() {
	const mid = state.active;
	const caret = input.selectionStart;
	const before = input.value.slice(0, caret);
	const match = /(?:^|\s)@([^\s@]{0,30})$/.exec(before);
	if (state.chats.get(mid)?.kind !== "group" || caret !== input.selectionEnd || !match) return closeMentions();
	let members;
	try {
		members = await membersOf(mid);
	} catch {
		return closeMentions();
	}
	// Typing went on while the members loaded: the newer call decides.
	if (state.active !== mid || input.selectionStart !== caret || input.value.slice(0, caret) !== before) return;
	const query = match[1].toLowerCase();
	const items = members.filter((m) => m.name.toLowerCase().includes(query)).slice(0, 8);
	if (!items.length) return closeMentions();
	mentionAt = { start: caret - match[1].length - 1, end: caret };
	mentionItems = items;
	mentionActive = 0;
	mentionList.replaceChildren(
		...items.map((m, i) =>
			el(
				"li",
				{ role: "option", id: `mention-${i}`, onpointerdown: (e) => e.preventDefault(), onclick: () => pickMention(i) },
				avatar(m.name, m.mid, m.picture, "small"),
				el("span", { class: "name" }, m.name),
			),
		),
	);
	highlightMention(0);
	if (!mentionPop.matches(":popover-open")) mentionPop.showPopover({ source: input });
}

function highlightMention(index) {
	mentionActive = index;
	for (const [i, option] of [...mentionList.children].entries()) {
		option.setAttribute("aria-selected", String(i === index));
		if (i === index) option.scrollIntoView({ block: "nearest" });
	}
	input.setAttribute("aria-activedescendant", `mention-${index}`);
}

function closeMentions() {
	mentionAt = null;
	if (mentionPop.matches(":popover-open")) mentionPop.hidePopover();
	input.removeAttribute("aria-activedescendant");
}

function pickMention(index) {
	const member = mentionItems[index];
	if (!member || !mentionAt) return;
	input.setRangeText(`@${member.name} `, mentionAt.start, mentionAt.end, "end");
	if (!state.picked.some((p) => p.mid === member.mid)) state.picked.push({ mid: member.mid, name: member.name });
	closeMentions();
	input.focus();
}

/** Keys while the member list is open; true when handled. */
function mentionKey(event) {
	if (!mentionAt || event.isComposing || event.keyCode === 229) return false;
	const count = mentionItems.length;
	if (event.key === "ArrowDown") highlightMention((mentionActive + 1) % count);
	else if (event.key === "ArrowUp") highlightMention((mentionActive - 1 + count) % count);
	else if (event.key === "Enter" || event.key === "Tab") pickMention(mentionActive);
	else if (event.key === "Escape") closeMentions();
	else return false;
	event.preventDefault();
	return true;
}

/** The picked members still in `text` as "@name", in order, longest first where they overlap. */
function mentionsIn(text) {
	const found = [];
	for (const { mid, name } of state.picked) {
		const needle = `@${name}`;
		for (let at = text.indexOf(needle); at >= 0; at = text.indexOf(needle, at + needle.length)) {
			found.push({ mid, text: needle, start: at, end: at + needle.length });
		}
	}
	found.sort((a, b) => a.start - b.start || b.end - a.end);
	const mentions = [];
	for (const mention of found) {
		if (mention.start >= (mentions.at(-1)?.end ?? 0)) mentions.push(mention);
	}
	return mentions;
}

input.addEventListener("input", updateMentions);
input.addEventListener("click", updateMentions);
input.addEventListener("blur", closeMentions);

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
		const message = await invoke("send_text", {
			mid: draft.chatMid,
			text: draft.body,
			replyTo: draft.replyId,
			mentions: draft.mentionArgs.length ? draft.mentionArgs : null,
		});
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
	// The open list follows along.
	if (readersFor?.chatMid === chatMid) loadReaders();
});

listen("reactions", (event) => {
	const { chatMid, ref, reactions } = event.payload;
	if (state.active === chatMid) setReactions(ref, reactions);
});

listen("unsent", (event) => {
	const { message, conversation } = event.payload;
	if (conversation) state.chats.set(conversation.mid, conversation);
	if (state.active === message.chatMid) replaceMessage(message);
	renderList();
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

// ---- AI assistant (MCP) ----

const mcpDialog = $("mcp-dialog");
let mcp = null;

const MCP_TOOLS = {
	list_chats: "查看聊天列表",
	read_messages: "讀取訊息",
	search_messages: "搜尋訊息",
	get_chat_info: "查看聊天資訊",
	send_message: "傳送訊息",
	send_image: "傳送圖片",
	react: "回應訊息",
};
const MCP_OUTCOMES = { ok: "完成", denied: "你拒絕了", refused: "未允許", error: "失敗" };

/** The chats the chosen folders hold, for the server, which knows no folders. */
function syncMcpScope() {
	if (!mcp) return;
	const chosen = new Set(mcp.folderIds);
	const mids = [...new Set(state.folders.filter((f) => chosen.has(f.id)).flatMap((f) => f.mids))];
	invoke("mcp_update", { patch: { mids } }).catch((e) => console.error("mcp scope", e));
}

async function updateMcp(patch) {
	try {
		mcp = await invoke("mcp_update", { patch });
		renderMcp();
	} catch (e) {
		toast(e);
	}
}

/** The ⚡ YOLO chip by the menu, so YOLO is never on unnoticed. */
function renderYoloChip() {
	$("yolo-chip").hidden = !(mcp?.enabled && mcp?.yolo);
}

function renderMcp() {
	if (!mcp) return;
	renderYoloChip();
	$("mcp-enabled").checked = mcp.enabled;
	$("mcp-yolo").checked = mcp.yolo;
	$("mcp-yolo-note").hidden = !mcp.yolo;
	$("mcp-scope-box").disabled = $("mcp-perms-box").disabled = mcp.yolo;
	const status = $("mcp-state");
	status.classList.toggle("bad", Boolean(mcp.error));
	status.textContent = mcp.error
		? mcp.error
		: mcp.enabled
			? mcp.running
				? "已開啟，AI 助理可以連線。"
				: "啟動中…"
			: "";
	$("mcp-url").textContent = mcp.url;
	for (const radio of mcpDialog.querySelectorAll('[name="mcp-scope"]')) {
		radio.checked = radio.value === (mcp.scopeAll ? "all" : "folders");
	}
	const folders = $("mcp-folders");
	folders.replaceChildren(
		...(state.folders.length
			? state.folders.map((f) =>
					el(
						"label",
						{ class: "check" },
						el("input", {
							type: "checkbox",
							value: f.id,
							checked: mcp.folderIds.includes(f.id),
							disabled: mcp.scopeAll,
							onchange: (event) => {
								const ids = new Set(mcp.folderIds);
								if (event.currentTarget.checked) ids.add(f.id);
								else ids.delete(f.id);
								mcp.folderIds = [...ids];
								updateMcp({ folderIds: mcp.folderIds }).then(syncMcpScope);
							},
						}),
						`${f.name}`,
						el("span", { class: "muted small" }, `${f.mids.length} 個聊天`),
					),
				)
			: [el("p", { class: "muted small" }, "還沒有資料夾。用聊天列表上方的「＋」建立一個，再回來勾選。")]),
	);
	for (const box of mcpDialog.querySelectorAll("[data-perm]")) box.checked = mcp.perms[box.dataset.perm];
	$("mcp-image-data").checked = mcp.imageData;
	$("mcp-image-folder").textContent = mcp.imageFolder || "未設定";
	$("mcp-clear-folder").hidden = !mcp.imageFolder;
	$("mcp-strip").checked = mcp.stripLocation;
	renderTrusted();
	$("mcp-log").replaceChildren(...mcp.log.map(mcpLogItem));
	if (!mcp.log.length) $("mcp-log").append(el("li", { class: "muted" }, "還沒有任何存取。"));
}

const clock = (ms) => new Date(ms).toLocaleTimeString("zh-TW", { hour: "2-digit", minute: "2-digit" });

function renderTrusted() {
	const trusted = (mcp.trusted ?? []).filter((t) => t.until > Date.now());
	$("mcp-trusted-box").hidden = !trusted.length;
	$("mcp-trusted").replaceChildren(
		...trusted.map((t) =>
			el(
				"li",
				{},
				el("span", {}, el("strong", {}, t.chat), el("span", { class: "muted small" }, ` 到 ${clock(t.until)}`)),
				el("button", { type: "button", class: "quiet", onclick: () => revokeTrust(t.mid) }, "恢復詢問"),
			),
		),
	);
}

async function revokeTrust(mid) {
	mcp = await invoke("mcp_revoke_trust", { mid });
	renderMcp();
}

$("mcp-revoke-all").addEventListener("click", () => revokeTrust(null));

listen("mcp-auto-sent", (event) => {
	const { chat, until, yolo } = event.payload;
	toast(`AI 助理已直接傳送給 ${chat}（${yolo ? "YOLO 模式" : `免確認到 ${clock(until)}`}）`);
});

function mcpLogItem(entry) {
	const time = new Date(entry.at).toLocaleString("zh-TW", { dateStyle: "short", timeStyle: "medium" });
	const what = [MCP_TOOLS[entry.tool] ?? entry.tool, entry.chat].filter(Boolean).join(" · ");
	return el(
		"li",
		{},
		el("span", {}, el("strong", {}, what), " ", el("span", { class: `outcome-${entry.outcome}` }, MCP_OUTCOMES[entry.outcome] ?? entry.outcome)),
		el("span", { class: "muted" }, [time, entry.detail].filter(Boolean).join(" · ")),
	);
}

async function openMcpSettings() {
	settingsMenu.hidePopover();
	mcp = await invoke("mcp_get");
	renderMcp();
	if (!mcpDialog.open) mcpDialog.showModal();
}

$("mcp-open").addEventListener("click", openMcpSettings);
listen("open-mcp-settings", openMcpSettings);
listen("mcp-status", (event) => {
	mcp = event.payload;
	renderYoloChip();
	if (mcpDialog.open) renderMcp();
});
listen("mcp-activity", (event) => {
	if (!mcp) return;
	mcp.log = [event.payload, ...mcp.log].slice(0, 50);
	if (mcpDialog.open) $("mcp-log").replaceChildren(...mcp.log.map(mcpLogItem));
});

$("mcp-enabled").addEventListener("change", (event) => updateMcp({ enabled: event.currentTarget.checked }));
$("mcp-yolo").addEventListener("change", async (event) => {
	const box = event.currentTarget;
	if (!box.checked) return updateMcp({ yolo: false });
	box.checked = false;
	const ok = await ask(
		"開啟 YOLO 模式？",
		"AI 助理可以讀取你所有的聊天，並直接傳送訊息、圖片和回應，不會再先問你。每分鐘最多傳 5 次和圖片檢查仍然有效；隨時可以在這裡或系統匣關掉。",
		"開啟 YOLO",
	);
	if (ok) updateMcp({ yolo: true, enabled: true });
});
$("yolo-chip").addEventListener("click", openMcpSettings);
for (const radio of mcpDialog.querySelectorAll('[name="mcp-scope"]')) {
	radio.addEventListener("change", () => updateMcp({ scopeAll: radio.value === "all" }));
}
for (const box of mcpDialog.querySelectorAll("[data-perm]")) {
	box.addEventListener("change", () => updateMcp({ perms: { ...mcp.perms, [box.dataset.perm]: box.checked } }));
}
$("mcp-image-data").addEventListener("change", (event) => updateMcp({ imageData: event.currentTarget.checked }));
$("mcp-strip").addEventListener("change", (event) => updateMcp({ stripLocation: event.currentTarget.checked }));
$("mcp-clear-folder").addEventListener("click", () => updateMcp({ imageFolder: "" }));
$("mcp-choose-folder").addEventListener("click", async () => {
	try {
		mcp = await invoke("mcp_choose_folder");
		renderMcp();
	} catch (e) {
		toast(e);
	}
});

let copiedTimer;
function copied(message) {
	const tip = $("mcp-copied");
	clearTimeout(copiedTimer);
	tip.textContent = "";
	requestAnimationFrame(() => (tip.textContent = message));
	copiedTimer = setTimeout(() => (tip.textContent = ""), 3000);
}

async function copyMcp(withCommand) {
	try {
		const token = await invoke("mcp_token");
		const text = withCommand
			? `claude mcp add --transport http wingsuiteagle ${mcp.url} --header "Authorization: Bearer ${token}"`
			: token;
		await navigator.clipboard.writeText(text);
		copied(withCommand ? "已複製指令。" : "已複製 token。");
	} catch {
		copied("無法複製到剪貼簿。");
	}
}

$("mcp-copy-command").addEventListener("click", () => copyMcp(true));
$("mcp-copy-token").addEventListener("click", () => copyMcp(false));
$("mcp-regen").addEventListener("click", async () => {
	const ok = await ask("重新產生 token？", "目前連線的 AI 助理會失去存取權，要用新的指令重新加入。", "重新產生");
	if (!ok) return;
	try {
		await invoke("mcp_regenerate_token");
		copied("已產生新的 token，請重新複製指令。");
	} catch (e) {
		toast(e);
	}
});

// Sends the assistant asks for, one at a time.
const mcpConfirm = $("mcp-confirm");
const confirmQueue = [];
let confirming = null;
let countdown;

listen("mcp-confirm", (event) => {
	confirmQueue.push({ ...event.payload, received: Date.now() });
	if (!confirming) nextConfirm();
});

listen("mcp-confirm-closed", (event) => {
	const id = event.payload;
	const queued = confirmQueue.findIndex((r) => r.id === id);
	if (queued >= 0) confirmQueue.splice(queued, 1);
	if (confirming?.id === id) {
		// Answered already, or timed out: nothing to decide.
		confirming.closed = true;
		mcpConfirm.close("closed");
		toast("AI 助理的傳送要求已取消（逾時或已關閉存取），沒有傳送。");
	}
});

function nextConfirm() {
	confirming = confirmQueue.shift() ?? null;
	if (!confirming) return;
	const request = confirming;
	const images = request.kind === "image";
	$("mcp-confirm-title").textContent = images ? `AI 助理想傳送 ${request.images.length} 張圖片` : "AI 助理想傳送訊息";
	$("mcp-confirm-to").textContent = `傳給：${request.chat}`;
	const reply = $("mcp-confirm-reply");
	reply.hidden = !request.replyTo;
	if (request.replyTo) reply.textContent = `回覆 ${request.replyTo.sender}：${request.replyTo.body}`;
	const box = $("mcp-confirm-images");
	box.hidden = !images;
	box.replaceChildren(
		...(images
			? request.images.map((image) =>
					el("figure", {}, el("img", { src: image.src, alt: image.name }), el("figcaption", { class: "small muted" }, `${image.name} · ${formatSize(image.size)}`)),
				)
			: []),
	);
	const hasText = request.text != null;
	$("mcp-confirm-field").hidden = !hasText;
	$("mcp-confirm-label").textContent = images ? "附加文字（可以修改）" : "訊息內容（可以修改）";
	$("mcp-confirm-text").value = request.text ?? "";
	const notes = [];
	if (request.mentions?.length) notes.push(`會提及：${request.mentions.map((n) => `@${n}`).join("、")}`);
	if (images) {
		notes.push(
			!request.stripped
				? "注意：不會移除照片裡的位置資訊。"
				: request.locationFound
					? "已移除照片裡的位置資訊。"
					: "照片裡沒有位置資訊。",
		);
	}
	$("mcp-confirm-note").textContent = notes.join(" ");
	$("mcp-approve").textContent = images ? `傳送 ${request.images.length} 張` : "傳送";
	trustMinutes.value = localStorage.getItem("mcpTrustMinutes") ?? "15";
	labelTrust();

	const seconds = request.timeout ?? 60;
	const deadline = request.received + seconds * 1000;
	const bar = $("mcp-countdown");
	bar.max = seconds;
	const tick = () => {
		const left = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
		bar.value = left;
		$("mcp-countdown-label").textContent = `${left} 秒內沒有回應就自動拒絕`;
	};
	tick();
	clearInterval(countdown);
	countdown = setInterval(tick, 1000);
	mcpConfirm.returnValue = "";
	mcpConfirm.showModal();
}

const trustMinutes = $("mcp-trust-minutes");
function labelTrust() {
	const option = trustMinutes.selectedOptions[0];
	$("mcp-trust").textContent = `傳送，${option?.textContent ?? ""}內免確認`;
}
trustMinutes.addEventListener("change", () => {
	localStorage.setItem("mcpTrustMinutes", trustMinutes.value);
	labelTrust();
});

mcpConfirm.addEventListener("close", () => {
	clearInterval(countdown);
	const request = confirming;
	if (request && !request.closed) {
		const trust = mcpConfirm.returnValue === "trust";
		const approve = trust || mcpConfirm.returnValue === "approve";
		const text = request.text != null ? $("mcp-confirm-text").value : null;
		invoke("mcp_decide", { id: request.id, approve, text, trustMinutes: trust ? Number(trustMinutes.value) : null }).catch((e) => console.error("mcp decide", e));
		if (approve && request.kind === "text" && !text.trim()) toast("內容是空的，沒有傳送。");
	}
	confirming = null;
	nextConfirm();
});

invoke("window_chat")
	.then((solo) => (solo ? null : invoke("mcp_get")))
	.then((view) => {
		if (!view) return;
		mcp = view;
		renderYoloChip();
		syncMcpScope();
	})
	.catch((e) => console.error("mcp", e));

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
