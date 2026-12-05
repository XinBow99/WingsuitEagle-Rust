// @ts-check
/**
 * Markdown for chat messages, in HackMD's flavour: line breaks are kept,
 * plus GitHub tables, task lists, ~~strike~~, ==mark== and $math$.
 *
 * The page runs under Trusted Types with no policy, so nothing here produces
 * HTML strings: `parseMarkdown` builds a small tree of plain objects and
 * `renderMarkdown` turns it into DOM nodes with createElement/textContent.
 * Raw HTML in a message stays text, links are http(s)/mailto only, and images
 * become links (the page never loads pictures from other sites).
 *
 * The parser is a deliberately small subset of CommonMark. It works line by
 * line and scans inline text once per nesting level, so a hostile message
 * cannot make it slow.
 */

/**
 * @typedef {{ type: "text", text: string }
 *   | { type: "break" }
 *   | { type: "code", text: string }
 *   | { type: "math", text: string }
 *   | { type: "strong" | "em" | "del" | "mark", children: Inline[] }
 *   | { type: "link", href: string, children: Inline[], bare: boolean }} Inline
 * @typedef {{ type: "paragraph", children: Inline[] }
 *   | { type: "heading", level: number, children: Inline[] }
 *   | { type: "code", lang: string, text: string }
 *   | { type: "math", text: string }
 *   | { type: "quote", blocks: Block[] }
 *   | { type: "list", ordered: boolean, start: number, items: ListItem[] }
 *   | { type: "hr" }
 *   | { type: "table", align: Array<"left" | "center" | "right" | "">, head: Inline[][], rows: Inline[][][] }} Block
 * @typedef {{ task: boolean | null, blocks: Block[] }} ListItem
 * @typedef {{
 *   math?: (node: HTMLElement, tex: string, display: boolean) => void,
 *   code?: (node: HTMLElement, code: string, lang: string) => void,
 * }} RenderHooks
 */

/** Deeper quotes, lists and emphasis than this stay plain text. */
const MAX_DEPTH = 8;
/** Longest `<autolink>`. */
const MAX_AUTOLINK = 2048;

// ------------------------------------------------------------------ blocks

/** @param {string} text @returns {Block[]} */
export function parseMarkdown(text) {
	const lines = text.replace(/\r\n?/g, "\n").split("\n").map(expandTabs);
	return parseBlocks(lines, 0);
}

/** Leading tabs count as four spaces, as in CommonMark. @param {string} line */
function expandTabs(line) {
	let index = 0;
	let spaces = 0;
	while (index < line.length && (line[index] === " " || line[index] === "\t")) {
		spaces += line[index] === "\t" ? 4 - (spaces % 4) : 1;
		index++;
	}
	return index && line.slice(0, index).includes("\t")
		? " ".repeat(spaces) + line.slice(index)
		: line;
}

/** @param {string} line */
const isBlank = (line) => line.trim() === "";

/** @param {string} line */
function indentOf(line) {
	let count = 0;
	while (count < line.length && line[count] === " ") count++;
	return count;
}

/** @param {string} line */
function fenceOf(line) {
	const match = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(line);
	if (!match) return null;
	const fence = /** @type {string} */ (match[1]);
	const info = /** @type {string} */ (match[2]).trim();
	// A backtick fence's info string cannot contain backticks (that is inline code).
	if (fence[0] === "`" && info.includes("`")) return null;
	return { fence, lang: info.split(/\s/, 1)[0] ?? "" };
}

/** @param {string} line @param {string} fence */
function closesFence(line, fence) {
	const trimmed = line.trim();
	if (indentOf(line) > 3 || trimmed.length < fence.length) return false;
	for (const char of trimmed) if (char !== fence[0]) return false;
	return true;
}

/** @param {string} line */
const isMathStart = (line) => /^ {0,3}\$\$/.test(line);

/** @param {string} line */
function headingOf(line) {
	const match = /^ {0,3}(#{1,6})(?:[ \t]+|$)/.exec(line);
	if (!match) return null;
	let text = line.slice(match[0].length).trimEnd();
	// An optional closing run of #s, set off by a space, is not part of the text.
	let end = text.length;
	while (end > 0 && text[end - 1] === "#") end--;
	if (end === 0) text = "";
	else if (end < text.length && (text[end - 1] === " " || text[end - 1] === "\t")) {
		text = text.slice(0, end).trimEnd();
	}
	return { level: /** @type {string} */ (match[1]).length, text };
}

/** @param {string} line */
const isRule = (line) => /^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/.test(line);

/** @param {string} line */
const isQuote = (line) => /^ {0,3}>/.test(line);

/** @param {string} line */
function listMarkerOf(line) {
	const match = /^( {0,3})([-+*]|(\d{1,9})[.)])([ \t]+|$)/.exec(line);
	if (!match) return null;
	const indent = /** @type {string} */ (match[1]).length;
	const content = line.slice(match[0].length);
	// Five or more spaces after the marker start indented content: count one.
	const gap = /** @type {string} */ (match[4]).length;
	const offset = gap > 4 ? match[0].length - gap + 1 : match[0].length;
	return {
		indent,
		ordered: match[3] !== undefined,
		start: match[3] === undefined ? 1 : Number(match[3]),
		offset: content === "" ? indent + /** @type {string} */ (match[2]).length + 1 : offset,
		empty: content.trim() === "",
	};
}

/** @param {string} row */
function splitRow(row) {
	let text = row.trim();
	if (text.startsWith("|")) text = text.slice(1);
	if (text.endsWith("|") && !text.endsWith("\\|")) text = text.slice(0, -1);
	/** @type {string[]} */
	const cells = [];
	let current = "";
	for (let index = 0; index < text.length; index++) {
		const char = text[index];
		if (char === "\\" && text[index + 1] === "|") {
			current += "|";
			index++;
		} else if (char === "|") {
			cells.push(current.trim());
			current = "";
		} else {
			current += char;
		}
	}
	cells.push(current.trim());
	return cells;
}

/** @param {string} line */
function delimiterRowOf(line) {
	if (!line.includes("-")) return null;
	const cells = splitRow(line);
	/** @type {Array<"left" | "center" | "right" | "">} */
	const align = [];
	for (const cell of cells) {
		if (!/^:?-+:?$/.test(cell)) return null;
		const left = cell.startsWith(":");
		const right = cell.endsWith(":");
		align.push(left && right ? "center" : right ? "right" : left ? "left" : "");
	}
	return align;
}

/** Whether a line starts a block that ends a paragraph. @param {string} line */
function interrupts(line) {
	if (fenceOf(line) || headingOf(line) || isRule(line) || isQuote(line)) {
		return true;
	}
	const marker = listMarkerOf(line);
	return Boolean(marker && !marker.empty && (!marker.ordered || marker.start === 1));
}

/** @param {string[]} lines @param {number} depth @returns {Block[]} */
function parseBlocks(lines, depth) {
	/** @type {Block[]} */
	const blocks = [];
	// A $$ block needs a closing $$ further down; without one the line is text.
	let lastMathEnd = -1;
	lines.forEach((line, at) => {
		if (line.trimEnd().endsWith("$$")) lastMathEnd = at;
	});
	let index = 0;
	while (index < lines.length) {
		const line = /** @type {string} */ (lines[index]);
		if (isBlank(line)) {
			index++;
			continue;
		}

		const fence = fenceOf(line);
		if (fence) {
			const body = [];
			index++;
			while (
				index < lines.length &&
				!closesFence(/** @type {string} */ (lines[index]), fence.fence)
			) {
				body.push(/** @type {string} */ (lines[index]));
				index++;
			}
			index++; // the closing fence, if there is one
			blocks.push({ type: "code", lang: fence.lang, text: body.join("\n") });
			continue;
		}

		if (isMathStart(line)) {
			const first = line.trim().slice(2);
			if (first.length >= 2 && first.endsWith("$$")) {
				blocks.push({ type: "math", text: first.slice(0, -2).trim() });
				index++;
				continue;
			}
			if (lastMathEnd > index) {
				const body = first.trim() ? [first] : [];
				index++;
				while (index < lines.length) {
					const current = /** @type {string} */ (lines[index]).trimEnd();
					index++;
					if (current.endsWith("$$")) {
						if (current.slice(0, -2).trim()) body.push(current.slice(0, -2));
						break;
					}
					body.push(current);
				}
				blocks.push({ type: "math", text: body.join("\n").trim() });
				continue;
			}
		}

		const heading = headingOf(line);
		if (heading) {
			blocks.push({
				type: "heading",
				level: heading.level,
				children: parseInlines(heading.text, depth),
			});
			index++;
			continue;
		}

		if (isRule(line)) {
			blocks.push({ type: "hr" });
			index++;
			continue;
		}

		if (isQuote(line)) {
			const body = [];
			while (index < lines.length && isQuote(/** @type {string} */ (lines[index]))) {
				body.push(/** @type {string} */ (lines[index]).replace(/^ {0,3}> ?/, ""));
				index++;
			}
			blocks.push(
				depth < MAX_DEPTH
					? { type: "quote", blocks: parseBlocks(body, depth + 1) }
					: { type: "paragraph", children: [{ type: "text", text: body.join("\n") }] },
			);
			continue;
		}

		const marker = listMarkerOf(line);
		if (marker && depth < MAX_DEPTH) {
			index = parseList(lines, index, marker, depth, blocks);
			continue;
		}

		const next = lines[index + 1];
		if (line.includes("|") && next !== undefined) {
			const align = delimiterRowOf(next);
			const head = splitRow(line);
			if (align && align.length === head.length) {
				index += 2;
				/** @type {Inline[][][]} */
				const rows = [];
				while (index < lines.length) {
					const row = /** @type {string} */ (lines[index]);
					if (isBlank(row) || !row.includes("|") || interrupts(row)) break;
					const cells = splitRow(row);
					rows.push(align.map((_, column) => parseInlines(cells[column] ?? "", depth)));
					index++;
				}
				blocks.push({
					type: "table",
					align,
					head: head.map((cell) => parseInlines(cell, depth)),
					rows,
				});
				continue;
			}
		}

		const body = [line.trim()];
		index++;
		while (index < lines.length) {
			const current = /** @type {string} */ (lines[index]);
			if (isBlank(current) || interrupts(current)) break;
			body.push(current.trim());
			index++;
		}
		blocks.push({ type: "paragraph", children: parseInlines(body.join("\n"), depth) });
	}
	return blocks;
}

/**
 * @param {string[]} lines
 * @param {number} index
 * @param {NonNullable<ReturnType<typeof listMarkerOf>>} first
 * @param {number} depth
 * @param {Block[]} blocks
 * @returns {number} the index after the list
 */
function parseList(lines, index, first, depth, blocks) {
	/** @type {ListItem[]} */
	const items = [];
	while (index < lines.length) {
		const marker = listMarkerOf(/** @type {string} */ (lines[index]));
		if (!marker || marker.ordered !== first.ordered || isRule(/** @type {string} */ (lines[index])))
			break;
		// Nested content may be indented to the marker's text or, leniently, by two spaces.
		const nested = Math.min(marker.offset, marker.indent + 2);
		const body = [/** @type {string} */ (lines[index]).slice(marker.offset)];
		index++;
		while (index < lines.length) {
			const line = /** @type {string} */ (lines[index]);
			if (isBlank(line)) {
				let next = index + 1;
				while (next < lines.length && isBlank(/** @type {string} */ (lines[next]))) next++;
				if (next < lines.length && indentOf(/** @type {string} */ (lines[next])) >= nested) {
					for (; index < next; index++) body.push("");
					continue;
				}
				break;
			}
			if (indentOf(line) >= nested) {
				body.push(line.slice(nested));
				index++;
				continue;
			}
			if (listMarkerOf(line) || interrupts(line)) break;
			body.push(line.trim()); // lazy continuation of the item's paragraph
			index++;
		}
		let task = null;
		const box = /^\[([ xX])\](?:[ \t]+|$)/.exec(/** @type {string} */ (body[0]));
		if (box) {
			task = box[1] !== " ";
			body[0] = /** @type {string} */ (body[0]).slice(box[0].length);
		}
		items.push({ task, blocks: parseBlocks(body, depth + 1) });
		// A blank line between items keeps the list going.
		let next = index;
		while (next < lines.length && isBlank(/** @type {string} */ (lines[next]))) next++;
		const following =
			next < lines.length ? listMarkerOf(/** @type {string} */ (lines[next])) : null;
		if (
			next > index &&
			following &&
			following.ordered === first.ordered &&
			following.indent <= first.indent + 1
		) {
			index = next;
		}
	}
	blocks.push({ type: "list", ordered: first.ordered, start: first.start, items });
	return index;
}

// ----------------------------------------------------------------- inlines

const PUNCTUATION = /[!-/:-@[-`{-~]/;
const BARE_URL = /https?:\/\/[^\s<>"'`]+[^\s<>"'`.,;:!?)\]}*_~=]/y;
/** Emphasis delimiters, longest first. */
const DELIMITERS = /** @type {const} */ ([
	["**", "strong"],
	["__", "strong"],
	["~~", "del"],
	["==", "mark"],
	["*", "em"],
	["_", "em"],
]);

/** @param {string | undefined} char */
const isSpace = (char) => char === undefined || /\s/.test(char);
/** @param {string | undefined} char */
const isWordChar = (char) => char !== undefined && /[\p{L}\p{N}]/u.test(char);

/** @param {string} href */
function safeHref(href) {
	try {
		const url = new URL(href);
		return ["http:", "https:", "mailto:"].includes(url.protocol) ? url.href : null;
	} catch {
		return null;
	}
}

/**
 * @param {string} text
 * @param {number} depth
 * @param {boolean} [inLink] links cannot nest
 * @returns {Inline[]}
 */
export function parseInlines(text, depth, inLink = false) {
	/** @type {Inline[]} */
	const out = [];
	let buffer = "";
	const flush = () => {
		if (buffer) out.push({ type: "text", text: buffer });
		buffer = "";
	};
	/** Positions from which a search already failed, per closer. */
	const failed = /** @type {Map<string, number>} */ (new Map());
	/** @param {string} key @param {number} from @param {() => number} search */
	const find = (key, from, search) => {
		const failedFrom = failed.get(key);
		if (failedFrom !== undefined && from >= failedFrom) return -1;
		const found = search();
		if (found < 0) failed.set(key, Math.min(from, failedFrom ?? Infinity));
		return found;
	};

	/** @type {Map<number, number> | undefined} */
	let pairs;
	/** The first ">" after the last "<" looked at; shared by the "<"s before it. */
	let nextGreater = -2;

	let index = 0;
	while (index < text.length) {
		const char = /** @type {string} */ (text[index]);

		if (
			char === "\\" &&
			index + 1 < text.length &&
			PUNCTUATION.test(/** @type {string} */ (text[index + 1]))
		) {
			buffer += text[index + 1];
			index += 2;
			continue;
		}

		if (char === "\n") {
			flush();
			out.push({ type: "break" });
			index++;
			continue;
		}

		if (char === "`") {
			let run = 1;
			while (text[index + run] === "`") run++;
			const close = find(`code${run}`, index + run, () => findBacktickRun(text, index + run, run));
			if (close < 0) {
				buffer += "`".repeat(run);
				index += run;
				continue;
			}
			let code = text.slice(index + run, close).replace(/\n/g, " ");
			if (code.length > 2 && code.startsWith(" ") && code.endsWith(" ") && code.trim()) {
				code = code.slice(1, -1);
			}
			flush();
			out.push({ type: "code", text: code });
			index = close + run;
			continue;
		}

		if (
			char === "$" &&
			text[index + 1] !== "$" &&
			!isSpace(text[index + 1]) &&
			!isWordChar(text[index - 1])
		) {
			// Each search stops at the next "$", so the searches never overlap.
			const close = findMathClose(text, index + 1);
			if (close > index + 1) {
				flush();
				out.push({ type: "math", text: text.slice(index + 1, close) });
				index = close + 1;
				continue;
			}
		}

		if (!inLink && (char === "[" || (char === "!" && text[index + 1] === "["))) {
			const image = char === "!";
			pairs ??= bracketPairs(text);
			const link = parseLink(text, image ? index + 1 : index, pairs);
			if (link) {
				const href = safeHref(link.href);
				if (href) {
					flush();
					const label = image ? link.label || href : link.label;
					out.push({
						type: "link",
						href,
						bare: false,
						children:
							depth < MAX_DEPTH
								? parseInlines(label, depth + 1, true)
								: [{ type: "text", text: label }],
					});
					index = link.end;
					continue;
				}
			}
		}

		if (!inLink && char === "<") {
			if (nextGreater < index) nextGreater = text.indexOf(">", index + 1);
			const close = nextGreater;
			const inner = close > 0 && close - index <= MAX_AUTOLINK ? text.slice(index + 1, close) : "";
			const href = /[\s<]/.test(inner)
				? null
				: /^[a-z][a-z0-9+.-]*:/i.test(inner)
					? safeHref(inner)
					: /^[^@]+@[^@]+$/.test(inner)
						? safeHref(`mailto:${inner}`)
						: null;
			if (href) {
				flush();
				out.push({ type: "link", href, bare: true, children: [{ type: "text", text: inner }] });
				index = close + 1;
				continue;
			}
		}

		if (!inLink && char === "h" && !isWordChar(text[index - 1])) {
			BARE_URL.lastIndex = index;
			const match = BARE_URL.exec(text);
			const href = match ? safeHref(match[0]) : null;
			if (match && href) {
				flush();
				out.push({ type: "link", href, bare: true, children: [{ type: "text", text: match[0] }] });
				index += match[0].length;
				continue;
			}
		}

		const delimiter =
			depth < MAX_DEPTH ? DELIMITERS.find(([mark]) => text.startsWith(mark, index)) : undefined;
		if (delimiter) {
			const [mark, type] = delimiter;
			const opens =
				!isSpace(text[index + mark.length]) &&
				!(mark[0] === "_" && isWordChar(text[index - 1])) &&
				// "**" that does not close falls back to "*" below; a lone "*" next to
				// another "*" is part of a longer run.
				!(mark.length === 1 && text[index + 1] === mark);
			if (opens) {
				const close = find(mark, index + mark.length, () =>
					findEmphasisClose(text, index + mark.length, mark),
				);
				if (close > index + mark.length) {
					flush();
					out.push({
						type,
						children: parseInlines(text.slice(index + mark.length, close), depth + 1, inLink),
					});
					index = close + mark.length;
					continue;
				}
			}
			// Not emphasis here: keep one character, and let "**" retry as "*".
			buffer += char;
			index++;
			continue;
		}

		buffer += char;
		index++;
	}
	flush();
	return out;
}

/** The start of the next run of exactly `run` backticks. @param {string} text @param {number} from @param {number} run */
function findBacktickRun(text, from, run) {
	let index = text.indexOf("`", from);
	while (index >= 0) {
		let length = 1;
		while (text[index + length] === "`") length++;
		if (length === run) return index;
		index = text.indexOf("`", index + length);
	}
	return -1;
}

/**
 * The index after the code span that starts at `index`. A run of backticks
 * without a closing run is plain text, and is skipped as a whole: stepping
 * through it one backtick at a time would rescan the rest of the message.
 * @param {string} text @param {number} index
 */
function skipCode(text, index) {
	let run = 1;
	while (text[index + run] === "`") run++;
	const close = findBacktickRun(text, index + run, run);
	return close < 0 ? index + run : close + run;
}

/**
 * The closing `$` is the next one on the line, and only counts when it is not
 * after a space or before a digit. So "$5 or $10" stays text.
 * @param {string} text @param {number} from
 */
function findMathClose(text, from) {
	for (let index = from; index < text.length; index++) {
		const char = text[index];
		if (char === "\n") return -1;
		if (char === "\\") {
			index++;
			continue;
		}
		if (char === "$") {
			return !isSpace(text[index - 1]) && !/\d/.test(text[index + 1] ?? "") ? index : -1;
		}
	}
	return -1;
}

/** @param {string} text @param {number} from @param {string} mark */
function findEmphasisClose(text, from, mark) {
	for (let index = from; index < text.length; index++) {
		const char = text[index];
		if (char === "\\") {
			index++;
			continue;
		}
		if (char === "`") {
			index = skipCode(text, index) - 1;
			continue;
		}
		if (text.startsWith(mark, index) && !isSpace(text[index - 1])) {
			// In a longer run ("***") the closer is its last characters, so
			// "***both***" is strong around em.
			let end = index + mark.length;
			while (text[end] === mark[0]) end++;
			if (!(mark[0] === "_" && isWordChar(text[end]))) return end - mark.length;
			index = end - 1;
		}
	}
	return -1;
}

/**
 * The matching `]` for every `[`, found in one pass. Escaped brackets and
 * brackets inside code spans do not count.
 * @param {string} text
 */
function bracketPairs(text) {
	const pairs = /** @type {Map<number, number>} */ (new Map());
	const open = [];
	for (let index = 0; index < text.length; index++) {
		const char = text[index];
		if (char === "\\") index++;
		else if (char === "`") index = skipCode(text, index) - 1;
		else if (char === "[") open.push(index);
		else if (char === "]" && open.length) pairs.set(/** @type {number} */ (open.pop()), index);
	}
	return pairs;
}

/**
 * `[label](destination "title")` starting at `[`.
 * @param {string} text @param {number} start @param {Map<number, number>} pairs
 * @returns {{ label: string, href: string, end: number } | null}
 */
function parseLink(text, start, pairs) {
	const index = pairs.get(start);
	if (index === undefined || text[index + 1] !== "(") return null;
	const label = text.slice(start + 1, index);
	let cursor = index + 2;
	while (text[cursor] === " ") cursor++;
	let href = "";
	if (text[cursor] === "<") {
		const close = text.indexOf(">", cursor);
		if (close < 0) return null;
		href = text.slice(cursor + 1, close);
		cursor = close + 1;
	} else {
		let parens = 0;
		const begin = cursor;
		for (; cursor < text.length; cursor++) {
			const char = text[cursor];
			if (char === " " || char === "\n") break;
			if (char === "(") parens++;
			if (char === ")") {
				if (parens === 0) break;
				parens--;
			}
		}
		href = text.slice(begin, cursor);
	}
	while (text[cursor] === " ") cursor++;
	const quote = text[cursor];
	if (quote === '"' || quote === "'") {
		const close = text.indexOf(quote, cursor + 1);
		if (close < 0) return null;
		cursor = close + 1;
		while (text[cursor] === " ") cursor++;
	}
	if (text[cursor] !== ")") return null;
	return { label, href, end: cursor + 1 };
}

// ---------------------------------------------------------------- detection

/**
 * Whether the message uses any Markdown. Plain text, line breaks and bare
 * links render as before, so ordinary messages look exactly the same.
 * @param {Block[]} blocks
 */
export function hasMarkup(blocks) {
	return blocks.some(
		(block) =>
			block.type !== "paragraph" ||
			block.children.some(
				(inline) =>
					inline.type !== "text" &&
					inline.type !== "break" &&
					!(inline.type === "link" && inline.bare),
			),
	);
}

// ---------------------------------------------------------------- rendering

/**
 * @param {Block[]} blocks
 * @param {RenderHooks} [hooks]
 * @param {Document} [doc]
 * @returns {DocumentFragment}
 */
export function renderMarkdown(blocks, hooks = {}, doc = document) {
	const fragment = doc.createDocumentFragment();
	for (const block of blocks) fragment.append(renderBlock(block, hooks, doc));
	return fragment;
}

/**
 * @template {keyof HTMLElementTagNameMap} K
 * @param {Document} doc @param {K} tag @param {string} [className]
 * @returns {HTMLElementTagNameMap[K]}
 */
function make(doc, tag, className) {
	const element = doc.createElement(tag);
	if (className) element.className = className;
	return element;
}

/** @param {Block} block @param {RenderHooks} hooks @param {Document} doc @returns {Node} */
function renderBlock(block, hooks, doc) {
	switch (block.type) {
		case "paragraph": {
			const p = make(doc, "p");
			p.append(renderInlines(block.children, hooks, doc));
			return p;
		}
		case "heading": {
			// Real h1-h6 would join the page's outline; a message only looks like one.
			const heading = make(doc, "p", `md-h md-h${block.level}`);
			heading.setAttribute("role", "heading");
			heading.setAttribute("aria-level", String(Math.min(6, block.level + 2)));
			heading.append(renderInlines(block.children, hooks, doc));
			return heading;
		}
		case "code": {
			const figure = make(doc, "div", "md-code");
			const bar = make(doc, "div", "md-code-bar");
			const lang = make(doc, "span", "md-code-lang");
			lang.textContent = block.lang;
			const copy = make(doc, "button", "md-copy");
			copy.type = "button";
			copy.textContent = "Copy";
			copy.dataset.code = block.text;
			bar.append(lang, copy);
			const pre = make(doc, "pre");
			const code = make(doc, "code");
			code.textContent = block.text;
			if (block.lang) code.dataset.lang = block.lang;
			pre.append(code);
			figure.append(bar, pre);
			if (block.lang) hooks.code?.(code, block.text, block.lang);
			return figure;
		}
		case "math": {
			const div = make(doc, "div", "md-math md-math-block");
			div.textContent = `$$${block.text}$$`;
			hooks.math?.(div, block.text, true);
			return div;
		}
		case "quote": {
			const quote = make(doc, "blockquote");
			quote.append(renderMarkdown(block.blocks, hooks, doc));
			return quote;
		}
		case "list": {
			const list = make(doc, block.ordered ? "ol" : "ul");
			if (block.ordered && block.start !== 1) list.setAttribute("start", String(block.start));
			for (const item of block.items) {
				const li = make(doc, "li");
				if (item.task !== null) {
					li.className = "md-task";
					const box = make(doc, "input");
					box.type = "checkbox";
					box.checked = item.task;
					box.disabled = true;
					li.append(box);
				}
				// The item's first paragraph sits on the marker's (or checkbox's) line.
				const [first, ...rest] = item.blocks;
				if (first?.type === "paragraph") {
					li.append(renderInlines(first.children, hooks, doc));
					li.append(renderMarkdown(rest, hooks, doc));
				} else {
					li.append(renderMarkdown(item.blocks, hooks, doc));
				}
				list.append(li);
			}
			return list;
		}
		case "hr":
			return make(doc, "hr");
		case "table": {
			const wrap = make(doc, "div", "md-table");
			const table = make(doc, "table");
			const head = make(doc, "thead");
			const headRow = make(doc, "tr");
			block.head.forEach((cell, column) =>
				headRow.append(renderCell(doc, "th", cell, block.align[column], hooks)),
			);
			head.append(headRow);
			const body = make(doc, "tbody");
			for (const row of block.rows) {
				const tr = make(doc, "tr");
				row.forEach((cell, column) =>
					tr.append(renderCell(doc, "td", cell, block.align[column], hooks)),
				);
				body.append(tr);
			}
			table.append(head, body);
			wrap.append(table);
			return wrap;
		}
	}
}

/**
 * @param {Document} doc @param {"th" | "td"} tag @param {Inline[]} cell
 * @param {"left" | "center" | "right" | "" | undefined} align @param {RenderHooks} hooks
 */
function renderCell(doc, tag, cell, align, hooks) {
	const element = make(doc, tag);
	if (align) element.style.textAlign = align;
	element.append(renderInlines(cell, hooks, doc));
	return element;
}

/** @param {Inline[]} inlines @param {RenderHooks} hooks @param {Document} doc */
function renderInlines(inlines, hooks, doc) {
	const fragment = doc.createDocumentFragment();
	for (const inline of inlines) {
		switch (inline.type) {
			case "text":
				fragment.append(inline.text);
				break;
			case "break":
				fragment.append(make(doc, "br"));
				break;
			case "code": {
				const code = make(doc, "code");
				code.textContent = inline.text;
				fragment.append(code);
				break;
			}
			case "math": {
				const span = make(doc, "span", "md-math");
				span.textContent = `$${inline.text}$`;
				hooks.math?.(span, inline.text, false);
				fragment.append(span);
				break;
			}
			case "link": {
				const link = make(doc, "a");
				link.href = inline.href;
				link.target = "_blank";
				link.rel = "noopener noreferrer";
				link.title = inline.href;
				link.append(renderInlines(inline.children, hooks, doc));
				fragment.append(link);
				if (!inline.bare) {
					// Link text can say anything; show where the link really goes.
					const host = make(doc, "span", "md-link-host");
					host.textContent = ` (${hostOf(inline.href)})`;
					fragment.append(host);
				}
				break;
			}
			default: {
				const element = make(doc, inline.type);
				element.append(renderInlines(inline.children, hooks, doc));
				fragment.append(element);
			}
		}
	}
	return fragment;
}

/** @param {string} href */
function hostOf(href) {
	const url = new URL(href);
	return url.protocol === "mailto:" ? url.pathname : url.host;
}
