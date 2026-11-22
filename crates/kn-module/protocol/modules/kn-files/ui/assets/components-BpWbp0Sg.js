import { registerComponent as e } from "@kn/shell-api";
import { useApi as t } from "@kn/sdk/react";
import { useT as n } from "@kn/ui";
import { useEffect as r, useId as i, useState as a } from "react";
import { Fragment as o, jsx as s, jsxs as c } from "react/jsx-runtime";
// src/api.ts
var l = "kn-files", u = "application/vnd.api+json", d = 2 * 1024 ** 3, f = [
	"content-type",
	"x-amz-checksum-sha256",
	"if-none-match"
], p = 10, m = (e) => typeof e == "object" && !!e && !Array.isArray(e), h = (e) => m(e) ? e : {}, g = (e) => Array.isArray(e) ? e : [], _ = (e) => typeof e == "string" ? e : "", v = (e) => typeof e == "string" ? e : null, y = (e) => e.kind === "failed" && e.status === 403 && e.code === "ATTACHMENT_PARENT_NOT_EDITABLE";
function b(e) {
	if (typeof e == "string") try {
		let t = new URL(e);
		return t.protocol === "https:" || t.protocol === "http:" ? t.href : void 0;
	} catch {
		return;
	}
}
function x(e) {
	return e === "PENDING" || e === "STORED" || e === "DELETING" ? e : null;
}
function S(e) {
	let t = h(e), n = _(t.id);
	if (n === "" || t.type !== "attachments") return;
	let r = h(t.attributes), i = r.size;
	return {
		id: n,
		name: _(r.name),
		size: typeof i == "number" && Number.isFinite(i) ? i : 0,
		contentType: v(r.contentType),
		status: x(r.status),
		createdAt: _(r.createdAt),
		storedAt: v(r.storedAt)
	};
}
function C(e, t) {
	let n = h(g(t.errors)[0]);
	return {
		kind: "failed",
		status: e,
		code: typeof n.code == "string" ? n.code : void 0,
		detail: typeof n.detail == "string" ? n.detail : void 0
	};
}
async function w(e, t, n, r = {}) {
	let i;
	try {
		i = await e.moduleRoute({
			method: t,
			path: `/${e.slug}/modules/${l}${n}`,
			query: r.query ?? [],
			headers: r.body === void 0 ? { accept: u } : {
				accept: u,
				"content-type": u
			},
			...r.body === void 0 ? {} : { body: JSON.stringify(r.body) },
			...r.signal === void 0 ? {} : { signal: r.signal }
		});
	} catch {
		return {
			kind: "failed",
			status: 0,
			code: void 0,
			detail: void 0
		};
	}
	let a = {};
	try {
		a = i.body.byteLength === 0 ? {} : h(JSON.parse(new TextDecoder().decode(i.body)));
	} catch {
		a = {};
	}
	return i.status >= 200 && i.status < 300 ? {
		kind: "ok",
		value: a
	} : C(i.status, a);
}
function T(e) {
	let t = h(e.links).next;
	if (typeof t != "string") return;
	let n = t.indexOf("?");
	return n < 0 ? void 0 : [...new URLSearchParams(t.slice(n + 1)).entries()];
}
async function E(e, t, n, r) {
	let i = [], a = [
		["filter[collection]", t],
		["filter[record]", n],
		["page[size]", "100"]
	];
	for (let t = 0; t < p && a !== void 0; t++) {
		let t = await w(e, "GET", "/attachments", {
			query: a,
			signal: r
		});
		if (t.kind !== "ok") return t;
		for (let e of g(t.value.data)) {
			let t = S(e);
			t !== void 0 && i.push(t);
		}
		a = T(t.value);
	}
	return {
		kind: "ok",
		value: i
	};
}
function D(e) {
	let t = (e.type.split(";")[0] ?? "").trim().toLowerCase();
	return t === "" ? "application/octet-stream" : t;
}
async function O(e) {
	let t = await crypto.subtle.digest("SHA-256", new Uint8Array(await e.arrayBuffer()));
	return [...new Uint8Array(t)].map((e) => e.toString(16).padStart(2, "0")).join("");
}
function k(e) {
	let t = h(h(e.meta).upload), n = b(t.url);
	if (n === void 0) return;
	let r = {};
	for (let [e, n] of Object.entries(h(t.headers))) typeof n == "string" && f.includes(e.toLowerCase()) && (r[e] = n);
	return {
		url: n,
		headers: r
	};
}
async function A(e, t) {
	let n = await w(e, "POST", "/attachments", { body: { data: {
		type: "attachments",
		attributes: t
	} } });
	if (n.kind !== "ok") return n;
	let r = _(h(n.value.data).id), i = k(n.value);
	return r === "" || i === void 0 ? {
		kind: "failed",
		status: 0,
		code: void 0,
		detail: void 0
	} : {
		kind: "ok",
		value: {
			id: r,
			upload: i
		}
	};
}
async function j(e, t) {
	try {
		return (await fetch(e.url, {
			method: "PUT",
			body: t,
			headers: e.headers,
			credentials: "omit"
		})).ok;
	} catch {
		return !1;
	}
}
async function M(e, t) {
	return w(e, "POST", `/attachments/${encodeURIComponent(t)}/completions`);
}
async function N(e, t) {
	let n = await w(e, "POST", `/attachments/${encodeURIComponent(t)}/download-links`);
	if (n.kind !== "ok") return n;
	let r = b(h(h(n.value.data).attributes).url);
	return r === void 0 ? {
		kind: "failed",
		status: 0,
		code: void 0,
		detail: void 0
	} : {
		kind: "ok",
		value: r
	};
}
async function P(e, t) {
	return w(e, "DELETE", `/attachments/${encodeURIComponent(t)}`);
}
function F(e) {
	let t = [
		"KB",
		"MB",
		"GB"
	];
	if (e < 1024) return `${e} B`;
	let n = e / 1024, r = 0;
	for (; n >= 1024 && r < t.length - 1;) n /= 1024, r++;
	return `${n.toFixed(1)} ${t[r]}`;
}
// src/Attachments.tsx
var I = (e) => typeof e == "string" ? e : "";
function L({ testId: e, props: l }) {
	let u = n(), f = t(), p = i(), m = I(l.collection), h = I(l.record), [g, _] = a({ kind: "loading" }), [v, b] = a(0), [x, S] = a(!0), [C, w] = a(void 0), [T, k] = a(void 0), [L, R] = a(void 0);
	r(() => {
		if (m === "" || h === "") {
			_({
				kind: "ok",
				value: []
			});
			return;
		}
		let e = new AbortController();
		return _({ kind: "loading" }), E(f, m, h, e.signal).then((t) => {
			e.signal.aborted || _(t);
		}, () => {
			e.signal.aborted || _({
				kind: "failed",
				status: 0,
				code: void 0,
				detail: void 0
			});
		}), () => e.abort();
	}, [
		f,
		m,
		h,
		v
	]);
	let z = (e) => e.kind === "failed" ? e.detail ?? e.code ?? u("module.kn-files.error") : "", B = (e) => {
		y(e) ? S(!1) : k(z(e));
	};
	async function V(e) {
		if (k(void 0), e.size > d) k(u("module.kn-files.too-large"));
		else {
			w(u("module.kn-files.uploading", { name: e.name }));
			try {
				let t = await A(f, {
					collection: m,
					record: h,
					name: e.name,
					size: e.size,
					declaredType: D(e),
					sha256: await O(e)
				});
				if (t.kind !== "ok") {
					B(t);
					return;
				}
				if (!await j(t.value.upload, e)) {
					k(u("module.kn-files.upload-failed"));
					return;
				}
				let n = await M(f, t.value.id);
				if (n.kind !== "ok") {
					B(n);
					return;
				}
				b((e) => e + 1);
			} catch {
				k(u("module.kn-files.error"));
			} finally {
				w(void 0);
			}
		}
	}
	function H(e) {
		let t = e.target.files?.[0];
		e.target.value = "", t !== void 0 && V(t);
	}
	async function U(e) {
		k(void 0);
		let t = await N(f, e.id);
		t.kind === "ok" ? window.location.assign(t.value) : k(z(t));
	}
	async function W(e) {
		k(void 0), R(void 0);
		let t = await P(f, e.id);
		t.kind === "ok" ? b((e) => e + 1) : B(t);
	}
	return /* @__PURE__ */ c("section", {
		"data-testid": e,
		"aria-label": u("module.kn-files.title"),
		children: [
			/* @__PURE__ */ c("div", {
				"aria-live": "polite",
				children: [C !== void 0 && /* @__PURE__ */ s("p", {
					"data-testid": "kn-files-status",
					children: C
				}), T !== void 0 && /* @__PURE__ */ s("p", {
					"data-testid": "kn-files-error",
					role: "alert",
					children: T
				})]
			}),
			x && /* @__PURE__ */ c("p", { children: [
				/* @__PURE__ */ s("label", {
					htmlFor: p,
					children: u("module.kn-files.upload")
				}),
				" ",
				/* @__PURE__ */ s("input", {
					id: p,
					type: "file",
					"data-testid": "kn-files-upload",
					disabled: C !== void 0,
					onChange: H
				})
			] }),
			g.kind === "loading" && /* @__PURE__ */ s("p", { children: u("module.kn-files.loading") }),
			g.kind === "failed" && /* @__PURE__ */ s("p", {
				"data-testid": "kn-files-error",
				children: z(g)
			}),
			g.kind === "ok" && g.value.length === 0 && /* @__PURE__ */ s("p", {
				"data-testid": "kn-files-empty",
				children: u("module.kn-files.empty")
			}),
			g.kind === "ok" && g.value.length > 0 && /* @__PURE__ */ c("table", { children: [/* @__PURE__ */ s("thead", { children: /* @__PURE__ */ c("tr", { children: [
				/* @__PURE__ */ s("th", {
					scope: "col",
					children: u("module.kn-files.column.name")
				}),
				/* @__PURE__ */ s("th", {
					scope: "col",
					children: u("module.kn-files.column.size")
				}),
				/* @__PURE__ */ s("th", {
					scope: "col",
					children: u("module.kn-files.column.added")
				}),
				/* @__PURE__ */ s("th", {
					scope: "col",
					children: /* @__PURE__ */ s("span", {
						hidden: !0,
						children: u("module.kn-files.column.actions")
					})
				})
			] }) }), /* @__PURE__ */ s("tbody", { children: g.value.map((e) => /* @__PURE__ */ c("tr", {
				"data-testid": "kn-files-attachment-row",
				children: [
					/* @__PURE__ */ s("td", { children: e.name }),
					/* @__PURE__ */ s("td", { children: F(e.size) }),
					/* @__PURE__ */ s("td", { children: e.storedAt ?? e.createdAt }),
					/* @__PURE__ */ c("td", { children: [
						/* @__PURE__ */ s("button", {
							type: "button",
							"data-testid": "kn-files-download",
							onClick: () => void U(e),
							children: u("module.kn-files.download")
						}),
						x && L !== e.id && /* @__PURE__ */ s("button", {
							type: "button",
							"data-testid": "kn-files-delete",
							onClick: () => R(e.id),
							children: u("module.kn-files.delete")
						}),
						x && L === e.id && /* @__PURE__ */ c(o, { children: [/* @__PURE__ */ s("button", {
							type: "button",
							"data-testid": "kn-files-confirm-delete",
							onClick: () => void W(e),
							children: u("module.kn-files.delete.confirm", { name: e.name })
						}), /* @__PURE__ */ s("button", {
							type: "button",
							onClick: () => R(void 0),
							children: u("module.kn-files.delete.cancel")
						})] })
					] })
				]
			}, e.id)) })] })
		]
	});
}
// src/components.ts
var R = e("kn-files.attachments", L);
export { R as attachments };
