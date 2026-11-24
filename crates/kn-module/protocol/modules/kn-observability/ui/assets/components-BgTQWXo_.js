import { registerComponent as e, useNavigation as t } from "@kn/shell-api";
import { useApi as n } from "@kn/sdk/react";
import { useT as r } from "@kn/ui";
import { Fragment as i, useCallback as a, useEffect as o, useId as s, useState as c } from "react";
import { Fragment as l, jsx as u, jsxs as d } from "react/jsx-runtime";
// src/api.ts
var f = "kn-observability", p = /^[0-9a-f]{32}$/, m = /^[0-9a-f]{16}$/;
function h(e) {
	if (typeof e != "string") return;
	let t = e.toLowerCase();
	return p.test(t) && !/^0+$/.test(t) ? t : void 0;
}
function g(e) {
	return typeof e == "string" && m.test(e) ? e : void 0;
}
var _ = (e) => typeof e == "object" && !!e && !Array.isArray(e), v = (e) => typeof e == "string" ? e : "", y = (e) => typeof e == "string" ? e : null, b = (e) => typeof e == "number" && Number.isFinite(e) ? e : 0, x = (e) => _(e) ? e : {}, S = (e) => Array.isArray(e) ? e : [];
function C(e, t) {
	let n = h(t.traceId);
	if (n !== void 0) return {
		id: v(e),
		traceId: n,
		startedAt: v(t.startedAt),
		durationMs: b(t.durationMs),
		method: v(t.method),
		path: v(t.path),
		route: v(t.route),
		status: typeof t.status == "number" ? t.status : null,
		user: y(t.user),
		requestId: y(t.requestId)
	};
}
function w(e) {
	let t = x(e), n = g(t.spanId);
	if (n !== void 0) return {
		spanId: n,
		parentSpanId: g(t.parentSpanId) ?? null,
		name: v(t.name),
		service: v(t.service),
		kind: v(t.kind),
		startedAt: v(t.startedAt),
		durationMs: b(t.durationMs),
		status: v(t.status),
		attributes: x(t.attributes)
	};
}
function ee(e, t) {
	return {
		id: v(e),
		timestamp: v(t.timestamp),
		level: y(t.level),
		service: y(t.service),
		message: v(t.message),
		traceId: h(t.traceId),
		attributes: x(t.attributes)
	};
}
function te(e) {
	let t = x(e.links).next;
	if (typeof t != "string") return;
	let n = t.indexOf("?");
	return n < 0 ? [] : [...new URLSearchParams(t.slice(n + 1)).entries()];
}
function ne(e) {
	let t = S(e.errors)[0];
	return _(t) && typeof t.code == "string" ? t.code : void 0;
}
function re(e) {
	let t = x(x(S(e.errors)[0]).meta).maxHours;
	return typeof t == "number" && Number.isInteger(t) && t > 0 ? t : void 0;
}
async function T(e, t, n, r) {
	let i = await e.moduleRoute({
		method: "GET",
		path: `/${e.slug}/modules/${f}${t}`,
		query: n,
		headers: { accept: "application/vnd.api+json" },
		...r === void 0 ? {} : { signal: r }
	}), a = {};
	try {
		a = x(JSON.parse(new TextDecoder().decode(i.body)));
	} catch {
		a = {};
	}
	if (i.status >= 200 && i.status < 300) return {
		kind: "ok",
		value: a
	};
	let o = ne(a);
	if (i.status === 404) return { kind: "not-found" };
	if (i.status === 424 && o === "TELEMETRY_UNAVAILABLE") return { kind: "unavailable" };
	let s = re(a);
	return s === void 0 ? {
		kind: "failed",
		code: o,
		status: i.status
	} : {
		kind: "failed",
		code: o,
		status: i.status,
		maxHours: s
	};
}
function ie(e, t) {
	let n = [];
	for (let r of S(e.data)) {
		let e = t(x(r).id, x(x(r).attributes));
		e !== void 0 && n.push(e);
	}
	let r = x(e.meta).sampleRatio;
	return {
		rows: n,
		next: te(e),
		sampleRatio: typeof r == "number" ? r : 1
	};
}
async function ae(e, t, n) {
	let r = await T(e, "/requests", t, n);
	return r.kind === "ok" ? {
		kind: "ok",
		value: ie(r.value, C)
	} : r;
}
async function oe(e, t, n) {
	let r = await T(e, "/logs", t, n);
	return r.kind === "ok" ? {
		kind: "ok",
		value: ie(r.value, ee)
	} : r;
}
async function se(e, t, n) {
	let r = await T(e, `/requests/${t}`, [], n);
	if (r.kind !== "ok") return r;
	let i = x(x(r.value.data).attributes), a = [];
	for (let e of S(i.entries)) {
		let t = C(x(e).id, x(e));
		t !== void 0 && a.push(t);
	}
	let o = [];
	for (let e of S(i.spans)) {
		let t = w(e);
		t !== void 0 && o.push(t);
	}
	return {
		kind: "ok",
		value: {
			traceId: t,
			entries: a,
			spans: o
		}
	};
}
// src/state.ts
var ce = [
	"1h",
	"6h",
	"24h",
	"7d"
], E = [
	"1h",
	"6h",
	"24h",
	"7d",
	"30d"
], le = {
	"1h": 1,
	"6h": 6,
	"24h": 24,
	"7d": 168,
	"30d": 720
}, D = "kn-observability:url", O = "kn-observability:refresh";
function k(e) {
	let t = new URLSearchParams(window.location.search), n = {};
	for (let r of e) n[r] = t.get(r) ?? "";
	return n;
}
function ue(e, t, n) {
	return e.every((e) => t[e] === n[e]);
}
function A(e) {
	let [t, n] = c(() => k(e)), r = e.join(",");
	return o(() => {
		let t = () => n((t) => {
			let n = k(e);
			return ue(e, t, n) ? t : n;
		});
		return window.addEventListener(D, t), window.addEventListener("popstate", t), t(), () => {
			window.removeEventListener(D, t), window.removeEventListener("popstate", t);
		};
	}, [r]), [t, a((e) => {
		let t = new URL(window.location.href);
		for (let [n, r] of Object.entries(e)) r === void 0 || r === "" ? t.searchParams.delete(n) : t.searchParams.set(n, r);
		window.history.replaceState(window.history.state, "", t), window.dispatchEvent(new Event(D));
	}, [])];
}
function j() {
	let [e, t] = c(0);
	return o(() => {
		let e = () => t((e) => e + 1);
		return window.addEventListener(O, e), () => window.removeEventListener(O, e);
	}, []), e;
}
function de() {
	window.dispatchEvent(new Event(O));
}
function M(e, t, n, r = Date.now, i = ce, a = "1h") {
	if (e === "custom") {
		let e = [], r = Date.parse(t), i = Date.parse(n);
		return Number.isFinite(r) && e.push(["filter[from]", new Date(r).toISOString()]), Number.isFinite(i) && e.push(["filter[to]", new Date(i).toISOString()]), e;
	}
	let o = le[i.includes(e) ? e : a], s = r();
	return [["filter[from]", (/* @__PURE__ */ new Date(s - o * 36e5)).toISOString()], ["filter[to]", new Date(s).toISOString()]];
}
// src/metrics.ts
var N = [
	"range",
	"from",
	"to",
	"route",
	"method"
], fe = "kn-observability.requests", pe = /^[a-z0-9][a-z0-9._-]{0,199}$/, P = [
	"GET",
	"HEAD",
	"POST",
	"PUT",
	"PATCH",
	"DELETE",
	"OPTIONS",
	"_OTHER"
], me = 864e5;
function F(e) {
	return typeof e == "string" && pe.test(e) ? e : void 0;
}
function I(e) {
	return typeof e == "string" && P.includes(e) ? e : void 0;
}
function L(e, t) {
	return typeof t == "string" && e.includes(t) ? t : void 0;
}
function R(e, t, n) {
	if (!Array.isArray(t)) return n;
	let r = [];
	for (let n of t) {
		let t = L(e, n);
		t !== void 0 && !r.includes(t) && r.push(t);
	}
	return r.length === 0 ? n : r;
}
function z(e, t = Date.now) {
	let n = M(e.range === "" ? "24h" : e.range, e.from, e.to, t, E, "24h"), r = F(e.route);
	r !== void 0 && n.push(["filter[route]", r]);
	let i = I(e.method);
	return i !== void 0 && n.push(["filter[method]", i]), n;
}
var B = [
	"requests",
	"client-errors",
	"server-errors",
	"auth-failures",
	"rate-limited",
	"latency"
], V = [
	"p50",
	"p95",
	"p99"
], he = [
	"requests-per-second",
	"count",
	"ms"
], H = (e) => typeof e == "number" && Number.isFinite(e) && e >= 0 ? Math.round(e) : 0, U = (e) => typeof e == "number" && Number.isFinite(e) ? e : null, ge = (e) => typeof e == "string" && Number.isFinite(Date.parse(e)) ? new Date(Date.parse(e)).toISOString() : void 0;
function _e(e) {
	let t = x(e);
	return {
		avg: U(t.avg),
		p50: U(t.p50),
		p95: U(t.p95),
		p99: U(t.p99)
	};
}
function ve(e) {
	let t = x(e.meta), n = t.sampleRatio;
	return {
		sampleRatio: typeof n == "number" && n >= 0 && n <= 1 ? n : 1,
		from: ge(t.from),
		to: ge(t.to)
	};
}
function W(e, t) {
	return e.kind === "ok" ? {
		kind: "ok",
		value: t(e.value)
	} : e.kind === "failed" && e.status === 424 ? { kind: "unavailable" } : e;
}
async function ye(e, t, n) {
	return W(await T(e, "/metrics/summary", t, n), (e) => {
		let t = x(x(e.data).attributes);
		return {
			requests: H(t.requests),
			clientErrors: H(t.clientErrors),
			serverErrors: H(t.serverErrors),
			errorRate: U(t.errorRate),
			authFailures: H(t.authFailures),
			rateLimited: H(t.rateLimited),
			latencyMs: _e(t.latencyMs),
			meta: ve(e)
		};
	});
}
function be(e) {
	let t = x(x(e).attributes), n = L(B, t.metric), r = L(he, t.unit);
	if (n === void 0 || r === void 0) return;
	let i = [];
	for (let e of S(t.points)) {
		if (!_(e)) continue;
		let t = Date.parse(typeof e.at == "string" ? e.at : "");
		Number.isFinite(t) && i.push({
			at: t,
			value: U(e.value)
		});
	}
	return i.sort((e, t) => e.at - t.at), {
		metric: n,
		quantile: L(V, t.quantile) ?? null,
		unit: r,
		stepSeconds: H(t.stepSeconds),
		points: i
	};
}
async function xe(e, t, n) {
	return W(await T(e, "/metrics/series", t, n), (e) => {
		let t = [];
		for (let n of S(e.data)) {
			let e = be(n);
			e !== void 0 && t.push(e);
		}
		return t;
	});
}
function Se(e) {
	let t = [];
	for (let [n, r] of Object.entries(x(e))) {
		let e = /^[45][0-9]{2}$/.test(n) ? Number(n) : void 0;
		e !== void 0 && H(r) > 0 && t.push([e, H(r)]);
	}
	return t.sort((e, t) => e[0] - t[0]);
}
function Ce(e) {
	let t = x(x(e).attributes), n = I(t.method), r = t.route === null ? null : F(t.route);
	if (n !== void 0 && r !== void 0) return {
		id: `${n} ${r ?? "-"}`,
		route: r,
		method: n,
		requests: H(t.requests),
		clientErrors: H(t.clientErrors),
		serverErrors: H(t.serverErrors),
		errorRate: U(t.errorRate),
		statuses: Se(t.statuses),
		latencyMs: _e(t.latencyMs)
	};
}
async function we(e, t, n) {
	return W(await T(e, "/metrics/endpoints", t, n), (e) => {
		let t = [];
		for (let n of S(e.data)) {
			let e = Ce(n);
			e !== void 0 && t.push(e);
		}
		let n = x(e.meta).total;
		return {
			rows: t,
			total: typeof n == "number" ? H(n) : t.length,
			meta: ve(e)
		};
	});
}
function Te(e, t, n, r = Date.now) {
	let i = I(e.method), a = e.route === null ? null : F(e.route);
	if (i === void 0 || a === void 0) return;
	let o = t.to === void 0 ? r() : Date.parse(t.to), s = t.from === void 0 ? NaN : Date.parse(t.from), c = Number.isFinite(s) ? Math.max(s, o - me) : o - me, l = new URLSearchParams();
	return l.set("range", "custom"), l.set("from", new Date(c).toISOString()), l.set("to", new Date(o).toISOString()), a !== null && l.set("route", a), l.set("method", i), n && l.set("status", e.clientErrors > e.serverErrors ? "4xx" : "5xx"), Object.fromEntries(l.entries());
}
// src/RangeControl.tsx
function Ee({ range: e, from: t, to: n, onChange: i }) {
	let a = r(), o = s(), c = e === "" ? "1h" : e;
	return /* @__PURE__ */ d("fieldset", {
		"data-testid": "kn-observability-range",
		children: [
			/* @__PURE__ */ u("label", {
				htmlFor: `${o}-range`,
				children: a("module.kn-observability.range.label")
			}),
			/* @__PURE__ */ d("select", {
				id: `${o}-range`,
				value: c,
				onChange: (e) => i({ range: e.target.value }),
				children: [ce.map((e) => /* @__PURE__ */ u("option", {
					value: e,
					children: a(`module.kn-observability.range.${e}`)
				}, e)), /* @__PURE__ */ u("option", {
					value: "custom",
					children: a("module.kn-observability.range.custom")
				})]
			}),
			c === "custom" && /* @__PURE__ */ d(l, { children: [
				/* @__PURE__ */ u("label", {
					htmlFor: `${o}-from`,
					children: a("module.kn-observability.range.from")
				}),
				/* @__PURE__ */ u("input", {
					id: `${o}-from`,
					type: "datetime-local",
					value: t,
					onChange: (e) => i({ from: e.target.value })
				}),
				/* @__PURE__ */ u("label", {
					htmlFor: `${o}-to`,
					children: a("module.kn-observability.range.to")
				}),
				/* @__PURE__ */ u("input", {
					id: `${o}-to`,
					type: "datetime-local",
					value: n,
					onChange: (e) => i({ to: e.target.value })
				})
			] })
		]
	});
}
function G({ kind: e }) {
	let t = r();
	return e === "unavailable" ? /* @__PURE__ */ u("p", {
		"data-testid": "kn-observability-unavailable",
		children: t("module.kn-observability.unavailable")
	}) : e === "not-found" ? /* @__PURE__ */ u("p", {
		"data-testid": "kn-observability-not-found",
		children: t("module.kn-observability.not-found")
	}) : /* @__PURE__ */ u("p", {
		"data-testid": "kn-observability-error",
		children: t("module.kn-observability.error")
	});
}
function De({ values: e }) {
	let t = r(), n = Object.entries(e);
	return /* @__PURE__ */ u("dl", {
		"aria-label": t("module.kn-observability.attributes"),
		children: n.map(([e, t]) => /* @__PURE__ */ d("div", { children: [/* @__PURE__ */ u("dt", { children: e }), /* @__PURE__ */ u("dd", { children: typeof t == "string" ? t : JSON.stringify(t) })] }, e))
	});
}
// src/useList.ts
function K(e, t, n) {
	let [r, i] = c({ kind: "loading" });
	return o(() => {
		let n = new AbortController();
		return i({ kind: "loading" }), e(t(), n.signal).then((e) => {
			n.signal.aborted || i(e);
		}, () => {
			n.signal.aborted || i({ kind: "unavailable" });
		}), () => n.abort();
	}, [n]), r;
}
function q(e, t, n) {
	let [r, i] = c({ kind: "loading" });
	return o(() => {
		let n = new AbortController();
		return i({ kind: "loading" }), e(t(), n.signal).then((e) => {
			n.signal.aborted || i(e);
		}, () => {
			n.signal.aborted || i({ kind: "unavailable" });
		}), () => n.abort();
	}, [n]), r;
}
// src/MetricSummary.tsx
var Oe = [
	"requests",
	"errorRate",
	"clientErrors",
	"serverErrors",
	"authFailures",
	"rateLimited",
	"avg",
	"p50",
	"p95",
	"p99"
], J = (e) => e.toLocaleString("en"), ke = (e) => e === null ? "—" : `${e.toLocaleString("en", { maximumFractionDigits: 1 })} ms`, Ae = (e) => e === null ? "—" : `${(e * 100).toLocaleString("en", { maximumFractionDigits: 2 })} %`;
function je(e, t) {
	switch (t) {
		case "errorRate": return Ae(e.errorRate);
		case "avg":
		case "p50":
		case "p95":
		case "p99": return ke(e.latencyMs[t]);
		default: return J(e[t]);
	}
}
function Me({ testId: e, props: t }) {
	let i = r(), a = n(), o = R(Oe, t.tiles, Oe), [s] = A(N), c = j(), f = q((e, t) => ye(a, e, t), () => z(s), JSON.stringify([s, c]));
	return /* @__PURE__ */ d("section", {
		"data-testid": e,
		children: [
			f.kind === "loading" && /* @__PURE__ */ u("p", { children: i("module.kn-observability.loading") }),
			(f.kind === "unavailable" || f.kind === "failed" || f.kind === "not-found") && /* @__PURE__ */ u(G, { kind: f.kind }),
			f.kind === "ok" && /* @__PURE__ */ d(l, { children: [
				f.value.meta.sampleRatio < 1 && /* @__PURE__ */ u("p", {
					"data-testid": "kn-observability-sampled",
					children: i("module.kn-observability.sampled", { percent: Math.round(f.value.meta.sampleRatio * 1e3) / 10 })
				}),
				f.value.requests === 0 && /* @__PURE__ */ u("p", {
					"data-testid": "kn-observability-empty",
					children: i("module.kn-observability.empty")
				}),
				/* @__PURE__ */ u("dl", { children: o.map((e) => /* @__PURE__ */ d("div", {
					"data-testid": "kn-observability-metric-tile",
					"data-metric": e,
					children: [/* @__PURE__ */ u("dt", { children: i(`module.kn-observability.metric.${e}`) }), /* @__PURE__ */ u("dd", { children: je(f.value, e) })]
				}, e)) })
			] })
		]
	});
}
// src/EndpointTable.tsx
var Ne = [
	"route",
	"method",
	"requests",
	"errors",
	"errorRate",
	"statuses",
	"p50",
	"p95",
	"p99",
	"avg"
], Y = [
	"requests",
	"errors",
	"errorRate",
	"p50",
	"p95",
	"p99",
	"avg",
	"route"
], Pe = [...Y, ...Y.map((e) => `-${e}`)], Fe = {
	route: "route",
	method: "method",
	requests: "requests",
	errors: "errors",
	errorRate: "error-rate",
	statuses: "statuses",
	p50: "p50",
	p95: "p95",
	p99: "p99",
	avg: "avg"
}, Ie = (e) => L(Y, e);
function Le(e, t, n) {
	switch (t) {
		case "route": return e.route ?? n;
		case "method": return e.method;
		case "requests": return J(e.requests);
		case "errors": return J(e.clientErrors + e.serverErrors);
		case "errorRate": return Ae(e.errorRate);
		case "statuses": return e.statuses.map(([e, t]) => `${e}: ${J(t)}`).join(", ");
		default: return ke(e.latencyMs[t]);
	}
}
function Re({ testId: e, props: i }) {
	let a = r(), o = n(), s = t(), l = i.hasErrors === !0, f = typeof i.limit == "number" && Number.isInteger(i.limit) && i.limit >= 1 && i.limit <= 100 ? i.limit : 20, p = R(Ne, i.columns, Ne), [m, h] = c(L(Pe, i.sort) ?? "-requests"), [g] = A(N), _ = j(), [v, y] = c({
		from: void 0,
		to: void 0
	}), b = q(async (e, t) => {
		let n = e.find(([e]) => e === "filter[from]")?.[1], r = e.find(([e]) => e === "filter[to]")?.[1], i = await we(o, e, t);
		return t.aborted || y(i.kind === "ok" ? {
			from: i.value.meta.from ?? n,
			to: i.value.meta.to ?? r
		} : {
			from: n,
			to: r
		}), i;
	}, () => {
		let e = [
			...z(g),
			["sort", m],
			["page[size]", String(f)]
		];
		return l && e.push(["filter[hasErrors]", "true"]), e;
	}, JSON.stringify([
		g,
		_,
		m,
		f,
		l
	])), x = (e) => {
		let t = Te(e, v, l);
		if (t === void 0) return;
		let n = {
			replace: !1,
			query: t
		};
		s.navigate(fe, {}, n);
	}, S = (e) => {
		(m.startsWith("-") ? m.slice(1) : m) === e ? h(m.startsWith("-") ? e : `-${e}`) : h(e === "route" ? e : `-${e}`);
	}, C = a("module.kn-observability.endpoints.no-route");
	return /* @__PURE__ */ d("section", {
		"data-testid": e,
		children: [
			b.kind === "loading" && /* @__PURE__ */ u("p", { children: a("module.kn-observability.loading") }),
			(b.kind === "unavailable" || b.kind === "failed" || b.kind === "not-found") && /* @__PURE__ */ u(G, { kind: b.kind }),
			b.kind === "ok" && b.value.rows.length === 0 && /* @__PURE__ */ u("p", {
				"data-testid": "kn-observability-empty",
				children: a("module.kn-observability.empty")
			}),
			b.kind === "ok" && b.value.rows.length > 0 && /* @__PURE__ */ d("table", { children: [
				/* @__PURE__ */ u("caption", { children: a("module.kn-observability.endpoints.shown", {
					shown: b.value.rows.length,
					total: b.value.total
				}) }),
				/* @__PURE__ */ u("thead", { children: /* @__PURE__ */ u("tr", { children: p.map((e) => {
					let t = Ie(e), n = a(`module.kn-observability.column.${Fe[e]}`), r = t === void 0 || m !== t && m !== `-${t}` ? void 0 : m.startsWith("-") ? "descending" : "ascending";
					return /* @__PURE__ */ u("th", {
						scope: "col",
						...r === void 0 ? {} : { "aria-sort": r },
						children: t === void 0 ? n : /* @__PURE__ */ u("button", {
							type: "button",
							onClick: () => S(t),
							children: n
						})
					}, e);
				}) }) }),
				/* @__PURE__ */ u("tbody", { children: b.value.rows.map((e) => /* @__PURE__ */ u("tr", {
					"data-testid": "kn-observability-endpoint-row",
					tabIndex: 0,
					onClick: () => x(e),
					onKeyDown: (t) => {
						t.key === "Enter" && x(e);
					},
					children: p.map((t) => /* @__PURE__ */ u("td", { children: Le(e, t, C) }, t))
				}, e.id)) })
			] })
		]
	});
}
// src/RequestList.tsx
var ze = [
	"range",
	"from",
	"to",
	"route",
	"method",
	"status",
	"path",
	"user",
	"requestId"
], Be = [
	"1xx",
	"2xx",
	"3xx",
	"4xx",
	"5xx"
], Ve = "kn-observability.request";
function He(e) {
	let t = M(e.range, e.from, e.to);
	for (let n of [
		"route",
		"method",
		"status",
		"path",
		"user",
		"requestId"
	]) e[n] !== "" && t.push([`filter[${n}]`, e[n]]);
	return t;
}
function Ue({ testId: e }) {
	let i = r(), a = n(), o = t(), [s, l] = A(ze), [f, p] = c(void 0), [m, h] = c(0), g = K((e, t) => ae(a, e, t), () => f ?? He(s), JSON.stringify([
		s,
		f,
		m
	])), _ = (e) => {
		p(void 0), l(e);
	};
	return /* @__PURE__ */ d("section", {
		"data-testid": e,
		children: [
			/* @__PURE__ */ u(Ee, {
				range: s.range,
				from: s.from,
				to: s.to,
				onChange: _
			}),
			/* @__PURE__ */ d("fieldset", { children: [
				/* @__PURE__ */ d("label", { children: [i("module.kn-observability.filter.route"), /* @__PURE__ */ u("input", {
					value: s.route,
					maxLength: 200,
					onChange: (e) => _({ route: e.target.value.trim() })
				})] }),
				/* @__PURE__ */ d("label", { children: [i("module.kn-observability.filter.method"), /* @__PURE__ */ d("select", {
					value: s.method,
					onChange: (e) => _({ method: e.target.value }),
					children: [/* @__PURE__ */ u("option", {
						value: "",
						children: i("module.kn-observability.filter.any")
					}), P.map((e) => /* @__PURE__ */ u("option", {
						value: e,
						children: e
					}, e))]
				})] }),
				/* @__PURE__ */ d("label", { children: [i("module.kn-observability.filter.status"), /* @__PURE__ */ d("select", {
					value: s.status,
					onChange: (e) => _({ status: e.target.value }),
					children: [/* @__PURE__ */ u("option", {
						value: "",
						children: i("module.kn-observability.filter.any")
					}), Be.map((e) => /* @__PURE__ */ u("option", {
						value: e,
						children: e
					}, e))]
				})] }),
				/* @__PURE__ */ d("label", { children: [i("module.kn-observability.filter.path"), /* @__PURE__ */ u("input", {
					value: s.path,
					maxLength: 200,
					onChange: (e) => _({ path: e.target.value })
				})] }),
				/* @__PURE__ */ d("label", { children: [i("module.kn-observability.filter.user"), /* @__PURE__ */ u("input", {
					value: s.user,
					onChange: (e) => _({ user: e.target.value.trim() })
				})] }),
				/* @__PURE__ */ d("label", { children: [i("module.kn-observability.filter.request-id"), /* @__PURE__ */ u("input", {
					value: s.requestId,
					maxLength: 64,
					onChange: (e) => _({ requestId: e.target.value.trim() })
				})] })
			] }),
			/* @__PURE__ */ u("button", {
				type: "button",
				onClick: () => {
					p(void 0), h((e) => e + 1);
				},
				children: i("module.kn-observability.refresh")
			}),
			g.kind === "loading" && /* @__PURE__ */ u("p", { children: i("module.kn-observability.loading") }),
			(g.kind === "unavailable" || g.kind === "failed" || g.kind === "not-found") && /* @__PURE__ */ u(G, { kind: g.kind }),
			g.kind === "ok" && g.value.sampleRatio < 1 && /* @__PURE__ */ u("p", {
				"data-testid": "kn-observability-sampled",
				children: i("module.kn-observability.sampled", { percent: Math.round(g.value.sampleRatio * 1e3) / 10 })
			}),
			g.kind === "ok" && g.value.rows.length === 0 && /* @__PURE__ */ u("p", {
				"data-testid": "kn-observability-empty",
				children: i("module.kn-observability.empty")
			}),
			g.kind === "ok" && g.value.rows.length > 0 && /* @__PURE__ */ d("table", { children: [/* @__PURE__ */ u("thead", { children: /* @__PURE__ */ d("tr", { children: [
				/* @__PURE__ */ u("th", { children: i("module.kn-observability.column.time") }),
				/* @__PURE__ */ u("th", { children: i("module.kn-observability.column.method") }),
				/* @__PURE__ */ u("th", { children: i("module.kn-observability.column.path") }),
				/* @__PURE__ */ u("th", { children: i("module.kn-observability.column.status") }),
				/* @__PURE__ */ u("th", { children: i("module.kn-observability.column.duration") }),
				/* @__PURE__ */ u("th", { children: i("module.kn-observability.column.trace") })
			] }) }), /* @__PURE__ */ u("tbody", { children: g.value.rows.map((e) => /* @__PURE__ */ d("tr", {
				"data-testid": "kn-observability-request-row",
				tabIndex: 0,
				onClick: () => o.navigate("kn-observability.request", { traceId: e.traceId }),
				onKeyDown: (t) => {
					t.key === "Enter" && o.navigate("kn-observability.request", { traceId: e.traceId });
				},
				children: [
					/* @__PURE__ */ u("td", { children: e.startedAt }),
					/* @__PURE__ */ u("td", { children: e.method }),
					/* @__PURE__ */ u("td", { children: e.path }),
					/* @__PURE__ */ u("td", { children: e.status === null ? "" : String(e.status) }),
					/* @__PURE__ */ u("td", { children: `${e.durationMs.toFixed(1)} ms` }),
					/* @__PURE__ */ u("td", { children: /* @__PURE__ */ u("a", {
						href: o.href("kn-observability.request", { traceId: e.traceId }),
						children: e.traceId.slice(0, 16)
					}) })
				]
			}, e.id)) })] }),
			g.kind === "ok" && g.value.next !== void 0 && /* @__PURE__ */ u("button", {
				type: "button",
				onClick: () => p(g.value.next),
				children: i("module.kn-observability.next")
			})
		]
	});
}
// src/LogList.tsx
var We = [
	"range",
	"from",
	"to",
	"q",
	"level",
	"service",
	"traceId"
], Ge = [
	"trace",
	"debug",
	"info",
	"warn",
	"error"
];
function Ke(e) {
	let t = M(e.range, e.from, e.to);
	for (let n of [
		"q",
		"level",
		"service",
		"traceId"
	]) e[n] !== "" && t.push([`filter[${n}]`, e[n]]);
	return t;
}
function qe({ testId: e }) {
	let i = r(), a = n(), s = t(), [l, f] = A(We), [p, m] = c(l.q), [h, g] = c(void 0), [_, v] = c(0), [y, b] = c(void 0);
	o(() => {
		if (p === l.q) return;
		let e = setTimeout(() => {
			g(void 0), f({ q: p });
		}, 400);
		return () => clearTimeout(e);
	}, [
		p,
		l.q,
		f
	]);
	let x = K((e, t) => oe(a, e, t), () => h ?? Ke(l), JSON.stringify([
		l,
		h,
		_
	])), S = (e) => {
		g(void 0), f(e);
	};
	return /* @__PURE__ */ d("section", {
		"data-testid": e,
		children: [
			/* @__PURE__ */ u(Ee, {
				range: l.range,
				from: l.from,
				to: l.to,
				onChange: S
			}),
			/* @__PURE__ */ d("fieldset", { children: [
				/* @__PURE__ */ d("label", { children: [i("module.kn-observability.filter.q"), /* @__PURE__ */ u("input", {
					value: p,
					maxLength: 200,
					onChange: (e) => m(e.target.value)
				})] }),
				/* @__PURE__ */ d("label", { children: [i("module.kn-observability.filter.level"), /* @__PURE__ */ d("select", {
					value: l.level,
					onChange: (e) => S({ level: e.target.value }),
					children: [/* @__PURE__ */ u("option", {
						value: "",
						children: i("module.kn-observability.filter.any")
					}), Ge.map((e) => /* @__PURE__ */ u("option", {
						value: e,
						children: e
					}, e))]
				})] }),
				/* @__PURE__ */ d("label", { children: [i("module.kn-observability.filter.service"), /* @__PURE__ */ u("input", {
					value: l.service,
					maxLength: 64,
					onChange: (e) => S({ service: e.target.value.trim() })
				})] })
			] }),
			/* @__PURE__ */ u("button", {
				type: "button",
				onClick: () => {
					g(void 0), v((e) => e + 1);
				},
				children: i("module.kn-observability.refresh")
			}),
			/* @__PURE__ */ u(Je, {
				list: x,
				open: y,
				setOpen: b,
				href: (e) => s.href(Ve, { traceId: e })
			}),
			x.kind === "ok" && x.value.next !== void 0 && /* @__PURE__ */ u("button", {
				type: "button",
				onClick: () => g(x.value.next),
				children: i("module.kn-observability.next")
			})
		]
	});
}
function Je({ list: e, open: t, setOpen: n, href: a }) {
	let o = r();
	return e.kind === "loading" ? /* @__PURE__ */ u("p", { children: o("module.kn-observability.loading") }) : e.kind === "ok" ? e.value.rows.length === 0 ? /* @__PURE__ */ u("p", {
		"data-testid": "kn-observability-empty",
		children: o("module.kn-observability.empty")
	}) : /* @__PURE__ */ d("table", { children: [/* @__PURE__ */ u("thead", { children: /* @__PURE__ */ d("tr", { children: [
		/* @__PURE__ */ u("th", { children: o("module.kn-observability.column.timestamp") }),
		/* @__PURE__ */ u("th", { children: o("module.kn-observability.column.level") }),
		/* @__PURE__ */ u("th", { children: o("module.kn-observability.column.service") }),
		/* @__PURE__ */ u("th", { children: o("module.kn-observability.column.message") }),
		a !== void 0 && /* @__PURE__ */ u("th", { children: o("module.kn-observability.column.trace") })
	] }) }), /* @__PURE__ */ u("tbody", { children: e.value.rows.map((e) => /* @__PURE__ */ d(i, { children: [/* @__PURE__ */ d("tr", {
		"data-testid": "kn-observability-log-row",
		"aria-expanded": t === e.id,
		tabIndex: 0,
		onClick: () => n(t === e.id ? void 0 : e.id),
		onKeyDown: (r) => {
			r.key === "Enter" && n(t === e.id ? void 0 : e.id);
		},
		children: [
			/* @__PURE__ */ u("td", { children: e.timestamp }),
			/* @__PURE__ */ u("td", { children: /* @__PURE__ */ u("span", {
				"data-level": e.level ?? "",
				children: e.level ?? ""
			}) }),
			/* @__PURE__ */ u("td", { children: e.service ?? "" }),
			/* @__PURE__ */ u("td", { children: e.message }),
			a !== void 0 && /* @__PURE__ */ u("td", { children: e.traceId !== void 0 && /* @__PURE__ */ u("a", {
				"data-testid": "kn-observability-trace-link",
				href: a(e.traceId),
				onClick: (e) => e.stopPropagation(),
				children: e.traceId.slice(0, 16)
			}) })
		]
	}), t === e.id && /* @__PURE__ */ u("tr", { children: /* @__PURE__ */ u("td", {
		colSpan: a === void 0 ? 4 : 5,
		children: /* @__PURE__ */ u(De, { values: e.attributes })
	}) })] }, e.id)) })] }) : /* @__PURE__ */ u(G, { kind: e.kind });
}
// src/MetricChart.tsx
var Ye = [
	"line",
	"area",
	"bar"
], Xe = 600, Ze = 200, X = 56, Qe = 8, Z = [
	"var(--kn-chart-1, #2563eb)",
	"var(--kn-chart-2, #d97706)",
	"var(--kn-chart-3, #059669)",
	"var(--kn-chart-4, #9333ea)"
];
function $e(e, t) {
	return e === null ? "—" : t === "ms" ? `${e.toLocaleString("en", { maximumFractionDigits: 1 })} ms` : t === "requests-per-second" ? `${e.toLocaleString("en", { maximumFractionDigits: 3 })} /s` : e.toLocaleString("en", { maximumFractionDigits: 0 });
}
function et(e) {
	let t = [], n = [];
	for (let r of e) r.value === null ? (n.length > 0 && t.push(n), n = []) : n.push({
		at: r.at,
		value: r.value
	});
	return n.length > 0 && t.push(n), t;
}
var Q = (e) => (Math.round(e * 100) / 100).toString();
function tt(e) {
	let t = Infinity, n = -Infinity, r = 0, i = !1;
	for (let a of e) for (let e of a.points) t = Math.min(t, e.at), n = Math.max(n, e.at), e.value !== null && (i = !0, r = Math.max(r, e.value));
	if (!i) return;
	let a = r > 0 ? r : 1, o = n > t ? n - t : 1;
	return {
		x: (e) => X + (e - t) / o * 536,
		y: (e) => 180 - Math.max(0, e) / a * 172,
		max: a,
		start: t,
		end: n
	};
}
function nt({ series: e, kind: t, at: n, s: r, count: i }) {
	let a = Z[n % Z.length], o = r.y(0);
	if (t === "bar") {
		let t = 536 / Math.max(1, e.points.length), s = Math.max(1, t * .8 / i);
		return /* @__PURE__ */ u("g", {
			fill: a,
			children: e.points.map((e) => e.value === null ? null : /* @__PURE__ */ u("rect", {
				x: Q(r.x(e.at) - t * .8 / 2 + n * s),
				y: Q(r.y(e.value)),
				width: Q(s),
				height: Q(Math.max(0, o - r.y(e.value)))
			}, e.at))
		});
	}
	return /* @__PURE__ */ u("g", { children: et(e.points).map((e) => {
		let n = e[0], i = e[e.length - 1];
		if (n === void 0 || i === void 0) return null;
		if (e.length === 1) return /* @__PURE__ */ u("circle", {
			cx: Q(r.x(n.at)),
			cy: Q(r.y(n.value)),
			r: "2",
			fill: a
		}, n.at);
		let s = e.map((e, t) => `${t === 0 ? "M" : "L"}${Q(r.x(e.at))} ${Q(r.y(e.value))}`).join(" ");
		return /* @__PURE__ */ d("g", { children: [t === "area" && /* @__PURE__ */ u("path", {
			d: `${s} L${Q(r.x(i.at))} ${Q(o)} L${Q(r.x(n.at))} ${Q(o)} Z`,
			fill: a,
			fillOpacity: "0.2",
			stroke: "none"
		}), /* @__PURE__ */ u("path", {
			d: s,
			fill: "none",
			stroke: a,
			strokeWidth: "1.5"
		})] }, n.at);
	}) });
}
var $ = (e) => new Date(e).toISOString().replace(".000Z", "Z");
function rt({ testId: e, props: t }) {
	let i = r(), a = n(), o = L(B, t.metric) ?? "requests", s = L(Ye, t.kind) ?? "line", c = R(V, t.quantiles, V), f = typeof t.title == "string" && t.title !== "" ? t.title : i(`module.kn-observability.chart.${o}`), [p] = A(N), m = j(), h = q((e, t) => xe(a, e, t), () => {
		let e = [...z(p), ["filter[metric]", o]];
		return o === "latency" && e.push(["filter[quantile]", c.join(",")]), e;
	}, JSON.stringify([
		p,
		m,
		o,
		c
	])), g = h.kind === "ok" ? h.value.filter((e) => e.metric === o) : [], _ = tt(g), v = (e) => e.quantile ?? f, y = [...new Set(g.flatMap((e) => e.points.map((e) => e.at)))].sort((e, t) => e - t);
	return /* @__PURE__ */ u("section", {
		"data-testid": e,
		children: /* @__PURE__ */ d("figure", {
			"data-testid": "kn-observability-metric-chart",
			"data-metric": o,
			children: [
				/* @__PURE__ */ u("figcaption", { children: f }),
				h.kind === "loading" && /* @__PURE__ */ u("p", { children: i("module.kn-observability.loading") }),
				(h.kind === "unavailable" || h.kind === "failed" || h.kind === "not-found") && /* @__PURE__ */ u(G, { kind: h.kind }),
				h.kind === "ok" && _ === void 0 && /* @__PURE__ */ u("p", {
					"data-testid": "kn-observability-empty",
					children: i("module.kn-observability.empty")
				}),
				h.kind === "ok" && _ !== void 0 && /* @__PURE__ */ d(l, { children: [
					/* @__PURE__ */ d("svg", {
						viewBox: `0 0 ${Xe} ${Ze}`,
						width: "100%",
						role: "img",
						"aria-label": f,
						"data-kind": s,
						children: [
							/* @__PURE__ */ u("line", {
								x1: X,
								y1: 180,
								x2: 592,
								y2: 180,
								stroke: "currentColor",
								strokeOpacity: "0.4"
							}),
							/* @__PURE__ */ u("line", {
								x1: X,
								y1: Qe,
								x2: X,
								y2: 180,
								stroke: "currentColor",
								strokeOpacity: "0.4"
							}),
							/* @__PURE__ */ u("text", {
								x: 52,
								y: 16,
								textAnchor: "end",
								fontSize: "10",
								fill: "currentColor",
								children: $e(_.max, g[0]?.unit ?? "count")
							}),
							/* @__PURE__ */ u("text", {
								x: 52,
								y: 180,
								textAnchor: "end",
								fontSize: "10",
								fill: "currentColor",
								children: "0"
							}),
							/* @__PURE__ */ u("text", {
								x: X,
								y: 196,
								fontSize: "10",
								fill: "currentColor",
								children: $(_.start)
							}),
							/* @__PURE__ */ u("text", {
								x: 592,
								y: 196,
								textAnchor: "end",
								fontSize: "10",
								fill: "currentColor",
								children: $(_.end)
							}),
							g.map((e, t) => /* @__PURE__ */ u(nt, {
								series: e,
								kind: s,
								at: t,
								s: _,
								count: g.length
							}, v(e)))
						]
					}),
					g.length > 1 && /* @__PURE__ */ u("ul", {
						"aria-label": i("module.kn-observability.chart.legend"),
						children: g.map((e, t) => /* @__PURE__ */ u("li", {
							style: { color: Z[t % Z.length] },
							children: v(e)
						}, v(e)))
					}),
					/* @__PURE__ */ d("details", { children: [/* @__PURE__ */ u("summary", { children: i("module.kn-observability.chart.values") }), /* @__PURE__ */ d("table", { children: [
						/* @__PURE__ */ u("caption", { children: f }),
						/* @__PURE__ */ u("thead", { children: /* @__PURE__ */ d("tr", { children: [/* @__PURE__ */ u("th", {
							scope: "col",
							children: i("module.kn-observability.column.time")
						}), g.map((e) => /* @__PURE__ */ u("th", {
							scope: "col",
							children: v(e)
						}, v(e)))] }) }),
						/* @__PURE__ */ u("tbody", { children: y.map((e) => /* @__PURE__ */ d("tr", { children: [/* @__PURE__ */ u("th", {
							scope: "row",
							children: $(e)
						}), g.map((t) => /* @__PURE__ */ u("td", { children: $e(t.points.find((t) => t.at === e)?.value ?? null, t.unit) }, v(t)))] }, e)) })
					] })] })
				] })
			]
		})
	});
}
// src/MetricRange.tsx
function it(e) {
	return e.kind === "failed" && e.code === "RANGE_TOO_LONG" ? e.maxHours : void 0;
}
function at({ testId: e, props: t }) {
	let i = r(), a = n(), f = s(), p = R(E, t.ranges, E), m = L(E, t.defaultRange) ?? "24h", [h, g] = A(N), _ = j(), [v, y] = c({ kind: "loading" });
	o(() => {
		h.range === "" && m !== "24h" && g({ range: m });
	}, [
		h.range,
		m,
		g
	]);
	let b = h.range === "" ? m : h.range, x = JSON.stringify([
		b,
		h.from,
		h.to,
		_
	]);
	o(() => {
		let e = new AbortController(), t = [
			...z({
				range: b,
				from: h.from,
				to: h.to,
				route: "",
				method: ""
			}),
			["sort", "route"],
			["page[size]", "100"]
		];
		return we(a, t, e.signal).then((t) => {
			e.signal.aborted || y(t);
		}, () => {
			e.signal.aborted || y({ kind: "unavailable" });
		}), () => e.abort();
	}, [x]);
	let S = /* @__PURE__ */ new Set();
	if (v.kind === "ok") for (let e of v.value.rows) e.route !== null && S.add(e.route);
	h.route !== "" && S.add(h.route);
	let C = it(v);
	return /* @__PURE__ */ d("fieldset", {
		"data-testid": e,
		children: [
			/* @__PURE__ */ d("fieldset", { children: [
				/* @__PURE__ */ u("legend", { children: i("module.kn-observability.range.label") }),
				p.map((e) => /* @__PURE__ */ u("button", {
					type: "button",
					"aria-pressed": b === e,
					onClick: () => g({ range: e }),
					children: e
				}, e)),
				/* @__PURE__ */ u("button", {
					type: "button",
					"aria-pressed": b === "custom",
					onClick: () => g({ range: "custom" }),
					children: i("module.kn-observability.range.custom")
				})
			] }),
			b === "custom" && /* @__PURE__ */ d(l, { children: [
				/* @__PURE__ */ u("label", {
					htmlFor: `${f}-from`,
					children: i("module.kn-observability.range.from")
				}),
				/* @__PURE__ */ u("input", {
					id: `${f}-from`,
					type: "datetime-local",
					value: h.from,
					onChange: (e) => g({ from: e.target.value })
				}),
				/* @__PURE__ */ u("label", {
					htmlFor: `${f}-to`,
					children: i("module.kn-observability.range.to")
				}),
				/* @__PURE__ */ u("input", {
					id: `${f}-to`,
					type: "datetime-local",
					value: h.to,
					onChange: (e) => g({ to: e.target.value })
				})
			] }),
			/* @__PURE__ */ d("label", { children: [i("module.kn-observability.filter.route"), /* @__PURE__ */ d("select", {
				value: h.route,
				onChange: (e) => g({ route: e.target.value }),
				children: [/* @__PURE__ */ u("option", {
					value: "",
					children: i("module.kn-observability.filter.any")
				}), [...S].sort().map((e) => /* @__PURE__ */ u("option", {
					value: e,
					children: e
				}, e))]
			})] }),
			/* @__PURE__ */ d("label", { children: [i("module.kn-observability.filter.method"), /* @__PURE__ */ d("select", {
				value: h.method,
				onChange: (e) => g({ method: e.target.value }),
				children: [/* @__PURE__ */ u("option", {
					value: "",
					children: i("module.kn-observability.filter.any")
				}), P.map((e) => /* @__PURE__ */ u("option", {
					value: e,
					children: e
				}, e))]
			})] }),
			/* @__PURE__ */ u("button", {
				type: "button",
				onClick: de,
				children: i("module.kn-observability.refresh")
			}),
			C !== void 0 && /* @__PURE__ */ u("p", {
				role: "alert",
				"data-testid": "kn-observability-range-too-long",
				children: i("module.kn-observability.range.too-long", { hours: C })
			})
		]
	});
}
// src/RequestDetail.tsx
var ot = 6e4;
function st(e) {
	let t = new Map(e.map((e) => [e.spanId, e])), n = (e, r) => {
		let i = e.parentSpanId === null ? void 0 : t.get(e.parentSpanId);
		return i === void 0 || r.has(i.spanId) ? 0 : (r.add(i.spanId), n(i, r) + 1);
	};
	return [...e].sort((e, t) => Date.parse(e.startedAt) - Date.parse(t.startedAt)).map((e) => ({
		span: e,
		depth: n(e, /* @__PURE__ */ new Set([e.spanId]))
	}));
}
function ct({ testId: e, props: t }) {
	let i = r(), a = n(), s = h(t.traceId), [l, f] = c({ kind: "loading" }), [p, m] = c("spans"), [g, _] = c(void 0);
	if (o(() => {
		if (s === void 0) {
			f({ kind: "not-found" });
			return;
		}
		let e = new AbortController();
		return f({ kind: "loading" }), se(a, s, e.signal).then((t) => {
			e.signal.aborted || f(t);
		}, () => {
			e.signal.aborted || f({ kind: "unavailable" });
		}), () => e.abort();
	}, [a, s]), l.kind === "loading") return /* @__PURE__ */ u("p", {
		"data-testid": e,
		children: i("module.kn-observability.loading")
	});
	if (l.kind === "failed" && l.code === "TELEMETRY_ANSWER_TOO_LARGE") return /* @__PURE__ */ u("section", {
		"data-testid": e,
		children: /* @__PURE__ */ u("p", {
			"data-testid": "kn-observability-too-large",
			children: i("module.kn-observability.detail.too-large")
		})
	});
	if (l.kind !== "ok") return /* @__PURE__ */ u("section", {
		"data-testid": e,
		children: /* @__PURE__ */ u(G, { kind: l.kind })
	});
	let v = l.value, y = v.entries[0], b = st(v.spans), x = b.map((e) => Date.parse(e.span.startedAt)).filter(Number.isFinite), S = x.length === 0 ? 0 : Math.min(...x), C = b.reduce((e, t) => Math.max(e, (Date.parse(t.span.startedAt) || S) + t.span.durationMs), S), w = Math.max(C - S, 1);
	return /* @__PURE__ */ d("section", {
		"data-testid": e,
		children: [
			y !== void 0 && /* @__PURE__ */ d("dl", { children: [
				/* @__PURE__ */ u("dt", { children: i("module.kn-observability.column.method") }),
				/* @__PURE__ */ u("dd", { children: y.method }),
				/* @__PURE__ */ u("dt", { children: i("module.kn-observability.detail.route") }),
				/* @__PURE__ */ u("dd", { children: y.route }),
				/* @__PURE__ */ u("dt", { children: i("module.kn-observability.column.path") }),
				/* @__PURE__ */ u("dd", { children: y.path }),
				/* @__PURE__ */ u("dt", { children: i("module.kn-observability.column.status") }),
				/* @__PURE__ */ u("dd", { children: y.status === null ? "" : String(y.status) }),
				/* @__PURE__ */ u("dt", { children: i("module.kn-observability.column.duration") }),
				/* @__PURE__ */ u("dd", { children: `${y.durationMs.toFixed(1)} ms` }),
				/* @__PURE__ */ u("dt", { children: i("module.kn-observability.detail.started") }),
				/* @__PURE__ */ u("dd", { children: y.startedAt }),
				/* @__PURE__ */ u("dt", { children: i("module.kn-observability.detail.user") }),
				/* @__PURE__ */ u("dd", { children: y.user ?? "" }),
				/* @__PURE__ */ u("dt", { children: i("module.kn-observability.detail.request-id") }),
				/* @__PURE__ */ u("dd", { children: y.requestId ?? "" })
			] }),
			/* @__PURE__ */ d("div", {
				role: "tablist",
				children: [/* @__PURE__ */ u("button", {
					type: "button",
					role: "tab",
					"aria-selected": p === "spans",
					onClick: () => m("spans"),
					children: i("module.kn-observability.tab.spans")
				}), /* @__PURE__ */ u("button", {
					type: "button",
					role: "tab",
					"aria-selected": p === "logs",
					onClick: () => m("logs"),
					children: i("module.kn-observability.tab.logs")
				})]
			}),
			p === "spans" && /* @__PURE__ */ u("ol", {
				role: "tabpanel",
				children: b.map(({ span: e, depth: t }) => {
					let n = Date.parse(e.startedAt), r = Number.isFinite(n) ? (n - S) / w * 100 : 0, i = Math.max(e.durationMs / w * 100, .5);
					return /* @__PURE__ */ d("li", {
						"data-testid": "kn-observability-span-row",
						"data-depth": t,
						style: { paddingInlineStart: `${t}rem` },
						children: [
							/* @__PURE__ */ d("button", {
								type: "button",
								"aria-expanded": g === e.spanId,
								onClick: () => _(g === e.spanId ? void 0 : e.spanId),
								children: [
									/* @__PURE__ */ u("span", { children: e.service }),
									" ",
									/* @__PURE__ */ u("span", { children: e.name }),
									" ",
									/* @__PURE__ */ u("span", { children: `${e.durationMs.toFixed(1)} ms` })
								]
							}),
							/* @__PURE__ */ u("div", {
								"aria-hidden": "true",
								style: {
									position: "relative",
									height: "0.5rem"
								},
								children: /* @__PURE__ */ u("div", {
									"data-status": e.status,
									style: {
										position: "absolute",
										insetInlineStart: `${Math.min(r, 100)}%`,
										width: `${Math.min(i, 100)}%`,
										height: "100%",
										background: "currentColor"
									}
								})
							}),
							g === e.spanId && /* @__PURE__ */ u(De, { values: e.attributes })
						]
					}, e.spanId);
				})
			}),
			p === "logs" && /* @__PURE__ */ u(lt, {
				trace: v.traceId,
				first: S,
				last: C
			})
		]
	});
}
function lt({ trace: e, first: t, last: r }) {
	let i = n(), [a, o] = c(void 0), s = K((e, t) => oe(i, e, t), () => [
		["filter[traceId]", e],
		["filter[from]", (/* @__PURE__ */ new Date(t - ot)).toISOString()],
		["filter[to]", new Date(r + ot).toISOString()]
	], e);
	return /* @__PURE__ */ u("div", {
		role: "tabpanel",
		children: /* @__PURE__ */ u(Je, {
			list: s,
			open: a,
			setOpen: o,
			href: void 0
		})
	});
}
// src/components.ts
var ut = e("kn-observability.request-list", Ue), dt = e("kn-observability.request-detail", ct), ft = e("kn-observability.log-list", qe), pt = e("kn-observability.metric-range", at), mt = e("kn-observability.metric-summary", Me), ht = e("kn-observability.metric-chart", rt), gt = e("kn-observability.endpoint-table", Re);
export { gt as endpointTable, ft as logList, ht as metricChart, pt as metricRange, mt as metricSummary, dt as requestDetail, ut as requestList };
