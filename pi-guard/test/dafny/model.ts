/**
 * Marshalling between pi-guard's TS values and the Dafny model compiled by
 * test/dafny/build.ts. The correspondence is exact: an absent optional field is
 * None and a present one Some (program "" is Some(""), argv [] is Some([])),
 * an absent boolean is false, and a null cwd or touched entry is None.
 */
import { createRequire } from "node:module";
import type { BashRoute, RouteInput } from "../../src/route.ts";
import type { WallFacts } from "../../src/box/walls.ts";
import type { DoorFacts } from "../../src/door/verdict.ts";
import type { DoorJobFacts } from "../../src/door/job.ts";
import type { BuiltinFacts, BuiltinKind } from "../../src/door/builtin.ts";
import type { SocketFacts } from "../../src/box/sockets.ts";
import type { Rule } from "../../src/rules.ts";
import type { Features } from "../z3/encode.ts";
import { buildModel } from "./build.ts";
import { BUDGET_ARGS, BUDGET_BYTES } from "../../src/budget.ts";

// The generated JavaScript has no types.
type Gen = any;

/** A rule as the model sees it: every field present, None as null. */
export interface Canon {
	effect: Rule["effect"];
	tool: Rule["tool"];
	program: string | null;
	argv: string[] | null;
	extraArgs: boolean;
	allow: string[] | null;
	deny: string[] | null;
	pathGlob: string | null;
	net: boolean;
	host: string | null;
	readonly: boolean;
}

export interface ModelSubj {
	f: Features;
	builtin: boolean;
	onlySetsDir: boolean;
	/** SPEC-decidable V20: grants.ts legacyUnseen, a =value or assignment an exact rule with no grant never saw. */
	legacyUnseen?: boolean;
}

/** Decide.Req: the facts analyse() computes outside the rule language. */
export interface ModelReq {
	subjects: ModelSubj[];
	unresolved: boolean;
	hardDenied: boolean;
	monitorDenied: boolean;
	parseOk: boolean;
	provenance: boolean;
	/** SPEC-decidable V23 at T24: every lifetime form is local and stays in the box (admit.ts jobFormWhy, no remote one). */
	outlivesJob: boolean;
	/** Any other lifetime form (lifetimeWhy and not outlivesJob): refused whatever jobsOn says. */
	outlivesOther: boolean;
	/** DecideDeps.jobs === true. */
	jobsOn: boolean;
}

export type Verdict = "Allowed" | "Asked" | "Denied";

const EFFECTS = ["allow", "deny", "ask"] as const;
const RTOOLS = ["bash", "edit", "write", "*"] as const;

export function loadModel() {
	const { _dafny, Glob, Rules, Decide }: Record<string, Gen> = createRequire(import.meta.url)(buildModel());
	const R = Rules.__default;
	const D = Decide.__default;

	const str = (s: string) => _dafny.Seq.UnicodeFromString(s);
	/** Dafny's int in the generated JavaScript (bignumber.js, as model.cjs requires it). */
	const BigNumber: Gen = createRequire(import.meta.url)("bignumber.js");
	const unstr = (s: Gen): string => s.toVerbatimString(false);
	const strs = (xs: string[]) => _dafny.Seq.of(...xs.map(str));
	const some = (v: Gen) => Rules.Option.create_Some(v);
	const none = () => Rules.Option.create_None();
	const opt = <T>(v: T | undefined | null, f: (x: T) => Gen) => (v === undefined || v === null ? none() : some(f(v)));
	const unopt = <T>(o: Gen, f: (x: Gen) => T): T | null => (o.is_Some ? f(o.dtor_v) : null);
	const unstrs = (s: Gen): string[] => [...s].map(unstr);

	const effect = (e: Rule["effect"]) => (e === "allow" ? Rules.Effect.create_Allow() : e === "deny" ? Rules.Effect.create_Deny() : Rules.Effect.create_Ask());
	const rtool = (t: Rule["tool"]) =>
		t === "bash" ? Rules.RTool.create_RBash() : t === "edit" ? Rules.RTool.create_REdit() : t === "write" ? Rules.RTool.create_RWrite() : Rules.RTool.create_RAny();
	const ctool = (t: Features["tool"]) => (t === "bash" ? Rules.CTool.create_Bash() : t === "edit" ? Rules.CTool.create_Edit() : Rules.CTool.create_Write());

	function toRule(r: Rule): Gen {
		return Rules.Rule.create_Rule(
			effect(r.effect),
			rtool(r.tool),
			opt(r.program, str),
			opt(r.argv, strs),
			!!r.extraArgs,
			opt(r.flags?.allow, strs),
			opt(r.flags?.deny, strs),
			opt(r.pathGlob, str),
			!!r.net,
			opt(r.host, str),
			!!r.readonly,
		);
	}

	function fromRule(g: Gen): Canon {
		return {
			effect: EFFECTS[[g.dtor_effect.is_Allow, g.dtor_effect.is_Deny, g.dtor_effect.is_Ask].indexOf(true)],
			tool: RTOOLS[[g.dtor_tool.is_RBash, g.dtor_tool.is_REdit, g.dtor_tool.is_RWrite, g.dtor_tool.is_RAny].indexOf(true)],
			program: unopt(g.dtor_program, unstr),
			argv: unopt(g.dtor_argv, unstrs),
			extraArgs: g.dtor_extraArgs,
			allow: unopt(g.dtor_allow, unstrs),
			deny: unopt(g.dtor_deny, unstrs),
			pathGlob: unopt(g.dtor_pathGlob, unstr),
			net: g.dtor_net,
			host: unopt(g.dtor_host, unstr),
			readonly: g.dtor_readonly,
		};
	}

	function toCall(f: Features): Gen {
		return Rules.Call.create_Call(
			ctool(f.tool),
			opt(f.host, str),
			str(f.program),
			strs(f.pos),
			strs(f.flags),
			opt(f.cwd, str),
			_dafny.Seq.of(...f.touched.map((t) => opt(t, str))),
			f.dynamic,
			f.ambiguous,
			f.net,
			f.privileged,
			f.onceOnly,
			f.protW,
			f.remoteRO,
			str(f.path),
			f.pathProt,
		);
	}

	const toReq = (q: ModelReq) =>
		Decide.Req.create_Req(
			_dafny.Seq.of(...q.subjects.map((s) => Decide.Subj.create_Subj(toCall(s.f), s.builtin, s.onlySetsDir, s.legacyUnseen === true, s.f.neverW))),
			q.unresolved,
			q.hardDenied,
			q.monitorDenied,
			q.parseOk,
			q.provenance,
			q.outlivesJob,
			q.outlivesOther,
			q.jobsOn,
		);

	return {
		canon: (r: Rule): Canon => fromRule(toRule(r)),
		globMatch: (g: string, p: string): boolean => Glob.__default.Match(str(g), str(p)),
		globContains: (a: string, b: string): boolean => Glob.__default.Contains(str(a), str(b)),
		matches: (r: Rule, f: Features): boolean => R.Matches(toRule(r), toCall(f)),
		contains: (a: Rule, b: Rule): boolean => R.Contains(toRule(a), toRule(b)),
		checkS3: (r: Rule, confined: boolean): Canon | null => unopt(D.CheckS3(toRule(r), confined), fromRule),
		prepareSave: (cand: Rule, c0: Features, confined: boolean, narrowToRoot: boolean, rootGlob: string): Canon | null =>
			unopt(D.PrepareSave(toRule(cand), toCall(c0), confined, narrowToRoot, str(rootGlob)), fromRule),
		owed: (rules: Rule[], q: ModelReq): { denied: boolean; review: boolean } => {
			// No grants in generated rules: an exact rule is narrowed as one saved before grants (SPEC-decidable V20).
			const o = D.OwedOfN(_dafny.Map.Empty, _dafny.Seq.of(...rules.map(toRule)), toReq(q));
			return { denied: o.dtor_denied, review: o.dtor_review };
		},
		/** SPEC-boundary V34 (T22): Decide.BashRoute for route.ts bashRoute's input. */
		bashRoute: (i: RouteInput): BashRoute => {
			const v = i.decision === "allow" ? Decide.Decision.create_Allowed() : i.decision === "deny" ? Decide.Decision.create_Denied() : Decide.Decision.create_Asked();
			const r = D.BashRoute(v, i.stage === "monitor", i.stage === "fallback" || i.stage === "jev", i.forcedAsk, i.hasUI, i.approved, i.outside !== undefined, i.walled, i.backend === "seatbelt", i.paused, i.configured, i.enabled, i.job === true);
			return r.is_Box ? "box" : r.is_Card ? "card" : r.is_Block ? "block" : "legacy";
		},
		/** SPEC-boundary I.wall, V32 (T22): Decide.WallAsk for walls.ts askFromFacts's facts, as "told", "protected", "protected-once" or "folder-<n>". */
		wallAsk: (f: WallFacts): string => {
			const r = D.WallAsk(Decide.WallRec.create_WallRec(f.attributed, f.write, f.absolute, f.ungrantable !== undefined, f.folder !== undefined, f.already, f.gitControl, f.protectedName, f.holderOk, f.widerOk));
			return r.is_Told ? "told" : r.is_Protected ? (r.dtor_onceOnly ? "protected-once" : "protected") : `folder-${String(r.dtor_offers)}`;
		},
		/** SPEC-boundary I.door, V19 (T23): Decide.DoorVerdictOf for door/verdict.ts doorFromFacts's facts. */
		doorVerdict: (f: DoorFacts): "refuse" | "card" | "run" => {
			const r = D.DoorVerdictOf(Decide.DoorFacts.create_DoorFacts(f.member, f.hardDenied, f.denyRule, f.refusedName, f.found, f.refusedReal, f.boxWritable, f.badArg, f.serviceStart, f.overBudget, f.ownPane, f.served, f.refusedKey, f.plain, f.marked, f.answered));
			return r.is_DoorRefuse ? "refuse" : r.is_DoorCard ? "card" : "run";
		},
		/** SPEC-boundary I.job, I.keep (T24 P3.2): Decide.DoorJobOf for door/job.ts doorJobFromFacts's facts. */
		doorJob: (f: DoorJobFacts, tartOk: boolean): "refuse" | "card" => {
			const d = f.door;
			const door = Decide.DoorFacts.create_DoorFacts(d.member, d.hardDenied, d.denyRule, d.refusedName, d.found, d.refusedReal, d.boxWritable, d.badArg, d.serviceStart, d.overBudget, d.ownPane, d.served, d.refusedKey, d.plain, d.marked, d.answered);
			const r = D.DoorJobOf(Decide.DoorJobFacts.create_DoorJobFacts(door, f.inFlight, f.setid, f.selfSandbox, f.tartRun, f.refusedJob, f.jobsReady, f.hasUI), tartOk);
			return r.is_DoorJobRefuse ? "refuse" : "card";
		},
		/** SPEC-decidable I.budget (T23 P2.3): Decide.FitsBudget with src/budget.ts's limits. */
		/** SPEC-boundary I.door, V20, V32 (T23 P2.4): Decide.SocketAskOf for box/sockets.ts socketFromFacts's facts. */
		socketAsk: (f: SocketFacts): { ask: "none" | "told" | "card"; session: boolean; door: boolean } => {
			const r = D.SocketAskOf(Decide.SocketFacts.create_SocketFacts(f.socket, f.attributed, f.doorOnly, f.dialer));
			return r.is_SNone ? { ask: "none", session: false, door: false } : r.is_STold ? { ask: "told", session: false, door: false } : { ask: "card", session: r.dtor_session, door: r.dtor_door };
		},
		/** V20 (T23 P2.4): Decide.SocketAllowed for socketAllowFromFacts. */
		socketAllowed: (f: { answered: boolean; doorAnswer: boolean; doorOnly: boolean }): boolean => D.SocketAllowed(f.answered, f.doorAnswer, f.doorOnly),
		fitsBudget: (bytes: number, args: number, showable: boolean): boolean => D.FitsBudget(new BigNumber(bytes), new BigNumber(args), showable, new BigNumber(BUDGET_BYTES), new BigNumber(BUDGET_ARGS)),
		/** SPEC-boundary I.door, V19, V20, V27 (T23 P2.2): Decide.BuiltinVerdictOf for door/builtin.ts builtinFromFacts's facts. */
		builtinVerdict: (f: BuiltinFacts): BuiltinKind => {
			const r = D.BuiltinVerdictOf(Decide.BuiltinFacts.create_BuiltinFacts(f.member, f.badProgram, f.denied, f.badOption, f.badArg, f.stdinScript, f.gitRefused, f.local, f.preflightRefused, f.configRefused, f.overBudget, f.refusedKey, f.push, f.marked, f.mustAsk, f.unexpandable, f.pin, f.machine, f.session));
			return r.is_BRefuse ? "refuse" : r.is_BCard ? "card" : r.is_BRunLocal ? "run-local" : r.is_BRunPin ? "run-pin" : r.is_BRunMachine ? "run-machine" : "run-session";
		},
		/** SPEC-decidable I.admit, V31 (T23 P2.5): Decide.AdmitTool over an admit list, the four facts abstracted as one string. */
		admitTool: (name: string, builtinPath: boolean, facts: string, list: { tool: string; role: "plain" | "gated"; facts: string }[]): "admit" | "gate" | "refuse" => {
			const entries = list.map((e) => Decide.AdmitEntry.create_AdmitEntry(str(e.tool), e.role === "gated" ? Decide.Role.create_GatedRole() : Decide.Role.create_Plain(), str(e.facts)));
			const r = D.AdmitTool(Decide.ToolId.create_ToolId(str(name), builtinPath, str(facts)), _dafny.Seq.of(...entries));
			return r.is_Admitted ? "admit" : r.is_Gated ? "gate" : "refuse";
		},
		decide: (rules: Rule[], q: ModelReq): Verdict => {
			const d = D.DecideN(_dafny.Map.Empty, _dafny.Seq.of(...rules.map(toRule)), toReq(q));
			return d.is_Allowed ? "Allowed" : d.is_Denied ? "Denied" : "Asked";
		},
	};
}

export type Model = ReturnType<typeof loadModel>;
