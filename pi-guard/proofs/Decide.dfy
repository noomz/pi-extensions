// The save step (store.ts prepareSave + save) and the decision pipeline of
// decide.ts analyse(), over the Rules model. Facts computed outside the rule
// language (hard-deny, monitor, provenance, read-only built-ins, cd-only) are
// free fields, so each theorem holds for any combination of them.
include "Rules.dfy"

module Decide {
  import opened Rules
  import G = Glob

  datatype Decision = Allowed | Asked | Denied

  // legacyUnseen (SPEC-decidable V20): the call has what an exact rule without a grant never saw: a flag =value, or an
  // assignment or export reaching its environment.
  // neverW (SPEC-boundary I.never, V37 at T21, T22): an edit or write whose path is a never-list entry, never written or
  // never read (src/box/policy.ts neverListEntry). No rule, trusted folder or built-in policy covers it, and from T22
  // analyse() refuses it (neverListReason), after the deny rules and before the monitor and provenance.
  datatype Subj = Subj(c: Call, builtin: bool, onlySetsDir: bool, legacyUnseen: bool, neverW: bool)

  // SPEC-decidable V23, admit.ts lifetimeWhy: the call starts a job that outlives it. Never with unresolved, which is
  // an edit or write. T24 (SPEC-boundary I.job) splits it: outlivesJob, every lifetime form is local and stays in the box
  // (admit.ts jobFormWhy, no remote one); outlivesOther, any other (a remote script's, a service start, setsid). jobsOn:
  // the session runs jobs in the box (DecideDeps.jobs). A job form is refused only with jobs off (give-up 5).
  datatype Req = Req(
    subjects: seq<Subj>, unresolved: bool, hardDenied: bool, monitorDenied: bool,
    parseOk: bool, provenance: bool, outlivesJob: bool, outlivesOther: bool, jobsOn: bool)

  predicate LifeRefused(q: Req) { q.outlivesOther || (q.outlivesJob && !q.jobsOn) }

  predicate HostCd(rules: seq<Rule>, s: Subj) {
    s.c.tool == Bash && s.c.host.Some? && s.onlySetsDir &&
    exists r :: r in rules && r.effect == Allow && r.host == s.c.host
  }

  predicate Covered(rules: seq<Rule>, s: Subj) {
    !s.neverW && (s.builtin || HostCd(rules, s) || exists r :: r in rules && r.effect == Allow && Matches(r, s.c))
  }

  predicate HitBy(rules: seq<Rule>, q: Req, e: Effect) {
    exists s, r :: s in q.subjects && r in rules && r.effect == e && Matches(r, s.c)
  }

  predicate NeverHit(q: Req) { exists s :: s in q.subjects && s.neverW }

  // analyse(): unresolved path, hard-deny, unsupervised job (V23), deny rules, the never lists (T22), monitor, provenance,
  // then coverage and ask rules (B23: deny rules before the monitor; all deny, so this order of the model is unchanged).
  function Decide(rules: seq<Rule>, q: Req): Decision {
    if q.unresolved then Asked
    else if q.hardDenied || LifeRefused(q) || q.monitorDenied then Denied
    else if HitBy(rules, q, Deny) || NeverHit(q) then Denied
    else if q.provenance then Asked
    else if |q.subjects| > 0 && q.parseOk && (forall s :: s in q.subjects ==> Covered(rules, s)) && !HitBy(rules, q, Ask) then Allowed
    else Asked
  }

  // ---------------------------------------------------------------------------
  // S3: checkS3() in harddeny.ts. confined is the path test the model cannot
  // express: pathGlob set, not "/**", and home not inside its directory.

  const DISK: set<string> := {"mkfs", "wipefs", "fdisk", "sfdisk", "parted", "mkswap", "shutdown", "reboot", "halt", "poweroff"}
  const SHELLS: set<string> := {"sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "csh", "tcsh"}

  predicate IsDisk(p: string) { p in DISK || G.StartsWith(p, "mkfs.") }

  function DangerFlags(p: string): seq<string> {
    if p == "rm" then ["-r", "-R", "--recursive"]
    else if p == "chmod" || p == "chown" || p == "chgrp" then ["-R", "--recursive"]
    else if p == "git" then ["--force", "-f", "--force-with-lease", "--hard", "-D", "--no-verify", "--mirror", "--delete", "-c", "--config-env", "--exec-path"]
    else if p == "find" then ["-delete", "-exec", "-execdir"]
    else []
  }

  // danger.filter(f => !denied.has(f) && (allowList === undefined || allowList.some(a => flagHits(a, f))))
  function Missing(danger: seq<string>, denied: seq<string>, allow: Option<seq<string>>): seq<string> {
    if |danger| == 0 then []
    else (if danger[0] !in denied && (allow.None? || exists a :: a in allow.v && Hits(a, danger[0])) then [danger[0]] else []) + Missing(danger[1..], denied, allow)
  }

  lemma MissingFacts(danger: seq<string>, denied: seq<string>, allow: Option<seq<string>>, d: string, a: string)
    requires d in danger && (allow.None? || (a in allow.v && Hits(a, d)))
    ensures d in denied || d in Missing(danger, denied, allow)
  {
    if danger[0] != d { MissingFacts(danger[1..], denied, allow, d, a); }
  }

  predicate Truthy'(o: Option<string>) { o.Some? && o.v != "" }

  function CheckS3(rule: Rule, confined: bool): Option<Rule> {
    if rule.host.Some? && rule.tool != RBash then None
    else if rule.effect != Allow then Some(rule)
    else if rule.readonly then
      (if Truthy'(rule.host) && !Truthy(rule.program) && |OrEmpty(rule.argv)| == 0 then Some(rule) else None)
    else if rule.host.Some? && rule.pathGlob.Some? then None
    else if rule.tool == REdit || rule.tool == RWrite then (if rule.pathGlob.None? then None else Some(rule))
    else if rule.tool == RAny then None
    else if !Truthy(rule.program) then None
    else
      var p := rule.program.v;
      if IsDisk(p) || p == "dd" || p == "init" then None
      else if (p in SHELLS || p in {"eval", "source", ".", "sudo", "doas", "xargs", "env"}) && rule.extraArgs then None
      else
        var danger := DangerFlags(p);
        if rule.extraArgs && |danger| > 0 then
          var denied := OrEmpty(rule.deny);
          var missing := Missing(danger, denied, rule.allow);
          var needed := if p in {"rm", "chmod", "chown", "chgrp", "find"} && confined then [] else missing;
          if |needed| > 0 then Some(rule.(deny := Some(denied + needed))) else Some(rule)
        else Some(rule)
  }

  // ---------------------------------------------------------------------------
  // Save: prepareSave() then S2, then append.

  // prepareSave(): allow only, not once-only, S3, project confinement (narrowToRoot), S1.
  function PrepareSave(cand: Rule, c0: Call, confined: bool, narrowToRoot: bool, rootGlob: string): Option<Rule> {
    if cand.effect != Allow then None
    else if c0.tool == Bash && c0.onceOnly then None
    else
      var s3 := CheckS3(cand, confined);
      if s3.None? then None
      else
        var rule := if narrowToRoot then s3.v.(pathGlob := Some(rootGlob)) else s3.v;
        if Matches(rule, c0) then Some(rule) else None
  }

  function Save(store: seq<Rule>, cand: Rule, shown: Rule, c0: Call, confined: bool, narrowToRoot: bool, rootGlob: string): seq<Rule> {
    var prep := PrepareSave(cand, c0, confined, narrowToRoot, rootGlob);
    if prep.Some? && Contains(shown, prep.v) then store + [prep.v] else store
  }

  // ---------------------------------------------------------------------------

  lemma HardDenyNeverAllows(rules: seq<Rule>, q: Req)
    requires q.hardDenied || q.monitorDenied
    ensures Decide(rules, q) != Allowed
  {}

  lemma DenyPrecedence(rules: seq<Rule>, q: Req)
    requires HitBy(rules, q, Deny)
    ensures Decide(rules, q) != Allowed
    ensures !q.unresolved ==> Decide(rules, q) == Denied
  {}

  lemma AskPrecedence(rules: seq<Rule>, q: Req)
    requires HitBy(rules, q, Ask)
    ensures Decide(rules, q) != Allowed
  {}

  // ---------------------------------------------------------------------------
  // SPEC-decidable I.owed (owedOf() in decide.ts) on the facts Decide reads: what the whole request is owed before any
  // route. review: a person must answer (a card, or blocked without a UI). A monitor verdict is shown as a card, so it
  // owes a review; a deny rule answers before the monitor (B23), so it owes a denial.

  datatype Owed = Owed(denied: bool, review: bool)

  function OwedOf(rules: seq<Rule>, q: Req): Owed {
    if q.unresolved then Owed(false, true)
    else if q.hardDenied || LifeRefused(q) || HitBy(rules, q, Deny) || NeverHit(q) then Owed(true, false)
    else if q.monitorDenied then Owed(false, true)
    else Owed(false, Decide(rules, q) != Allowed)
  }

  // V19: owed never asks less than the verdict. A call not allowed owes a denial or a review.
  lemma OwedNeverDropped(rules: seq<Rule>, q: Req)
    requires Decide(rules, q) != Allowed
    ensures OwedOf(rules, q).denied || OwedOf(rules, q).review
  {}

  // V19: a denial owed is a denial decided; an allowed call owes nothing.
  lemma OwedDenialIsDecided(rules: seq<Rule>, q: Req)
    ensures OwedOf(rules, q).denied ==> Decide(rules, q) == Denied
    ensures Decide(rules, q) == Allowed ==> OwedOf(rules, q) == Owed(false, false)
  {}

  // V19, B23: a saved deny rule is a denial owed, whatever the monitor says; a saved ask rule owes at least a review.
  lemma RulesOweFirst(rules: seq<Rule>, q: Req)
    ensures !q.unresolved && HitBy(rules, q, Deny) ==> OwedOf(rules, q).denied
    ensures HitBy(rules, q, Ask) ==> OwedOf(rules, q).denied || OwedOf(rules, q).review
  {
    if HitBy(rules, q, Ask) { AskPrecedence(rules, q); OwedNeverDropped(rules, q); }
  }

  // V18: a part never approves the whole. A call that is not allowed stays not allowed when more subjects join it.
  lemma WholeOrNothing(rules: seq<Rule>, q: Req, extra: seq<Subj>)
    requires |q.subjects| > 0 && Decide(rules, q) != Allowed
    ensures Decide(rules, q.(subjects := q.subjects + extra)) != Allowed
  {
    var w := q.(subjects := q.subjects + extra);
    assert forall s :: s in q.subjects ==> s in w.subjects;
    if HitBy(rules, q, Deny) {
      var s, r :| s in q.subjects && r in rules && r.effect == Deny && Matches(r, s.c);
      assert HitBy(rules, w, Deny);
    }
    if HitBy(rules, q, Ask) {
      var s, r :| s in q.subjects && r in rules && r.effect == Ask && Matches(r, s.c);
      assert HitBy(rules, w, Ask);
    }
    if !(forall s :: s in q.subjects ==> Covered(rules, s)) {
      var s :| s in q.subjects && !Covered(rules, s);
      assert s in w.subjects;
    }
  }

  // ---------------------------------------------------------------------------
  // SPEC-decidable V20: a kept answer means what was shown. grants.ts keptExactly() narrows an exact allow rule (no
  // extra args) beside the closed rule language: with a grant, the call is its saved call; without one (saved before
  // grants), the call's flags are the rule's saved flags as a set. Matches() and Rules.dfy are unchanged (SPEC.md V14).
  // The model's flags are names, so flag values, redirects and assignments (kept by a real grant) are not modelled.

  predicate IsExact(r: Rule) { r.effect == Allow && !r.readonly && !r.extraArgs && r.tool != REdit && r.tool != RWrite }

  predicate KeptExactly(grants: map<Rule, Call>, r: Rule, s: Subj) {
    !IsExact(r) || s.c.tool != Bash ||
    (if r in grants then s.c == grants[r] else Subset(s.c.flags, OrEmpty(r.allow)) && Subset(OrEmpty(r.allow), s.c.flags) && !s.legacyUnseen)
  }

  predicate CoveredN(grants: map<Rule, Call>, rules: seq<Rule>, s: Subj) {
    !s.neverW && (s.builtin || HostCd(rules, s) || exists r :: r in rules && r.effect == Allow && Matches(r, s.c) && KeptExactly(grants, r, s))
  }

  function DecideN(grants: map<Rule, Call>, rules: seq<Rule>, q: Req): Decision {
    if q.unresolved then Asked
    else if q.hardDenied || LifeRefused(q) || q.monitorDenied then Denied
    else if HitBy(rules, q, Deny) || NeverHit(q) then Denied
    else if q.provenance then Asked
    else if |q.subjects| > 0 && q.parseOk && (forall s :: s in q.subjects ==> CoveredN(grants, rules, s)) && !HitBy(rules, q, Ask) then Allowed
    else Asked
  }

  function OwedOfN(grants: map<Rule, Call>, rules: seq<Rule>, q: Req): Owed {
    if q.unresolved then Owed(false, true)
    else if q.hardDenied || LifeRefused(q) || HitBy(rules, q, Deny) || NeverHit(q) then Owed(true, false)
    else if q.monitorDenied then Owed(false, true)
    else Owed(false, DecideN(grants, rules, q) != Allowed)
  }

  lemma CoveredNarrowed(grants: map<Rule, Call>, rules: seq<Rule>, s: Subj)
    ensures CoveredN(grants, rules, s) ==> Covered(rules, s)
  {}

  // V20 + V17: narrowing only removes coverage. What is allowed narrowed was allowed before; denials are unchanged.
  lemma NarrowingOnlyRemoves(grants: map<Rule, Call>, rules: seq<Rule>, q: Req)
    ensures DecideN(grants, rules, q) == Allowed ==> Decide(rules, q) == Allowed
    ensures DecideN(grants, rules, q) == Denied <==> Decide(rules, q) == Denied
  {
    forall s | s in q.subjects { CoveredNarrowed(grants, rules, s); }
  }

  // V20: a granted exact rule covers its saved call and nothing else.
  lemma GrantCoversOnlyItself(grants: map<Rule, Call>, r: Rule, s: Subj)
    requires r in grants && IsExact(r) && s.c.tool == Bash && KeptExactly(grants, r, s)
    ensures s.c == grants[r]
  {}

  // V20 (owner decisions 2026-12-15): an exact rule saved before grants keeps exactly its saved flags, with no =value or
  // environment assignment.
  lemma LegacyExactKeepsFlags(grants: map<Rule, Call>, r: Rule, s: Subj)
    requires r !in grants && IsExact(r) && s.c.tool == Bash && KeptExactly(grants, r, s)
    ensures !s.legacyUnseen && forall f :: f in s.c.flags <==> f in OrEmpty(r.allow)
  {}

  // SPEC-boundary V37 (T21, T22): a call with a never-list subject whose path resolves is denied, whatever the rules or
  // grants say, and owes a denial, never a review a person could answer.
  lemma NeverWrittenNotAllowed(grants: map<Rule, Call>, rules: seq<Rule>, q: Req, s: Subj)
    requires s in q.subjects && s.neverW && !q.unresolved
    ensures DecideN(grants, rules, q) == Denied && Decide(rules, q) == Denied
    ensures OwedOfN(grants, rules, q).denied && OwedOf(rules, q).denied
  {
    assert NeverHit(q);
  }

  // V37 under V17: the never-written fact only removes coverage. A subject covered with it is covered without it.
  lemma NeverWrittenOnlyRemoves(grants: map<Rule, Call>, rules: seq<Rule>, s: Subj)
    ensures CoveredN(grants, rules, s) ==> CoveredN(grants, rules, s.(neverW := false))
    ensures Covered(rules, s) ==> Covered(rules, s.(neverW := false))
  {
    var t := s.(neverW := false);
    assert HostCd(rules, s) == HostCd(rules, t);
    assert forall r :: KeptExactly(grants, r, s) == KeptExactly(grants, r, t);
  }

  // V19 under narrowing: a call not allowed still owes a denial or a review.
  lemma OwedNNeverDropped(grants: map<Rule, Call>, rules: seq<Rule>, q: Req)
    requires DecideN(grants, rules, q) != Allowed
    ensures OwedOfN(grants, rules, q).denied || OwedOfN(grants, rules, q).review
  {}

  // ---------------------------------------------------------------------------
  // SPEC-decidable V23: every door. A job pi-guard cannot supervise is refused whatever the rules or grants say: a denial
  // owed, never a review a person could answer. A tool is admitted only by its reviewed identity (admit.ts admitTool):
  // its name and a built-in source path for that very name (`builtin:<name>`), or (V31, T23 P2.5) the first entry of the
  // admit list (admitList: the built-in default, then the settings entries) whose tool is that name, whose role fits the
  // name, and whose facts all match what pi records (source, scope, origin, path; abstracted here as one value).

  lemma UnsupervisedRefused(grants: map<Rule, Call>, rules: seq<Rule>, q: Req)
    requires LifeRefused(q) && !q.unresolved
    ensures Decide(rules, q) == Denied && DecideN(grants, rules, q) == Denied
    ensures OwedOf(rules, q) == Owed(true, false) && OwedOfN(grants, rules, q) == Owed(true, false)
  {}

  // T24 (V23 staging): a lifetime form in a remote script, a service start or setsid is refused whatever jobsOn says.
  lemma RemoteLifetimeRefused(grants: map<Rule, Call>, rules: seq<Rule>, q: Req)
    requires q.outlivesOther && !q.unresolved
    ensures DecideN(grants, rules, q) == Denied && OwedOfN(grants, rules, q) == Owed(true, false)
  {}

  // T24: with jobs off a job form is refused exactly as the 9c73fae model refused every lifetime form.
  lemma JobsOffAsBase(grants: map<Rule, Call>, rules: seq<Rule>, q: Req)
    requires !q.jobsOn
    ensures DecideN(grants, rules, q) == DecideN(grants, rules, q.(outlivesOther := q.outlivesOther || q.outlivesJob, outlivesJob := false))
    ensures OwedOfN(grants, rules, q) == OwedOfN(grants, rules, q.(outlivesOther := q.outlivesOther || q.outlivesJob, outlivesJob := false))
  {}

  // T24, give-up 5: with jobs on, a call whose only lifetime forms stay in the box gets its foreground verdict; nothing
  // but its lifetime moves.
  lemma JobFormForegroundVerdict(grants: map<Rule, Call>, rules: seq<Rule>, q: Req)
    requires q.jobsOn && !q.outlivesOther
    ensures DecideN(grants, rules, q) == DecideN(grants, rules, q.(outlivesJob := false))
    ensures OwedOfN(grants, rules, q) == OwedOfN(grants, rules, q.(outlivesJob := false))
  {}

  datatype ToolId = ToolId(name: string, builtinPath: bool, facts: string)
  datatype Admission = Admitted | Gated | Refused
  datatype Role = Plain | GatedRole
  datatype AdmitEntry = AdmitEntry(tool: string, role: Role, facts: string)

  const READERS: set<string> := {"read", "grep", "find", "ls"}
  const GATED: set<string> := {"bash", "edit", "write"}

  // admit.ts roleRefusal: job_run takes no role (V23), the gated role only for bash, edit and write, the plain role for
  // every other name, so an extension's bash never runs without the gate.
  predicate RoleFits(name: string, role: Role) {
    name != "job_run" && (role == GatedRole <==> name in GATED)
  }

  predicate EntryAdmits(e: AdmitEntry, t: ToolId) {
    e.tool == t.name && RoleFits(t.name, e.role) && e.facts == t.facts
  }

  // admit.ts admittedBy: the first entry that admits the tool gives its role.
  function ListAdmit(t: ToolId, list: seq<AdmitEntry>): Admission
    decreases |list|
  {
    if |list| == 0 then Refused
    else if EntryAdmits(list[0], t) then (if list[0].role == GatedRole then Gated else Admitted)
    else ListAdmit(t, list[1..])
  }

  function AdmitTool(t: ToolId, list: seq<AdmitEntry>): Admission {
    if t.builtinPath && t.name in READERS then Admitted
    else if t.builtinPath && t.name in GATED then Gated
    else if t.name == "job_run" then Refused
    else ListAdmit(t, list)
  }

  lemma ListAdmitFrom(t: ToolId, list: seq<AdmitEntry>)
    decreases |list|
    ensures ListAdmit(t, list) != Refused ==> exists i :: 0 <= i < |list| && EntryAdmits(list[i], t)
    ensures ListAdmit(t, list) == Gated ==> exists i :: 0 <= i < |list| && EntryAdmits(list[i], t) && list[i].role == GatedRole
    ensures ListAdmit(t, list) == Admitted ==> exists i :: 0 <= i < |list| && EntryAdmits(list[i], t) && list[i].role == Plain
  {
    if |list| > 0 && !EntryAdmits(list[0], t) {
      ListAdmitFrom(t, list[1..]);
      if ListAdmit(t, list[1..]) != Refused {
        var i :| 0 <= i < |list[1..]| && EntryAdmits(list[1..][i], t) && (ListAdmit(t, list[1..]) == Gated ==> list[1..][i].role == GatedRole) && (ListAdmit(t, list[1..]) == Admitted ==> list[1..][i].role == Plain);
        assert list[i + 1] == list[1..][i];
      }
    }
  }

  // Only pi's own seven tools and the tools an entry of the list admits get through; an extension's tool under a
  // built-in name that no entry admits is refused, never gated; job_run is refused whatever the list says (V23); an
  // admitted (ungated) tool is never bash, edit or write.
  lemma NotReviewedRefused(t: ToolId, list: seq<AdmitEntry>)
    ensures AdmitTool(t, list) != Refused ==> (t.builtinPath && t.name in READERS + GATED) || exists i :: 0 <= i < |list| && EntryAdmits(list[i], t)
    ensures !t.builtinPath && (forall e :: e in list ==> !EntryAdmits(e, t)) ==> AdmitTool(t, list) == Refused
    ensures t.name == "job_run" ==> AdmitTool(t, list) == Refused
    ensures AdmitTool(t, list) == Admitted ==> t.name !in GATED
  {
    ListAdmitFrom(t, list);
  }

  // V31: a tool admitted by an entry takes the role of that entry, which fits its name: the gated role only for bash,
  // edit and write (the same gate as pi's own), the plain role for no gated name. A list change never admits job_run.
  lemma AttestedOnlyInRole(t: ToolId, list: seq<AdmitEntry>)
    requires !t.builtinPath
    ensures AdmitTool(t, list) == Gated ==> t.name in GATED
    ensures AdmitTool(t, list) == Admitted ==> t.name !in GATED && t.name != "job_run"
    ensures AdmitTool(t, list) == ListAdmit(t, list) || t.name == "job_run"
  {
    ListAdmitFrom(t, list);
  }

  // T23 P2.5: a plain-role entry never gives Gated, and the gated role is given only to a GATED name. With only plain
  // entries for the tool, it is admitted ungated or refused, never gated (and then it is no gated name).
  lemma PlainNeverGated(t: ToolId, list: seq<AdmitEntry>)
    requires !t.builtinPath
    ensures AdmitTool(t, list) == Gated ==> t.name in GATED && exists i :: 0 <= i < |list| && EntryAdmits(list[i], t) && list[i].role == GatedRole
    ensures (forall e :: e in list && e.tool == t.name ==> e.role == Plain) ==> AdmitTool(t, list) != Gated
  {
    ListAdmitFrom(t, list);
  }

  // A save appends one allow rule R with S1 and S2.
  lemma SaveFacts(store: seq<Rule>, cand: Rule, shown: Rule, c0: Call, confined: bool, narrowToRoot: bool, rootGlob: string)
    ensures var s := Save(store, cand, shown, c0, confined, narrowToRoot, rootGlob);
      s == store ||
      (|s| == |store| + 1 && s[..|store|] == store &&
       s[|store|].effect == Allow && Contains(shown, s[|store|]) && Matches(s[|store|], c0))
  {}

  // After a save, every subject of an allowed call was covered before, or is
  // matched by the shown rule G, or only sets the directory on G's host.
  lemma SaveNeverWidens(store: seq<Rule>, cand: Rule, shown: Rule, c0: Call, confined: bool, narrowToRoot: bool, rootGlob: string, q: Req)
    requires Decide(Save(store, cand, shown, c0, confined, narrowToRoot, rootGlob), q) == Allowed
    ensures !q.unresolved && !q.hardDenied && !q.monitorDenied && !q.provenance && q.parseOk && |q.subjects| > 0
    ensures !HitBy(store, q, Deny) && !HitBy(store, q, Ask)
    ensures forall s :: s in q.subjects ==>
      Covered(store, s) || Matches(shown, s.c) || (s.onlySetsDir && s.c.tool == Bash && s.c.host.Some? && s.c.host == shown.host)
  {
    var nw := Save(store, cand, shown, c0, confined, narrowToRoot, rootGlob);
    SaveFacts(store, cand, shown, c0, confined, narrowToRoot, rootGlob);
    if nw != store {
      var R := nw[|store|];
      assert forall r :: r in nw ==> r in store || r == R;
      assert forall r :: r in store ==> r in nw;
      if HitBy(store, q, Deny) {
        var s, r :| s in q.subjects && r in store && r.effect == Deny && Matches(r, s.c);
        assert HitBy(nw, q, Deny);
      }
      if HitBy(store, q, Ask) {
        var s, r :| s in q.subjects && r in store && r.effect == Ask && Matches(r, s.c);
        assert HitBy(nw, q, Ask);
      }
      forall s | s in q.subjects
        ensures Covered(store, s) || Matches(shown, s.c) || (s.onlySetsDir && s.c.tool == Bash && s.c.host.Some? && s.c.host == shown.host)
      {
        assert Covered(nw, s);
        if !Covered(store, s) {
          if HostCd(nw, s) && !HostCd(store, s) {
            assert R.host == s.c.host;
          } else if !HostCd(nw, s) {
            var r :| r in nw && r.effect == Allow && Matches(r, s.c);
            assert r == R;
            ContainsSound(shown, R, s.c);
          }
        }
      }
    }
  }

  // Hard-deny clauses the rule language can express, for allow rules S3 accepted.
  function RecursiveOpts(p: string): seq<string> {
    if p == "rm" then ["-r", "-R", "--recursive"]
    else if p == "chmod" || p == "chown" || p == "chgrp" then ["-R", "--recursive"]
    else if p == "find" then ["-delete"]
    else if p == "git" then ["--force", "-f", "--force-with-lease"]
    else []
  }

  // Effect-table fact assumed, not proved: remoteReadonly() rejects every write (tested in test/host.test.ts).
  predicate RemoteReadonlyWrites(c: Call) { c.remoteRO ==> !c.protW }

  lemma S3Disjoint(rule: Rule, confined: bool, c: Call)
    requires CheckS3(rule, confined).Some? && rule.effect == Allow && RemoteReadonlyWrites(c)
    requires Matches(CheckS3(rule, confined).v, c)
    ensures c.tool == Bash ==> !c.protW
    ensures c.tool != Bash ==> !c.pathProt
    ensures c.tool == Bash && !rule.readonly ==> !IsDisk(c.program) && c.program != "dd"
    ensures (c.tool == Bash && !rule.readonly && rule.extraArgs &&
      !(confined && c.program in {"rm", "chmod", "chown", "chgrp", "find"})) ==>
      (forall f, d :: f in c.flags && d in RecursiveOpts(c.program) ==> !Hits(f, d))
  {
    var r2 := CheckS3(rule, confined).v;
    if c.tool == Bash && !rule.readonly && rule.extraArgs && !(confined && c.program in {"rm", "chmod", "chown", "chgrp", "find"}) {
      forall f, d | f in c.flags && d in RecursiveOpts(c.program) ensures !Hits(f, d) {
        if Hits(f, d) {
          var p := rule.program.v;
          assert c.program == p;
          var danger := DangerFlags(p);
          assert d in danger;
          var denied := OrEmpty(rule.deny);
          if rule.allow.Some? { assert f in rule.allow.v; }
          MissingFacts(danger, denied, rule.allow, d, f);
          assert d in OrEmpty(r2.deny);
          assert DeniedBy(r2.deny.v, f);
          assert false;
        }
      }
    }
  }

  // ---------------------------------------------------------------------------
  // SPEC-decidable V21, V22 (keep.ts commitKeeps, box/run.ts finishBox, extensions/guard.ts tool_result). A kept answer
  // is staged at the card and written in one step only when the call ran; a call whose wrapper stopped before the command
  // (release failed, gave up waiting, stopped while it waited for its go-file) is not-run, never ran.

  datatype RunStatus = Ran | Aborted | NotRun

  // finishBox's notRun, then tool_result's signal: what the guard saw of the call's end.
  function StatusOf(releaseFailed: bool, gaveUp: bool, waits: bool, released: bool, stopped: bool): RunStatus {
    if releaseFailed || gaveUp || (waits && !released) then NotRun
    else if stopped then Aborted
    else Ran
  }

  // A boxed run that waited is reported as started only after its go-file said go, and only if nothing stopped it.
  lemma NotRunNeverStarted(releaseFailed: bool, gaveUp: bool, waits: bool, released: bool, stopped: bool)
    ensures waits && !released ==> StatusOf(releaseFailed, gaveUp, waits, released, stopped) == NotRun
    ensures StatusOf(releaseFailed, gaveUp, waits, released, stopped) == Ran ==>
      !releaseFailed && !gaveUp && (!waits || released) && !stopped
  {}

  // commitKeeps over the rule store: ok[i] says whether the i-th staged write works.
  function Commit(store: seq<Rule>, staged: seq<Rule>, ok: seq<bool>, status: RunStatus): seq<Rule>
    requires |ok| == |staged|
  {
    if status == Ran && forall i :: 0 <= i < |ok| ==> ok[i] then store + staged else store
  }

  // Whole or nothing, and nothing unless it ran: a refused, aborted or not-run request leaves the store as it was.
  lemma KeptOnlyAfterRun(store: seq<Rule>, staged: seq<Rule>, ok: seq<bool>, status: RunStatus)
    requires |ok| == |staged|
    ensures status != Ran ==> Commit(store, staged, ok, status) == store
    ensures Commit(store, staged, ok, status) == store || Commit(store, staged, ok, status) == store + staged
    ensures (exists i :: 0 <= i < |ok| && !ok[i]) ==> Commit(store, staged, ok, status) == store
  {}

  // TraceMonitor.clearIfNoReadSince: mark is the secret-read count when the card was shown, readsNow the count at commit.
  function ClearCommit(tainted: bool, mark: nat, readsNow: nat): bool {
    if readsNow == mark then false else tainted
  }

  // A clear applies only to the history the person reviewed: a secret read after the card keeps the taint.
  lemma ClearKeepsLaterRead(tainted: bool, mark: nat, readsNow: nat)
    ensures readsNow != mark ==> ClearCommit(tainted, mark, readsNow) == tainted
  {}

  // SPEC-boundary V34 (T22): route.ts bashRoute. classifierAsk: the stage is fallback or jev (the classifier's own ask);
  // monitorStage: the monitor's verdict. Box: run it boxed now; Card: a person answers first; Block: refused; Legacy:
  // the aeb7e07 route (box/run.ts planBox's own body).
  datatype Route = Box | Card | Block | Legacy

  function BashRoute(v: Decision, monitorStage: bool, classifierAsk: bool, forcedAsk: bool, hasUI: bool, approved: bool,
                     outside: bool, walled: bool, seatbelt: bool, paused: bool, configured: bool, enabled: bool, job: bool): Route {
    // T24 (review G1 F2): a job's call runs in the box or is blocked, checked before the monitor card.
    if job && (!seatbelt || paused || !configured || !enabled || !hasUI || outside || walled) then Block
    else if !seatbelt || paused || !configured || !enabled then Legacy
    else if v == Denied then (if monitorStage && hasUI then (if approved && !outside && !walled then Box else Card) else Block)
    else if outside || walled then Legacy
    else if v == Allowed then Box
    else if forcedAsk || !classifierAsk then (if approved then Box else Card)
    else Box
  }

  // An allowed call that needs neither the network nor a host program, and never hit a wall, runs boxed on Seatbelt.
  lemma AllowBoxableNeverHost(monitorStage: bool, classifierAsk: bool, forcedAsk: bool, hasUI: bool, approved: bool)
    ensures BashRoute(Allowed, monitorStage, classifierAsk, forcedAsk, hasUI, approved, false, false, true, false, true, true, false) == Box
  {}

  // Linux (no Seatbelt), /guard off, sandbox not set up, and a session whose box does not work keep the aeb7e07 route
  // for every verdict (finding 13 of the Gemini review of P1.2: paused and not configured too).
  lemma LinuxLegacy(v: Decision, monitorStage: bool, classifierAsk: bool, forcedAsk: bool, hasUI: bool, approved: bool,
                    outside: bool, walled: bool, seatbelt: bool, paused: bool, configured: bool, enabled: bool)
    ensures !seatbelt || paused || !configured || !enabled ==> BashRoute(v, monitorStage, classifierAsk, forcedAsk, hasUI, approved, outside, walled, seatbelt, paused, configured, enabled, false) == Legacy
  {}

  // T24 (I.job, D5, review G1 F2): a job's call never takes the aeb7e07 route; where it could not run in the box it is
  // blocked; a yes on its card runs it in the box or nowhere.
  lemma JobNeverLegacy(v: Decision, monitorStage: bool, classifierAsk: bool, forcedAsk: bool, hasUI: bool, approved: bool,
                       outside: bool, walled: bool, seatbelt: bool, paused: bool, configured: bool, enabled: bool)
    ensures BashRoute(v, monitorStage, classifierAsk, forcedAsk, hasUI, approved, outside, walled, seatbelt, paused, configured, enabled, true) != Legacy
    ensures (!seatbelt || paused || !configured || !enabled || !hasUI || outside || walled) ==> BashRoute(v, monitorStage, classifierAsk, forcedAsk, hasUI, approved, outside, walled, seatbelt, paused, configured, enabled, true) == Block
    ensures approved ==> BashRoute(v, monitorStage, classifierAsk, forcedAsk, hasUI, approved, outside, walled, seatbelt, paused, configured, enabled, true) in {Box, Block}
  {}

  // SPEC-boundary I.wall, V32, V37 (T22): box/walls.ts askFromFacts over the facts wallFacts computes, each a free
  // boolean. Told: no card; Protected(onceOnly): one exact path in a session folder; Folder(n): n folders offered.
  datatype WallRec = WallRec(attributed: bool, write: bool, absolute: bool, ungrantable: bool, inFolder: bool, already: bool,
                             gitControl: bool, protectedName: bool, holderOk: bool, widerOk: bool)
  datatype WallAnswer = Told | Protected(onceOnly: bool) | Folder(offers: nat)

  function WallAsk(r: WallRec): WallAnswer {
    if !r.attributed || !r.write || !r.absolute || r.ungrantable then Told
    else if r.inFolder then (if r.already then Told else if r.gitControl then Protected(true) else if r.protectedName then Protected(false) else Told)
    else if !r.holderOk then Told
    else Folder(if r.widerOk then 2 else 1)
  }

  // V32: a grant target only from a write record the kernel tagged with this run's mark, on a path an answer may open.
  lemma GrantOnlyAttributed(r: WallRec)
    ensures WallAsk(r) != Told ==> r.attributed && r.write && r.absolute && !r.ungrantable
    ensures WallAsk(r).Folder? ==> !r.inFolder && r.holderOk
    ensures WallAsk(r).Protected? ==> r.inFolder && !r.already && (r.gitControl || r.protectedName)
  {}

  // V37: paths as their components. A folder is offered only when it is not /, not home or above, no session folder's
  // ancestor, and holds no never entry (box/policy.ts containsNever: an entry at or under it).
  predicate PathPrefix(a: seq<string>, b: seq<string>) { |a| <= |b| && a == b[..|a|] }

  predicate Offerable(d: seq<string>, never: set<seq<string>>, home: seq<string>, folders: set<seq<string>>) {
    |d| > 0 && !PathPrefix(d, home) && (forall e :: e in never ==> !PathPrefix(d, e)) && (forall f :: f in folders ==> !PathPrefix(d, f))
  }

  // walls.ts wallFacts and askFromFacts for a target outside every session folder: its holder, then one step wider.
  function Offers(target: seq<string>, never: set<seq<string>>, home: seq<string>, folders: set<seq<string>>): seq<seq<string>>
    requires |target| > 0
  {
    var holder := target[..|target| - 1];
    var wider := if |holder| > 0 then holder[..|holder| - 1] else holder;
    if !Offerable(holder, never, home, folders) then []
    else if wider != holder && Offerable(wider, never, home, folders) then [holder, wider]
    else [holder]
  }

  lemma OfferNeverContainsNever(target: seq<string>, never: set<seq<string>>, home: seq<string>, folders: set<seq<string>>)
    requires |target| > 0
    ensures forall o :: o in Offers(target, never, home, folders) ==>
      |o| > 0 && !PathPrefix(o, home) && (forall e :: e in never ==> !PathPrefix(o, e)) && (forall f :: f in folders ==> !PathPrefix(o, f))
    ensures forall o :: o in Offers(target, never, home, folders) ==> PathPrefix(o, target) && |target| - |o| <= 2
  {}

  // V33: the session's answers. A card shows for a key neither answered for the session nor refused (walls.ts stillAsked).
  datatype WallState = WallState(answers: set<string>, refusals: set<string>)

  predicate StillAsked(s: WallState, k: string) { k !in s.answers && k !in s.refusals }

  lemma AnsweredNotAskedAgain(s: WallState, k: string)
    ensures !StillAsked(s.(answers := s.answers + {k}), k)
    ensures !StillAsked(s.(refusals := s.refusals + {k}), k)
    ensures forall j :: StillAsked(s.(answers := s.answers + {k}), j) ==> StillAsked(s, j)
    ensures forall j :: StillAsked(s.(refusals := s.refusals + {k}), j) ==> StillAsked(s, j)
  {}

  // Gemini review of P1.2, finding 13 (V34): on Seatbelt with the box working and the guard on, an approved card never
  // sends a boxable call to the host: it runs boxed, or a denial blocks it.
  lemma ApprovedNeverHost(v: Decision, monitorStage: bool, classifierAsk: bool, forcedAsk: bool, hasUI: bool)
    ensures BashRoute(v, monitorStage, classifierAsk, forcedAsk, hasUI, true, false, false, true, false, true, true, false) in {Box, Block}
    ensures v != Denied ==> BashRoute(v, monitorStage, classifierAsk, forcedAsk, hasUI, true, false, false, true, false, true, true, false) == Box
  {}

  // Finding 13: a denial that is not the monitor's (a person cannot answer it) is blocked, never boxed or sent to the
  // host; no denial takes the aeb7e07 route while the box works.
  lemma DeniedNeverHost(monitorStage: bool, classifierAsk: bool, forcedAsk: bool, hasUI: bool, approved: bool, outside: bool, walled: bool)
    ensures !monitorStage ==> BashRoute(Denied, monitorStage, classifierAsk, forcedAsk, hasUI, approved, outside, walled, true, false, true, true, false) == Block
    ensures BashRoute(Denied, monitorStage, classifierAsk, forcedAsk, hasUI, approved, outside, walled, true, false, true, true, false) != Legacy
  {}

  // SPEC-boundary I.door, V19 (T23): door/verdict.ts doorFromFacts over its facts, each a free boolean, in its order:
  // the caller's run in flight, hard-deny, saved deny rules, a refused door program by name, found on the host PATH, a
  // refused program by real path, a program the box can write, a refused argument, a service start, a program a door
  // serves, a key refused this session; then a marked session or no answer asks, an answer runs. P2.3: over the budget
  // (overBudget, from FitsBudget) and herdr into pi's own pane (ownPane) refuse; a plain door call (plain) always asks.
  datatype DoorFacts = DoorFacts(member: bool, hardDenied: bool, denyRule: bool, refusedName: bool, found: bool, refusedReal: bool,
                                 boxWritable: bool, badArg: bool, serviceStart: bool, overBudget: bool, ownPane: bool, served: bool,
                                 refusedKey: bool, plain: bool, marked: bool, answered: bool)
  datatype DoorVerdict = DoorRefuse | DoorCard | DoorRun

  function DoorVerdictOf(f: DoorFacts): DoorVerdict {
    if !f.member || f.hardDenied || f.denyRule || f.refusedName || !f.found || f.refusedReal || f.boxWritable || f.badArg
       || f.serviceStart || f.overBudget || f.ownPane || !f.served || f.refusedKey then DoorRefuse
    else if f.marked || f.plain || !f.answered then DoorCard
    else DoorRun
  }

  // A process the relay let in whose run is not one of this session's calls in flight is refused.
  lemma DoorNeedsMember(f: DoorFacts)
    ensures !f.member ==> DoorVerdictOf(f) == DoorRefuse
  {}

  // A shell, interpreter, wrapper or other refused door program (by name or real path), a program the box can write, and
  // a relative, guard or never-list argument are refused, whatever the answers.
  lemma NoShellDoor(f: DoorFacts)
    ensures f.refusedName || f.refusedReal || f.boxWritable || f.badArg || f.hardDenied || f.denyRule || f.serviceStart ==> DoorVerdictOf(f) == DoorRefuse
  {}

  // V19: a door call runs only with an answer in scope, and never in a session marked by a secret read.
  lemma DoorOwed(f: DoorFacts)
    ensures DoorVerdictOf(f) == DoorRun ==> f.answered && !f.marked
    ensures DoorVerdictOf(f) != DoorRefuse && !f.answered ==> DoorVerdictOf(f) == DoorCard
  {}

  // SPEC-decidable I.budget (T23 P2.3): budget.ts fitsBudget over the bytes and words a door card shows, with the limits
  // as parameters (the model passes src/budget.ts's constants, so the T13 report changes one file and no proof). Review
  // P2.3 #13: showable is false when a word holds a character the card cannot show (budget.ts unshowable).
  function FitsBudget(bytes: nat, args: nat, showable: bool, maxBytes: nat, maxArgs: nat): bool {
    showable && bytes <= maxBytes && args <= maxArgs
  }

  // I.budget: a door call over the budget is refused at every door, whatever the answers; at a built-in door unless it is
  // a local exec, which stays in the box and shows no card.
  lemma OverBudgetRefused(f: DoorFacts, b: BuiltinFacts, bytes: nat, args: nat, showable: bool, maxBytes: nat, maxArgs: nat)
    requires f.overBudget == !FitsBudget(bytes, args, showable, maxBytes, maxArgs)
    requires b.overBudget == !FitsBudget(bytes, args, showable, maxBytes, maxArgs)
    ensures (!showable || bytes > maxBytes || args > maxArgs) ==> DoorVerdictOf(f) == DoorRefuse
    ensures (!showable || bytes > maxBytes || args > maxArgs) && !b.local ==> BuiltinVerdictOf(b) == BRefuse
  {}

  // I.keep (KEEP.door: once), V19: a plain door call never runs on an earlier answer: it is a card (answered Once, it runs
  // that call only) or refused; and herdr into pi's own pane is refused (review F9).
  lemma PlainOnceOnly(f: DoorFacts)
    ensures f.plain ==> DoorVerdictOf(f) != DoorRun
    ensures f.ownPane ==> DoorVerdictOf(f) == DoorRefuse
  {}

  // SPEC-boundary I.job, I.keep, V23 (T24 P3.2): door/job.ts doorJobFromFacts over the door call's facts and its own, each a
  // free boolean, in its order: not in flight or not a member; any plain-door refusal (DoorVerdictOf); a setuid or setgid
  // program, one that sandboxes itself, tart run while tartOk (TART_RUN_JOB) is off; the process-list helper (not plain),
  // a door-job key refused this session (V33), jobs not ready, no person; else a card. There is no run.
  datatype DoorJobFacts = DoorJobFacts(door: DoorFacts, inFlight: bool, setid: bool, selfSandbox: bool, tartRun: bool,
                                       refusedJob: bool, jobsReady: bool, hasUI: bool)
  datatype DoorJobVerdict = DoorJobRefuse | DoorJobCard

  function DoorJobOf(f: DoorJobFacts, tartOk: bool): DoorJobVerdict {
    if !f.inFlight || !f.door.member then DoorJobRefuse
    else if DoorVerdictOf(f.door) == DoorRefuse then DoorJobRefuse
    else if f.setid || f.selfSandbox || (f.tartRun && !tartOk) then DoorJobRefuse
    else if !f.door.plain || f.refusedJob || !f.jobsReady || !f.hasUI then DoorJobRefuse
    else DoorJobCard
  }

  // I.keep (door job: once, never standing): no answer in scope and no mark changes a door job's verdict, so a door job is
  // asked every time it starts; any plain-door refusal is a door-job refusal; a card needs the run in flight, a plain door
  // call, a person, jobs ready and a key not refused.
  lemma DoorJobAlwaysAsks(f: DoorJobFacts, tartOk: bool, answered: bool, marked: bool)
    ensures DoorJobOf(f, tartOk) == DoorJobOf(f.(door := f.door.(answered := answered, marked := marked)), tartOk)
    ensures DoorVerdictOf(f.door) == DoorRefuse ==> DoorJobOf(f, tartOk) == DoorJobRefuse
    ensures DoorJobOf(f, tartOk) == DoorJobCard ==> f.inFlight && f.door.member && f.door.plain && f.hasUI && f.jobsReady && !f.refusedJob
  {}

  // A setuid or setgid program, a program that puts itself in a sandbox, and tart run before its probe passed are refused
  // before start, whatever the answers.
  lemma DoorJobRefusedSetid(f: DoorJobFacts, tartOk: bool)
    ensures f.setid || f.selfSandbox || (f.tartRun && !tartOk) ==> DoorJobOf(f, tartOk) == DoorJobRefuse
  {}

  // SPEC-boundary I.door, V19, V20, V27 (T23 P2.2): door/builtin.ts builtinFromFacts over its facts, each a free boolean,
  // in its order: the caller's run in flight, a bad program (not found, not its family, box-writable), analyse refused the
  // argv text, an option off the allowlist, a bad argument, an ssh script on stdin, a refused git form; then a local exec
  // runs in the box; then a failed git preflight, code-bearing config the box can write, over the budget (P2.3), a refused
  // key refuse; push (git's
  // or a remote script's), a marked session, a saved ask rule or provenance (mustAsk; review P2.2 F12, F14) and an
  // unreadable remote script ask; a sandbox pin, a machine answer, a session answer run; else a card.
  datatype BuiltinFacts = BuiltinFacts(member: bool, badProgram: bool, denied: bool, badOption: bool, badArg: bool, stdinScript: bool,
                                       gitRefused: bool, local: bool, preflightRefused: bool, configRefused: bool, overBudget: bool, refusedKey: bool,
                                       push: bool, marked: bool, mustAsk: bool, unexpandable: bool, pin: bool, machine: bool, session: bool)
  datatype BuiltinKind = BRefuse | BCard | BRunLocal | BRunPin | BRunMachine | BRunSession

  function BuiltinVerdictOf(f: BuiltinFacts): BuiltinKind {
    if !f.member || f.badProgram || f.denied || f.badOption || f.badArg || f.stdinScript || f.gitRefused then BRefuse
    else if f.local then BRunLocal
    else if f.preflightRefused || f.configRefused || f.overBudget || f.refusedKey then BRefuse
    else if f.push || f.marked || f.mustAsk || f.unexpandable then BCard
    else if f.pin then BRunPin
    else if f.machine then BRunMachine
    else if f.session then BRunSession
    else BCard
  }

  // V27: a push that reaches the host asks every time, whatever answer (session, machine, pin) exists.
  lemma PushAlwaysAsks(f: BuiltinFacts)
    ensures f.push && !f.local ==> BuiltinVerdictOf(f) == BRefuse || BuiltinVerdictOf(f) == BCard
  {}

  // A session marked by a secret read asks at every built-in door call that reaches the host; only a local exec, which
  // stays in the box, runs without a card.
  lemma MarkedAsksAtDoor(f: BuiltinFacts)
    ensures f.marked ==> BuiltinVerdictOf(f) in {BRefuse, BCard, BRunLocal}
    ensures BuiltinVerdictOf(f) == BRunLocal ==> f.local
  {}

  // V20, V19: a machine answer runs a call only when the machine fact holds (ssh to that destination, a remote script
  // pi-guard can read), never a push or an unreadable script; every run names an answer in scope.
  lemma MachineOnlyThatMachine(f: BuiltinFacts)
    ensures BuiltinVerdictOf(f) == BRunMachine ==> f.machine && !f.push && !f.marked && !f.mustAsk && !f.unexpandable && !f.local
    ensures BuiltinVerdictOf(f) == BRunPin ==> f.pin && !f.push && !f.marked && !f.mustAsk
    ensures BuiltinVerdictOf(f) == BRunSession ==> f.session && !f.push && !f.marked && !f.mustAsk && !f.unexpandable
    ensures !f.member ==> BuiltinVerdictOf(f) == BRefuse
  {}

  // Review P2.2 F14: a saved ask rule or provenance (mustAsk) asks at every built-in door call that reaches the host,
  // whatever pin, machine or session answer exists.
  // SPEC-boundary I.door, I.wall, V20, V32 (T23 P2.4): box/sockets.ts socketFromFacts over its facts, each a free boolean:
  // no card for a record that is no unix-socket connect, told when the kernel did not tag it with this run's mark, else a
  // socket card whose session offer needs a socket that is not door only (herdr, IPC, docker, tmux, pi-guard's own, hidden
  // or never listed: socketDoorOnly), with door per call when a plain door may run the dialer.
  datatype SocketFacts = SocketFacts(socket: bool, attributed: bool, doorOnly: bool, dialer: bool)
  datatype SocketAsk = SNone | STold | SCard(session: bool, door: bool)

  function SocketAskOf(f: SocketFacts): SocketAsk {
    if !f.socket then SNone
    else if !f.attributed then STold
    else SCard(!f.doorOnly, f.dialer)
  }

  // socketAllowFromFacts: a profile allows a socket only when it was answered for the session, not door per call, and not door only.
  function SocketAllowed(answered: bool, doorAnswer: bool, doorOnly: bool): bool {
    answered && !doorAnswer && !doorOnly
  }

  // One session answer as buildPolicy reads it: the socket (by id), whether it was answered door per call, whether it is door only.
  datatype SockAnswer = SockAnswer(path: nat, door: bool, doorOnly: bool)

  // The socket allows a profile carries (socketAllows over BoxState.sockets).
  function SocketAllows(xs: seq<SockAnswer>): seq<nat> {
    if |xs| == 0 then []
    else (if SocketAllowed(true, xs[0].door, xs[0].doorOnly) then [xs[0].path] else []) + SocketAllows(xs[1..])
  }

  // V20: every socket allow in a profile names an answered socket that is neither door per call nor door only, and every
  // such answer is allowed.
  lemma SocketAllowOnlyAnswered(xs: seq<SockAnswer>)
    ensures forall p :: p in SocketAllows(xs) ==> exists a :: a in xs && a.path == p && !a.door && !a.doorOnly
    ensures forall a :: a in xs && !a.door && !a.doorOnly ==> a.path in SocketAllows(xs)
  {
    if |xs| > 0 {
      SocketAllowOnlyAnswered(xs[1..]);
      assert forall a :: a in xs ==> a == xs[0] || a in xs[1..];
    }
  }

  // Open question 15, V32: a door-only socket (herdr's among them) is never offered nor allowed for the session, whatever
  // the answers; an unattributed record gets no card.
  lemma HerdrSocketNeverSession(f: SocketFacts, answered: bool, doorAnswer: bool)
    ensures f.doorOnly ==> !(SocketAskOf(f).SCard? && SocketAskOf(f).session)
    ensures f.doorOnly ==> !SocketAllowed(answered, doorAnswer, true)
    ensures !f.attributed ==> !SocketAskOf(f).SCard?
  {}

  lemma MustAskAsks(f: BuiltinFacts)
    ensures f.mustAsk && !f.local ==> BuiltinVerdictOf(f) == BRefuse || BuiltinVerdictOf(f) == BCard
  {}

}
