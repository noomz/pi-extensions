// Rule semantics of pi-guard's matches() (src/rules.ts) and soundness of contains().
// A call is the Z3 feature record (test/z3/encode.ts Features): facts from the
// effect table are free fields, so every theorem holds for any combination of them.
include "Glob.dfy"

module Rules {
  import G = Glob

  datatype Option<T> = None | Some(v: T)
  datatype Effect = Allow | Deny | Ask
  datatype RTool = RBash | REdit | RWrite | RAny
  datatype CTool = Bash | Edit | Write

  datatype Rule = Rule(
    effect: Effect, tool: RTool, program: Option<string>, argv: Option<seq<string>>,
    extraArgs: bool, allow: Option<seq<string>>, deny: Option<seq<string>>,
    pathGlob: Option<string>, net: bool, host: Option<string>, readonly: bool)

  datatype Call = Call(
    tool: CTool, host: Option<string>, program: string, pos: seq<string>, flags: seq<string>,
    cwd: Option<string>, touched: seq<Option<string>>,
    dynamic: bool, ambiguous: bool, netTag: bool, privileged: bool, onceOnly: bool,
    protW: bool, remoteRO: bool, path: string, pathProt: bool)

  // parse.ts DYN: an unresolved positional.
  const DYN: string := "\0dyn"

  function OrEmpty(o: Option<seq<string>>): seq<string> { if o.Some? then o.v else [] }

  // JS truthiness of rule.program: undefined and "" are false.
  predicate Truthy(o: Option<string>) { o.Some? && o.v != "" }

  predicate ToolOk(r: Rule, t: CTool) {
    r.tool == RAny || (r.tool == RBash && t == Bash) || (r.tool == REdit && t == Edit) || (r.tool == RWrite && t == Write)
  }

  predicate IsAlnum(ch: char) { ('a' <= ch <= 'z') || ('A' <= ch <= 'Z') || ('0' <= ch <= '9') }

  // /^--[^-=]/ and /^-[a-zA-Z0-9]$/
  predicate LongOpt(o: string) { |o| >= 3 && o[0] == '-' && o[1] == '-' && o[2] != '-' && o[2] != '=' }
  predicate ShortOpt(o: string) { |o| == 2 && o[0] == '-' && IsAlnum(o[1]) }

  // flagHits() in src/effects.ts: getopt reads a long-option prefix and a short cluster.
  predicate Hits(f: string, o: string) {
    f == o ||
    (LongOpt(o) && |f| > 2 && f[0] == '-' && f[1] == '-' && G.StartsWith(o, f)) ||
    (ShortOpt(o) && |f| >= 2 && f[0] == '-' && f[1] != '-' && o[1] in f[1..])
  }

  predicate DeniedBy(deny: seq<string>, f: string) { exists d :: d in deny && Hits(f, d) }

  predicate ArgvOk(argv: seq<string>, pos: seq<string>, strict: bool) {
    |argv| <= |pos| && forall i :: 0 <= i < |argv| ==> pos[i] == argv[i] || (pos[i] == DYN && !strict)
  }

  predicate FlagsOk(r: Rule, c: Call) {
    if !r.extraArgs then
      |c.pos| == |OrEmpty(r.argv)| && forall f :: f in c.flags ==> f in OrEmpty(r.allow)
    else
      (r.allow.None? || forall f :: f in c.flags ==> f in r.allow.v) &&
      (r.deny.None? || forall f :: f in c.flags ==> !DeniedBy(r.deny.v, f))
  }

  predicate PathOk(r: Rule, c: Call) {
    r.pathGlob.None? ||
    (c.cwd.Some? && G.Match(r.pathGlob.v, c.cwd.v) &&
     forall t :: t in c.touched ==> t.Some? && G.Match(r.pathGlob.v, t.v))
  }

  // refspecPush(): a "+ref" refspec force-pushes, ":ref" deletes.
  predicate RefspecPush(c: Call) {
    c.program == "git" && "push" in c.pos && exists p :: p in c.pos && |p| > 0 && (p[0] == '+' || p[0] == ':')
  }

  predicate MatchesBash(r: Rule, c: Call) {
    var strict := r.effect == Allow;
    var argv := OrEmpty(r.argv);
    if r.host != c.host && (strict || r.host.Some?) then false
    else if r.readonly then strict && c.host.Some? && c.remoteRO
    else if strict && c.dynamic then false
    else if strict && c.onceOnly then false
    else if r.program.Some? && r.program.v != c.program then false
    else if !strict && c.ambiguous then |argv| == 0 || argv[0] in c.pos || DYN in c.pos
    else if strict && c.ambiguous && |argv| > 0 then false
    else if !ArgvOk(argv, c.pos, strict) then false
    else if !strict then true
    else FlagsOk(r, c) && PathOk(r, c) && (r.net || !c.netTag) && !c.privileged && !c.protW && !RefspecPush(c)
  }

  // matches(): edit and write calls ignore host, flags and net; readonly (trust host) rules never match them.
  predicate Matches(r: Rule, c: Call) {
    ToolOk(r, c.tool) &&
    if c.tool != Bash then
      !r.readonly && !Truthy(r.program) && r.argv.None? && !(r.effect == Allow && c.pathProt) &&
      (r.pathGlob.None? || G.Match(r.pathGlob.v, c.path))
    else MatchesBash(r, c)
  }

  predicate Subset(a: seq<string>, b: seq<string>) { forall x :: x in a ==> x in b }

  predicate FlagsContain(a: Rule, b: Rule) {
    var aDeny := OrEmpty(a.deny);
    var bDeny := OrEmpty(b.deny);
    if !a.extraArgs then
      !b.extraArgs && |OrEmpty(b.argv)| == |OrEmpty(a.argv)| && Subset(OrEmpty(b.allow), OrEmpty(a.allow))
    else if b.extraArgs then
      (a.allow.None? || (b.allow.Some? && Subset(b.allow.v, a.allow.v))) &&
      if b.allow.Some? then forall f :: f in b.allow.v ==> !(!DeniedBy(bDeny, f) && DeniedBy(aDeny, f))
      else forall d :: d in aDeny ==> DeniedBy(bDeny, d)
    else
      var bf := OrEmpty(b.allow);
      (a.allow.None? || Subset(bf, a.allow.v)) && forall f :: f in bf ==> !DeniedBy(aDeny, f)
  }

  // contains() as it stands in src/rules.ts.
  predicate Contains(a: Rule, b: Rule) {
    if a.effect != b.effect then false
    else if a.host != b.host then false
    else if a.readonly || b.readonly then a.readonly && b.readonly && (a.tool == RAny || a.tool == b.tool)
    else if a.tool != RAny && a.tool != b.tool then false
    else if b.tool != RBash && (Truthy(a.program) || a.argv.Some?) && !(Truthy(b.program) || b.argv.Some?) then false
    else if a.program.Some? && a.program != b.program then false
    else
      var aa := OrEmpty(a.argv);
      var ba := OrEmpty(b.argv);
      if |ba| < |aa| || ba[..|aa|] != aa then false
      else
        FlagsContain(a, b) &&
        (a.pathGlob.None? || (b.pathGlob.Some? && G.Contains(a.pathGlob.v, b.pathGlob.v))) &&
        (a.net || !b.net)
  }

  // ---------------------------------------------------------------------------

  lemma HitsTrans(f: string, d: string, e: string)
    requires Hits(f, d) && Hits(d, e)
    ensures Hits(f, e)
  {
    if f != d && d != e && ShortOpt(d) && ShortOpt(e) {
      assert d[1..] == [d[1]];
      assert e == d;
    }
  }

  lemma FlagSound(a: Rule, b: Rule, f: string)
    requires a.extraArgs && b.extraArgs && b.allow.None? && FlagsContain(a, b)
    requires !DeniedBy(OrEmpty(b.deny), f)
    ensures !DeniedBy(OrEmpty(a.deny), f)
  {
    var aDeny := OrEmpty(a.deny);
    var bDeny := OrEmpty(b.deny);
    if DeniedBy(aDeny, f) {
      var d :| d in aDeny && Hits(f, d);
      assert DeniedBy(bDeny, d);
      var e :| e in bDeny && Hits(d, e);
      HitsTrans(f, d, e);
      assert DeniedBy(bDeny, f);
    }
  }

  lemma PathSound(a: Rule, b: Rule, c: Call)
    requires a.pathGlob.None? || (b.pathGlob.Some? && G.Contains(a.pathGlob.v, b.pathGlob.v))
    requires PathOk(b, c)
    ensures PathOk(a, c)
  {
    if a.pathGlob.Some? {
      G.ContainsSound(a.pathGlob.v, b.pathGlob.v, c.cwd.v);
      forall t | t in c.touched ensures t.Some? && G.Match(a.pathGlob.v, t.v) {
        G.ContainsSound(a.pathGlob.v, b.pathGlob.v, t.v);
      }
    }
  }

  lemma FlagsSound(a: Rule, b: Rule, c: Call)
    requires FlagsContain(a, b) && FlagsOk(b, c)
    requires |OrEmpty(b.argv)| >= |OrEmpty(a.argv)|
    ensures FlagsOk(a, c)
  {
    var aDeny := OrEmpty(a.deny);
    if a.extraArgs {
      forall f | f in c.flags ensures !DeniedBy(aDeny, f) {
        if b.extraArgs {
          if b.allow.Some? { assert f in b.allow.v; }
          else { FlagSound(a, b, f); }
        } else {
          assert f in OrEmpty(b.allow);
        }
      }
      assert a.deny.None? || forall f :: f in c.flags ==> !DeniedBy(a.deny.v, f);
    }
  }

  lemma ContainsSound(a: Rule, b: Rule, c: Call)
    requires Contains(a, b) && Matches(b, c)
    ensures Matches(a, c)
  {
    if c.tool != Bash {
      if a.pathGlob.Some? { G.ContainsSound(a.pathGlob.v, b.pathGlob.v, c.path); }
    } else if !a.readonly {
      var strict := a.effect == Allow;
      if strict {
        assert ArgvOk(OrEmpty(b.argv), c.pos, true);
        assert ArgvOk(OrEmpty(a.argv), c.pos, true);
        assert FlagsOk(b, c) && PathOk(b, c);
        PathSound(a, b, c);
        FlagsSound(a, b, c);
      }
    }
  }
}
