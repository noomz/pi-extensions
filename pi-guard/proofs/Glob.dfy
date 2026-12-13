// Glob semantics of pi-guard's globRe() (src/rules.ts) and soundness of globContains().
module Glob {
  predicate IsWild(c: char) { c == '*' || c == '?' }

  predicate StartsWith(s: string, pre: string) { |pre| <= |s| && s[..|pre|] == pre }

  predicate NoSlash(s: string) { forall i :: 0 <= i < |s| ==> s[i] != '/' }

  predicate NoWild(s: string) { forall i :: 0 <= i < |s| ==> !IsWild(s[i]) }

  // globRe(): "*" and "?" stay inside a segment, "**" crosses segments,
  // a trailing "/**" also matches the directory itself.
  predicate Match(g: string, p: string)
    decreases |g|
  {
    if |g| == 0 then |p| == 0
    else if g == "/**" then |p| == 0 || p[0] == '/'
    else if |g| >= 2 && g[0] == '*' && g[1] == '*' then
      exists k :: 0 <= k <= |p| && Match(g[2..], p[k..])
    else if g[0] == '*' then
      exists k :: 0 <= k <= |p| && NoSlash(p[..k]) && Match(g[1..], p[k..])
    else if g[0] == '?' then
      |p| > 0 && p[0] != '/' && Match(g[1..], p[1..])
    else
      |p| > 0 && p[0] == g[0] && Match(g[1..], p[1..])
  }

  // literalPrefix(): the glob up to its first wildcard.
  function LiteralPrefix(g: string): string
  {
    if |g| == 0 || IsWild(g[0]) then "" else [g[0]] + LiteralPrefix(g[1..])
  }

  // globContains() as it stands in src/rules.ts (".." check omitted: it only rejects more).
  predicate Contains(a: string, b: string)
  {
    if a == b then true
    else if |a| >= 3 && a[|a| - 3..] == "/**" && NoWild(a[..|a| - 3]) then
      var dir := a[..|a| - 3];
      var pre := LiteralPrefix(b);
      if pre == b then b == dir || StartsWith(b, dir + "/") else StartsWith(pre, dir + "/")
    else if NoWild(b) then Match(a, b)
    else false
  }

  // ---------------------------------------------------------------------------

  lemma LiteralPrefixFacts(g: string)
    ensures StartsWith(g, LiteralPrefix(g))
    ensures NoWild(LiteralPrefix(g))
    ensures LiteralPrefix(g) == g <==> NoWild(g)
    ensures LiteralPrefix(g) != g ==> |LiteralPrefix(g)| < |g| && IsWild(g[|LiteralPrefix(g)|])
  {
    if |g| > 0 && !IsWild(g[0]) {
      LiteralPrefixFacts(g[1..]);
      assert g == [g[0]] + g[1..];
    }
  }

  lemma MatchLiteral(g: string, p: string)
    requires NoWild(g)
    ensures Match(g, p) <==> p == g
    decreases |g|
  {
    if |g| > 0 {
      assert g != "/**" by { if g == "/**" { assert IsWild(g[1]); } }
      assert !IsWild(g[0]);
      assert NoWild(g[1..]);
      MatchLiteral(g[1..], if |p| > 0 then p[1..] else p);
      if |p| > 0 { assert p == [p[0]] + p[1..]; assert g == [g[0]] + g[1..]; }
    }
  }

  // Every match of b starts with b's literal prefix, except that a final
  // "/**" right after the prefix also matches the prefix without its slash.
  lemma MatchPrefix(g: string, p: string)
    requires Match(g, p)
    ensures var pre := LiteralPrefix(g);
      StartsWith(p, pre) || (|pre| > 0 && g == pre[..|pre| - 1] + "/**" && p == pre[..|pre| - 1])
    decreases |g|
  {
    if |g| > 0 && !IsWild(g[0]) && g != "/**" {
      MatchPrefix(g[1..], p[1..]);
      var pre' := LiteralPrefix(g[1..]);
      assert LiteralPrefix(g) == [g[0]] + pre';
      assert p == [p[0]] + p[1..];
      assert g == [g[0]] + g[1..];
      if !StartsWith(p[1..], pre') {
        assert g[1..] == pre'[..|pre'| - 1] + "/**";
        assert g == ([g[0]] + pre')[..|pre'|] + "/**";
      }
    }
  }

  // dir/** matches exactly dir and what lies below dir/.
  lemma MatchDirStar(dir: string, p: string)
    requires NoWild(dir)
    ensures Match(dir + "/**", p) <==> (p == dir || StartsWith(p, dir + "/"))
    decreases |dir|
  {
    if |dir| == 0 {
      assert dir + "/**" == "/**";
    } else {
      var g := dir + "/**";
      assert g[0] == dir[0];
      assert !IsWild(dir[0]);
      assert g != "/**" by { if g == "/**" { assert dir[0] == '/'; assert |dir| == 0; } }
      assert g[1..] == dir[1..] + "/**";
      assert NoWild(dir[1..]);
      assert Match(g, p) == (|p| > 0 && p[0] == g[0] && Match(g[1..], p[1..]));
      if |p| > 0 {
        MatchDirStar(dir[1..], p[1..]);
        assert p == [p[0]] + p[1..];
        assert dir == [dir[0]] + dir[1..];
        assert dir + "/" == [dir[0]] + (dir[1..] + "/");
        assert StartsWith(p, dir + "/") <==> (p[0] == dir[0] && StartsWith(p[1..], dir[1..] + "/"));
        assert (p == dir) <==> (p[0] == dir[0] && p[1..] == dir[1..]);
      } else {
        assert !(p == dir || StartsWith(p, dir + "/"));
      }
    }
  }

  lemma ContainsSound(a: string, b: string, p: string)
    requires Contains(a, b) && Match(b, p)
    ensures Match(a, p)
  {
    if a == b {
    } else if |a| >= 3 && a[|a| - 3..] == "/**" && NoWild(a[..|a| - 3]) {
      var dir := a[..|a| - 3];
      assert a == dir + "/**";
      var pre := LiteralPrefix(b);
      LiteralPrefixFacts(b);
      MatchDirStar(dir, p);
      if pre == b {
        MatchLiteral(b, p);
        assert p == b;
      } else {
        MatchPrefix(b, p);
        assert StartsWith(pre, dir + "/");
        if StartsWith(p, pre) {
          assert StartsWith(p, dir + "/");
        } else {
          var q := pre[..|pre| - 1];
          assert p == q;
          assert b == q + "/**";
          assert pre == b[..|pre|];
          assert pre == q + "/";
          if |q| == |dir| {
            assert q == pre[..|dir|] == dir;
          } else {
            assert |q| > |dir|;
            assert q[..|dir| + 1] == pre[..|dir| + 1] == dir + "/";
          }
        }
      }
    } else {
      MatchLiteral(b, p);
    }
  }
}
