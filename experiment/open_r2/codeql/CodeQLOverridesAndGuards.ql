/**
 * @name Open-R2 v8.0 CodeQL Type-Resolved Overrides, Remote Entries & Security Guards
 * @description Extracts 100% generalizable structural facts using CodeQL's type hierarchy
 *              and FlowSources: (1) exact interface/abstract -> concrete implementation overrides,
 *              (2) remote framework entry points (ActiveThreatModelSource), and
 *              (3) in-repo security guard/validator/sanitizer methods.
 * @id open-r2/structure-overrides-entries-guards
 */
import java
import semmle.code.java.dataflow.FlowSources

bindingset[path]
private predicate isExcludedNonProdPath(string path) {
  path.matches("%/test/%") or
  path.matches("test/%") or
  path.matches("%/tests/%") or
  path.matches("%Test.java") or
  path.matches("%Tests.java") or
  path.matches("%/samples/%") or
  path.matches("samples/%") or
  path.matches("%/examples/%") or
  path.matches("examples/%") or
  path.matches("%/demos/%") or
  path.matches("%/benchmarks/%")
}

from string factKind, string f1, int l1, string f2, int l2, string detail
where
  (
    // 1. Exact type-resolved override / interface implementation mapping (solves virtual dispatch!)
    factKind = "OVERRIDE" and
    exists(Method baseM, Method implM |
      implM.overrides(baseM) and
      implM.fromSource() and
      baseM.fromSource() and
      not implM.isAbstract() and
      exists(implM.getBody()) and
      f1 = baseM.getLocation().getFile().getRelativePath() and
      l1 = baseM.getLocation().getStartLine() and
      f2 = implM.getLocation().getFile().getRelativePath() and
      l2 = implM.getLocation().getStartLine() and
      f1 != "" and f2 != "" and
      not isExcludedNonProdPath(f1) and
      not isExcludedNonProdPath(f2) and
      detail = implM.getDeclaringType().getQualifiedName() + "." + implM.getName()
    )
  )
  or
  (
    // 2. Remote framework & network handler entry points detected by CodeQL FlowSources or standard signatures
    factKind = "REMOTE_ENTRY" and
    (
      exists(ActiveThreatModelSource src, Callable owner |
        owner = src.getEnclosingCallable() and
        owner.fromSource() and
        f1 = owner.getLocation().getFile().getRelativePath() and
        l1 = owner.getLocation().getStartLine() and
        f2 = src.getLocation().getFile().getRelativePath() and
        l2 = src.getLocation().getStartLine() and
        f1 != "" and
        not isExcludedNonProdPath(f1) and
        detail = owner.getDeclaringType().getQualifiedName() + "." + owner.getName()
      )
      or
      exists(Method m |
        m.fromSource() and
        not m.isAbstract() and
        exists(m.getBody()) and
        f1 = m.getLocation().getFile().getRelativePath() and
        l1 = m.getLocation().getStartLine() and
        f2 = f1 and
        l2 = l1 and
        f1 != "" and
        not isExcludedNonProdPath(f1) and
        m.getName() in [
          "doGet", "doPost", "doPut", "doDelete", "doFilter", "service",
          "channelRead", "channelRead0", "processRequest", "handleRequest"
        ] and
        exists(Parameter p |
          p = m.getAParameter() and
          p.getType().getName().toLowerCase().regexpMatch(".*(request|channel|context|packet|socket|servlet|exchange|message).*")
        ) and
        detail = m.getDeclaringType().getQualifiedName() + "." + m.getName()
      )
    )
  )
  or
  (
    // 3. In-repo security guards / validators / normalizers / sanitizers / security filters
    factKind = "GUARD" and
    exists(Method m |
      m.fromSource() and
      not m.isAbstract() and
      exists(m.getBody()) and
      f1 = m.getLocation().getFile().getRelativePath() and
      l1 = m.getLocation().getStartLine() and
      f2 = f1 and
      l2 = l1 and
      f1 != "" and
      not isExcludedNonProdPath(f1) and
      (
        m.getName().toLowerCase().regexpMatch(".*(valid|sanitiz|clean|escap|normaliz|canonical|allow|check|verify|guard|filter|quote|permit|authoriz|permission|contain).*")
        or
        (
          m.getDeclaringType().getName().toLowerCase().regexpMatch(".*(filter|sanitizer|cleaner|validator|escaper|encoder|guard|policy).*") and
          m.getName() in [
            "startElement", "endElement", "characters", "filter", "scan",
            "clean", "validate", "sanitize", "escape", "encode", "resolve", "normalize"
          ]
        )
      ) and
      exists(Call c |
        c.getEnclosingCallable() = m and
        c.getCallee().getName() in [
          "startsWith", "endsWith", "contains", "matches", "matcher", "find",
          "replace", "replaceAll", "getCanonicalPath", "getCanonicalFile",
          "normalize", "toRealPath", "resolve", "relativize", "decode",
          "indexOf", "regionMatches", "equalsIgnoreCase", "charAt", "codePointAt"
        ]
      ) and
      detail = m.getDeclaringType().getQualifiedName() + "." + m.getName()
    )
  )
select factKind, f1, l1, f2, l2, detail
