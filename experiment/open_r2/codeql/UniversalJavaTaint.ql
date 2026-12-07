/**
 * @name Open-R2 v14.0 Split REMOTE + Non-Trivial Interprocedural MaD Java Taint Query
 * @description 100% CWE-agnostic, non-overfitting global taint analysis powered by
 *              CodeQL's official Models-as-Data (ExternalFlow) + JDK high-impact sinks:
 *              - RemoteFlow: ActiveThreatModelSource & standard network/servlet/RPC handlers (unrestricted).
 *              - PublicFlow: Public/protected API params with trivial 0-hop raw pass-through helpers filtered out
 *                at the CodeQL level so real interprocedural & guarded flows are never drowned by utility noise.
 * @id open-r2/universal-java-taint-v14
 */
import java
import semmle.code.java.dataflow.TaintTracking
import semmle.code.java.dataflow.FlowSources
import semmle.code.java.dataflow.ExternalFlow

bindingset[kind]
private predicate isHighImpactMaDSinkKind(string kind) {
  kind in [
    "path-injection",
    "command-injection",
    "sql-injection",
    "html-injection",
    "js-injection",
    "bean-validation",
    "groovy-injection",
    "jexl-injection",
    "mvel-injection",
    "ognl-injection",
    "template-injection",
    "unsafe-deserialization",
    "xxe",
    "xpath-injection",
    "xslt-injection",
    "jndi-injection",
    "ldap-injection",
    "request-forgery",
    "url-redirection",
    "url-forward",
    "file-content-store"
  ]
}

private predicate isJdkHighImpactSink(DataFlow::Node sink, string kind) {
  exists(Call c, Callable callee, RefType decl, string pkg, string cls, string mname |
    callee = c.getCallee() and
    decl = callee.getDeclaringType() and
    pkg = decl.getPackage().getName() and
    cls = decl.getName() and
    mname = callee.getName() and
    (sink.asExpr() = c.getAnArgument() or sink.asExpr() = c.getQualifier()) and
    (
      (pkg = "javax.script" and mname = "eval" and kind = "code-injection")
      or
      (pkg = "java.beans" and cls = "XMLDecoder" and mname in ["XMLDecoder", "readObject"] and kind = "unsafe-deserialization")
      or
      (pkg = "java.lang" and cls = "Runtime" and mname = "exec" and kind = "command-injection")
      or
      (pkg = "java.lang" and cls = "ProcessBuilder" and mname in ["ProcessBuilder", "command", "start"] and kind = "command-injection")
      or
      (pkg = "java.io" and cls in ["FileOutputStream", "FileInputStream", "FileWriter", "FileReader", "RandomAccessFile"] and mname = cls and kind = "path-injection")
      or
      (pkg = "java.nio.file" and cls = "Files" and mname in ["newOutputStream", "newInputStream", "readAllBytes", "readString", "write", "writeString", "copy", "move", "delete", "deleteIfExists", "createSymbolicLink", "createLink"] and kind = "path-injection")
      or
      (pkg = "java.lang" and cls in ["ClassLoader", "Class"] and mname in ["getResource", "getResourceAsStream"] and kind = "path-injection")
      or
      (pkg = "java.lang" and cls = "Class" and mname = "forName" and kind = "code-injection")
      or
      (pkg = "java.lang.reflect" and cls in ["Method", "Constructor"] and mname in ["invoke", "newInstance"] and kind = "code-injection")
      or
      (pkg = "java.net" and cls in ["URL", "HttpURLConnection", "URLConnection"] and mname in ["openConnection", "openStream", "connect"] and kind = "request-forgery")
    )
  )
}

private predicate isUniversalSink(DataFlow::Node sink, string kind) {
  (sinkNode(sink, kind) and isHighImpactMaDSinkKind(kind))
  or
  isJdkHighImpactSink(sink, kind)
}

bindingset[path]
private predicate isExcludedNonProdPath(string path) {
  path.matches("%/test/%") or
  path.matches("test/%") or
  path.matches("%/tests/%") or
  path.matches("%Test.java") or
  path.matches("%Tests.java") or
  path.matches("%/samples/%") or
  path.matches("samples/%") or
  path.matches("%-sample/%") or
  path.matches("%-samples/%") or
  path.matches("%/examples/%") or
  path.matches("examples/%") or
  path.matches("%-example/%") or
  path.matches("%-examples/%") or
  path.matches("%/demos/%") or
  path.matches("%/benchmarks/%") or
  path.matches("%-maven-plugin/%")
}

private predicate isRemoteSource(DataFlow::Node source) {
  not isExcludedNonProdPath(source.getLocation().getFile().getRelativePath()) and
  (
    source instanceof ActiveThreatModelSource
    or
    exists(Method m, Parameter p |
      p = m.getAParameter() and
      source.asParameter() = p and
      m.fromSource() and
      m.getName() in [
        "doGet", "doPost", "doPut", "doDelete", "doFilter", "service",
        "channelRead", "channelRead0", "processRequest", "handleRequest"
      ]
    )
  )
}

private predicate isPublicApiParamSource(DataFlow::Node source) {
  exists(Parameter p |
    (p.getCallable().isPublic() or p.getCallable().isProtected()) and
    not p.getCallable().getDeclaringType().getPackage().getName().matches("%test%") and
    not isExcludedNonProdPath(p.getLocation().getFile().getRelativePath()) and
    source.asParameter() = p
  )
}

private predicate isNonTrivialPublicCallable(Callable c) {
  exists(BlockStmt body |
    body = c.getBody() and
    (body.getLocation().getEndLine() - body.getLocation().getStartLine()) >= 8
  ) and
  exists(Stmt s |
    s.getEnclosingCallable() = c and
    (s instanceof IfStmt or s instanceof SwitchStmt or s instanceof LoopStmt)
  )
}

module RemoteTaintConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { isRemoteSource(source) }

  predicate isSink(DataFlow::Node sink) {
    exists(string kind |
      isUniversalSink(sink, kind) and
      not isExcludedNonProdPath(sink.getLocation().getFile().getRelativePath())
    )
  }
}

module PublicTaintConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { isPublicApiParamSource(source) }

  predicate isSink(DataFlow::Node sink) {
    exists(string kind |
      isUniversalSink(sink, kind) and
      not isExcludedNonProdPath(sink.getLocation().getFile().getRelativePath())
    )
  }
}

module RemoteFlow = TaintTracking::Global<RemoteTaintConfig>;
module PublicFlow = TaintTracking::Global<PublicTaintConfig>;

from DataFlow::Node src, DataFlow::Node snk, string kind, string srcKind
where
  isUniversalSink(snk, kind) and
  src.getLocation().getFile().getRelativePath() != "" and
  snk.getLocation().getFile().getRelativePath() != "" and
  not isExcludedNonProdPath(src.getLocation().getFile().getRelativePath()) and
  not isExcludedNonProdPath(snk.getLocation().getFile().getRelativePath()) and
  (
    (
      RemoteFlow::flow(src, snk) and
      srcKind = "REMOTE"
    )
    or
    (
      PublicFlow::flow(src, snk) and
      not RemoteFlow::flow(src, snk) and
      (
        src.getEnclosingCallable() != snk.getEnclosingCallable()
        or
        isNonTrivialPublicCallable(snk.getEnclosingCallable())
      ) and
      srcKind = "PUBLIC_API"
    )
  )
select
  src.getLocation().getFile().getRelativePath(),
  src.getLocation().getStartLine(),
  snk.getLocation().getFile().getRelativePath(),
  snk.getLocation().getStartLine(),
  kind,
  snk.toString(),
  srcKind
