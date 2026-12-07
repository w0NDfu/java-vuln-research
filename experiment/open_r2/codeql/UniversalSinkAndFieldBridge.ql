/**
 * @name Open-R2 v14.0 Universal High-Consequence Sink, Field-Config Bridge & Security Filter Query
 * @description 100% CWE-agnostic, zero-overfitting compiler-grade structural analysis:
 *   1. HIGH_CONSEQUENCE_SINK: non-constant execution, expression/script/template evaluation,
 *      dynamic classpath/archive resource resolution, unsafe deserialization, and web/markup output sinks.
 *   2. FIELD_CONFIG_BRIDGE: field-sensitive reverse bridge linking fields read by high-consequence sinks
 *      (directly or via getters) to production mutators/setters/reflective config updaters.
 *   3. FILTER_SANITIZER: substantive production methods in security filter/sanitizer/validator/escaper classes.
 * @id open-r2/universal-sink-field-bridge-v14
 */
import java
import semmle.code.java.dataflow.FlowSources

bindingset[path]
private predicate isExcludedNonProdPath(string path) {
  path.matches("%/test/%") or
  path.matches("test/%") or
  path.matches("%/tests/%") or
  path.matches("%/testsuite/%") or
  path.matches("testsuite/%") or
  path.matches("%/testsuites/%") or
  path.matches("%/test-suite/%") or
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

private predicate hasNonConstantArgOrQual(Call c) {
  exists(Expr a | a = c.getAnArgument() and not a instanceof CompileTimeConstantExpr)
  or
  exists(Expr q | q = c.getQualifier() and not q instanceof CompileTimeConstantExpr and not q instanceof TypeAccess)
}

private predicate isHighConsequenceSinkCall(Call c, string sinkKind, string calleeLabel) {
  exists(Callable callee, RefType decl, string pkg, string cls, string mname |
    callee = c.getCallee() and
    decl = callee.getDeclaringType() and
    pkg = decl.getPackage().getName() and
    cls = decl.getName() and
    mname = callee.getName() and
    hasNonConstantArgOrQual(c) and
    calleeLabel = cls + "." + mname and
    (
      // 1. OS Command / Process Execution
      (
        (
          (pkg = "java.lang" and cls = "Runtime" and mname = "exec")
          or
          (pkg = "java.lang" and cls = "ProcessBuilder" and mname in ["ProcessBuilder", "command", "start"])
        ) and
        sinkKind = "CMD_EXEC"
      )
      or
      // 2. Expression / Script / Template / Dynamic Code Evaluation
      (
        (
          (pkg = "javax.script" and mname = "eval")
          or
          (cls.toLowerCase().matches("%expressionparser%") and mname in ["parseExpression", "parse"])
          or
          (mname in ["createValueExpression", "createMethodExpression", "parseExpression"] and pkg.matches("%.el%"))
          or
          (cls in ["ELProcessor", "GroovyShell", "GroovyClassLoader", "Ognl", "MVEL"] and mname in ["eval", "evaluate", "parse", "parseClass", "getValue", "parseExpression"])
          or
          (mname = "buildConstraintViolationWithTemplate")
          or
          (
            (
              (pkg = "java.lang" and cls = "Class" and mname in ["forName", "newInstance"])
              or
              (pkg = "java.lang.reflect" and cls = "Constructor" and mname = "newInstance")
              or
              (pkg = "java.beans" and cls = "Beans" and mname = "instantiate")
            ) and
            exists(Call ld |
              ld.getEnclosingCallable() = c.getEnclosingCallable() and
              ld.getCallee().getName() in ["forName", "loadClass", "instantiate"] and
              hasNonConstantArgOrQual(ld)
            ) and
            exists(Call inst |
              inst.getEnclosingCallable() = c.getEnclosingCallable() and
              inst.getCallee().getName() in ["newInstance", "instantiate"]
            )
          )
        ) and
        sinkKind = "CODE_EVAL"
      )
      or
      // 3. Dynamic Classpath Resource Loading & Archive Entry Path Resolution
      (
        (
          (pkg = "java.lang" and cls in ["ClassLoader", "Class"] and mname in ["getResource", "getResourceAsStream", "getResources"])
          or
          (
            cls in ["ZipEntry", "JarEntry", "TarArchiveEntry", "ArchiveEntry"] and
            mname = "getName" and
            exists(Call io |
              io.getEnclosingCallable() = c.getEnclosingCallable() and
              io.getCallee().getDeclaringType().getPackage().getName() in ["java.io", "java.nio.file"]
            )
          )
        ) and
        sinkKind = "RESOURCE_PATH"
      )
      or
      // 4. Unsafe Deserialization
      (
        (
          (pkg = "java.io" and cls = "ObjectInputStream" and mname in ["readObject", "readUnshared"])
          or
          (pkg = "java.beans" and cls = "XMLDecoder" and mname in ["XMLDecoder", "readObject"])
        ) and
        sinkKind = "DESER_SINK"
      )
      or
      // 5. Web / Markup Response Writers in Web/Renderer/Tag/Plugin Classes
      (
        (
          cls in ["ResponseWriter", "JspWriter", "PrintWriter"] and
          mname in ["write", "writeText", "writeURIAttribute", "print", "println", "append"] and
          c.getEnclosingCallable().getDeclaringType().getName().toLowerCase().regexpMatch(".*(renderer|servlet|controller|tag|plugin|handler|view|writer|page|filter|endpoint).*")
        ) and
        sinkKind = "WEB_HTML_SINK"
      )
      or
      // 6. Dynamic File Write / Read Sinks (used strictly for Field-Config Bridges, not raw utility spam)
      (
        (
          (pkg = "java.io" and cls in ["FileOutputStream", "FileWriter", "RandomAccessFile"] and mname = cls)
          or
          (pkg = "java.nio.file" and cls = "Files" and mname in ["write", "writeString", "newOutputStream", "copy", "move", "delete"])
        ) and
        sinkKind = "FILE_WRITE"
      )
    )
  )
}

/** A source-defined field read directly by `m`, via a getter called by `m`, or directly by a 1-hop helper called by `m`. */
private predicate methodReadsSourceField(Callable m, Field f) {
  f.fromSource() and
  not f.isStatic() and
  not f.isFinal() and
  (
    exists(FieldRead fr | fr.getEnclosingCallable() = m and fr.getField() = f)
    or
    exists(Call gc, Method getter, FieldRead fr, ReturnStmt ret |
      gc.getEnclosingCallable() = m and
      getter = gc.getCallee() and
      getter.fromSource() and
      fr.getEnclosingCallable() = getter and
      fr.getField() = f and
      ret.getEnclosingCallable() = getter and
      ret.getExpr().getAChildExpr*() = fr
    )
    or
    exists(Call sub, Callable callee, FieldRead fr |
      sub.getEnclosingCallable() = m and
      callee = sub.getCallee() and
      callee.fromSource() and
      callee != m and
      fr.getEnclosingCallable() = callee and
      fr.getField() = f
    )
  )
}

/** A production mutator method that writes field `f` directly, via setter, or via reflective/properties config update on `f`'s declaring class. */
private predicate methodMutatesFieldOrConfig(Callable mutM, Field f) {
  mutM.fromSource() and
  not mutM instanceof Constructor and
  not isExcludedNonProdPath(mutM.getLocation().getFile().getRelativePath()) and
  (
    // Direct field write in a non-trivial or public/update method
    exists(FieldWrite fw |
      fw.getEnclosingCallable() = mutM and
      fw.getField() = f and
      (mutM.isPublic() or mutM.getName().toLowerCase().regexpMatch(".*(update|set|config|apply|save|load|put|handle|process).*"))
    )
    or
    // Reflective / Properties / Map / Bean config updater receiving an object of f's declaring type
    exists(Call uc, RefType cfgType |
      uc.getEnclosingCallable() = mutM and
      cfgType = f.getDeclaringType() and
      uc.getCallee().getName().toLowerCase().regexpMatch(".*(copyproperties|populate|update|merge|bind|readvalue|fromjson|properties|load).*") and
      (
        exists(Expr arg |
          (arg = uc.getAnArgument() or arg = uc.getQualifier()) and
          arg.getType().(RefType).getASourceSupertype*() = cfgType
        )
        or
        mutM.getDeclaringType().getASourceSupertype*() = cfgType
      )
    )
  )
}

private predicate isRemoteHandlerCallable(Callable c) {
  exists(ActiveThreatModelSource src | src.getEnclosingCallable() = c)
  or
  c.getName() in [
    "doGet", "doPost", "doPut", "doDelete", "doFilter", "service",
    "channelRead", "channelRead0", "processRequest", "handleRequest"
  ]
  or
  exists(Annotation a |
    a = c.getAnAnnotation() and
    a.getType().getName().regexpMatch(".*(Mapping|Path|GET|POST|PUT|DELETE|WebServlet|Endpoint|RequestMapping).*")
  )
}

from string factKind, string f1, int l1, string f2, int l2, string detail
where
  (
    // 1. High-consequence non-constant sinks (CMD_EXEC, CODE_EVAL, RESOURCE_PATH, DESER_SINK, WEB_HTML_SINK)
    exists(Call c, Callable owner, string sinkKind, string calleeLabel |
      isHighConsequenceSinkCall(c, sinkKind, calleeLabel) and
      sinkKind != "FILE_WRITE" and
      owner = c.getEnclosingCallable() and
      owner.fromSource() and
      f1 = c.getLocation().getFile().getRelativePath() and
      l1 = c.getLocation().getStartLine() and
      f1 != "" and
      not isExcludedNonProdPath(f1) and
      factKind = "SINK:" + sinkKind and
      f2 = owner.getLocation().getFile().getRelativePath() and
      l2 = owner.getLocation().getStartLine() and
      detail = calleeLabel + " in " + owner.getDeclaringType().getQualifiedName() + "." + owner.getName()
    )
  )
  or
  (
    // 2. Field-Sensitive Reverse Config Bridge: connects CMD_EXEC/CODE_EVAL/RESOURCE_PATH/FILE_WRITE sinks via source fields to remote/config mutators!
    exists(Call c, Callable sinkM, string sinkKind, string calleeLabel, Field f, Callable mutM |
      isHighConsequenceSinkCall(c, sinkKind, calleeLabel) and
      sinkKind in ["CMD_EXEC", "CODE_EVAL", "RESOURCE_PATH", "FILE_WRITE"] and
      sinkM = c.getEnclosingCallable() and
      sinkM.fromSource() and
      methodReadsSourceField(sinkM, f) and
      methodMutatesFieldOrConfig(mutM, f) and
      mutM != sinkM and
      (
        isRemoteHandlerCallable(mutM)
        or
        exists(Call rc, Callable caller |
          rc.getCallee() = mutM and
          caller = rc.getEnclosingCallable() and
          (isRemoteHandlerCallable(caller) or caller.getName().toLowerCase().regexpMatch(".*(update|config|process|handle|save|admin|request).*"))
        )
        or
        mutM.getName().toLowerCase().regexpMatch(".*(updateconfig|save|apply|configure|setconfig|update).*")
      ) and
      f1 = c.getLocation().getFile().getRelativePath() and
      l1 = c.getLocation().getStartLine() and
      f2 = mutM.getLocation().getFile().getRelativePath() and
      l2 = mutM.getLocation().getStartLine() and
      f1 != "" and f2 != "" and
      not isExcludedNonProdPath(f1) and
      not isExcludedNonProdPath(f2) and
      factKind = "FIELD_BRIDGE:" + sinkKind and
      detail = f.getDeclaringType().getName() + "." + f.getName() + " => " + calleeLabel + " <- " + mutM.getDeclaringType().getName() + "." + mutM.getName()
    )
  )
  or
  (
    // 3. Substantive security filter / sanitizer / validator / escaper event & processing methods
    exists(Method m, BlockStmt body |
      m.fromSource() and
      not m.isAbstract() and
      body = m.getBody() and
      (body.getLocation().getEndLine() - body.getLocation().getStartLine()) >= 15 and
      m.getDeclaringType().getName().toLowerCase().regexpMatch(".*(filter|sanitizer|cleaner|escaper|validator|guard).*") and
      f1 = m.getLocation().getFile().getRelativePath() and
      l1 = m.getLocation().getStartLine() and
      f1 != "" and
      not isExcludedNonProdPath(f1) and
      exists(Call op |
        op.getEnclosingCallable() = m and
        op.getCallee().getName() in [
          "startsWith", "endsWith", "contains", "matches", "matcher", "replace", "replaceAll",
          "substring", "append", "write", "getCanonicalPath", "normalize", "resolve",
          "startElement", "endElement", "characters", "getAttributes", "getValue", "decode", "encode"
        ]
      ) and
      factKind = "FILTER_SANITIZER" and
      f2 = f1 and
      l2 = l1 and
      detail = m.getDeclaringType().getQualifiedName() + "." + m.getName()
    )
  )
select factKind, f1, l1, f2, l2, detail
