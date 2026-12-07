/** Generic fact LOCAL_DATA_DEPENDENCY; not a vulnerability verdict. */
import java
string id(Element e) { result = e.getAPrimaryQlClass() + "@" + e.getLocation().getFile().getRelativePath() + ":" + e.getLocation().getStartLine().toString() + ":" + e.getLocation().getStartColumn().toString() }
import semmle.code.java.dataflow.DataFlow

from DataFlow::Node a, DataFlow::Node b, Expr e
where (e=a.asExpr() and 1=1 and DataFlow::localFlowStep(a,b) and exists(b.asExpr())) and e.getLocation().getFile().getRelativePath() = {{PATH}} and e.getLocation().getStartLine() >= {{START_LINE}} and e.getLocation().getStartLine() <= {{END_LINE}}
select "DATA_DEPENDENCY", e.getLocation().getFile().getRelativePath(), e.getLocation().getStartLine(), e.getLocation().getEndLine(), e.getLocation().getStartColumn(), e.getLocation().getEndColumn(), e.getEnclosingCallable().getName(), e.getEnclosingCallable().getSignature(), e.getEnclosingCallable().getDeclaringType().getQualifiedName(), a.toString()+" -> "+b.toString(), id(e), id(b.asExpr())
