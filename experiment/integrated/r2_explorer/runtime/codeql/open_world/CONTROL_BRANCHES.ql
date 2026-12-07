/** Generic fact CONTROL_BRANCHES; not a vulnerability verdict. */
import java
string id(Element e) { result = e.getAPrimaryQlClass() + "@" + e.getLocation().getFile().getRelativePath() + ":" + e.getLocation().getStartLine().toString() + ":" + e.getLocation().getStartColumn().toString() }

from Stmt e
where (1=1 and (e instanceof IfStmt or e instanceof SwitchStmt or e instanceof LoopStmt or e instanceof TryStmt or e instanceof ThrowStmt)) and e.getLocation().getFile().getRelativePath() = {{PATH}}
select "CONTROL_BRANCH", e.getLocation().getFile().getRelativePath(), e.getLocation().getStartLine(), e.getLocation().getEndLine(), e.getLocation().getStartColumn(), e.getLocation().getEndColumn(), e.getEnclosingCallable().getName(), e.getEnclosingCallable().getSignature(), e.getEnclosingCallable().getDeclaringType().getQualifiedName(), e.toString(), id(e), ""
