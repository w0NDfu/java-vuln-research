/** Actual direct CFG successors between expressions; not AST adjacency or feasibility proof. */
import java
import semmle.code.java.ControlFlowGraph
string id(Element e) { result=e.getAPrimaryQlClass()+"@"+e.getLocation().getFile().getRelativePath()+":"+e.getLocation().getStartLine().toString()+":"+e.getLocation().getStartColumn().toString() }
from ControlFlowNode a, ControlFlowNode b, Expr e, Expr f
where b=a.getASuccessor() and e=a.asExpr() and f=b.asExpr()
 and e.getLocation().getFile().getRelativePath()={{PATH}}
 and e.getLocation().getStartLine()>={{START_LINE}} and e.getLocation().getStartLine()<={{END_LINE}}
select "CFG",e.getLocation().getFile().getRelativePath(),e.getLocation().getStartLine(),e.getLocation().getEndLine(),e.getLocation().getStartColumn(),e.getLocation().getEndColumn(),e.getEnclosingCallable().getName(),e.getEnclosingCallable().getSignature(),e.getEnclosingCallable().getDeclaringType().getQualifiedName(),"DIRECT_EXPRESSION_CFG_SUCCESSOR",id(e),id(f)
