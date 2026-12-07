import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.dispatch.VirtualDispatch
string id(Element e) { result=e.getAPrimaryQlClass()+"@"+e.getLocation().getFile().getRelativePath()+":"+e.getLocation().getStartLine().toString()+":"+e.getLocation().getStartColumn().toString() }
Element element(DataFlow::Node n) { result=n.asExpr() or result=n.asParameter() }
predicate step(DataFlow::Node a,DataFlow::Node b) {
 DataFlow::localFlowStep(a,b)
 or exists(Call c,Parameter p,int i | a.asExpr()=c.getArgument(i) and p=viableCallable(c).getParameter(i) and b.asParameter()=p and p.getCallable().fromSource())
 or exists(Call c,ReturnStmt ret | a.asExpr()=ret.getExpr() and ret.getEnclosingCallable()=viableCallable(c) and b.asExpr()=c and ret.getEnclosingCallable().fromSource())
}
predicate sourceNode(DataFlow::Node n) { exists(Element e | e=element(n) and e.getLocation().getFile().getRelativePath()={{PATH}} and e.getLocation().getStartLine()>={{START_LINE}} and e.getLocation().getStartLine()<={{END_LINE}}) }
predicate bounded(DataFlow::Node a,DataFlow::Node b,int depth) {
 sourceNode(a) and (depth=1 and step(a,b)
 or exists(DataFlow::Node mid,int previous | previous in [1..3] and depth=previous+1 and depth<={{MAX_DEPTH}} and bounded(a,mid,previous) and step(mid,b)))
}
from DataFlow::Node a,DataFlow::Node b,Element e,int depth
where e=element(a) and e.getLocation().getFile().getRelativePath()={{PATH}} and e.getLocation().getStartLine()>={{START_LINE}} and e.getLocation().getStartLine()<={{END_LINE}} and depth in [1..4] and depth<={{MAX_DEPTH}} and bounded(a,b,depth) and exists(element(b))
select "DATA_DEPENDENCY",e.getLocation().getFile().getRelativePath(),e.getLocation().getStartLine(),e.getLocation().getEndLine(),e.getLocation().getStartColumn(),e.getLocation().getEndColumn(),"BOUNDED_FLOW","depth="+depth.toString(),"","STATIC_MIXED_LOCAL_ARGUMENT_RETURN_CONTEXT_NOT_PROVEN",id(e),id(element(b))
