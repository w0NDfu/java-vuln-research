import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.dispatch.VirtualDispatch
string id(Element e) { result=e.getAPrimaryQlClass()+"@"+e.getLocation().getFile().getRelativePath()+":"+e.getLocation().getStartLine().toString()+":"+e.getLocation().getStartColumn().toString()+":"+e.getLocation().getEndLine().toString()+":"+e.getLocation().getEndColumn().toString() }
Element element(DataFlow::Node n) { result=n.asExpr() or result=n.asParameter() }
Callable owner(DataFlow::Node n) { result=n.asExpr().getEnclosingCallable() or result=n.asParameter().getCallable() }
predicate relevant(DataFlow::Node n) {
 (owner(n).getLocation().getFile().getRelativePath()={{SOURCE_OWNER_PATH}} and owner(n).getLocation().getStartLine()={{SOURCE_OWNER_LINE}})
 or (owner(n).getLocation().getFile().getRelativePath()={{TARGET_OWNER_PATH}} and owner(n).getLocation().getStartLine()={{TARGET_OWNER_LINE}})
}
predicate sourceNode(DataFlow::Node n) {
 exists(Element e | e=element(n) and e.getLocation().getFile().getRelativePath()={{SOURCE_PATH}} and e.getLocation().getStartLine()={{SOURCE_LINE}} and e.getLocation().getStartColumn()={{SOURCE_COLUMN}} and e.getAPrimaryQlClass()={{SOURCE_TYPE}} and e.getLocation().getEndLine()={{SOURCE_END_LINE}} and e.getLocation().getEndColumn()={{SOURCE_END_COLUMN}} and id(e)={{SOURCE_ID}})
}
predicate targetNode(DataFlow::Node n) {
 exists(Element e | e=element(n) and e.getLocation().getFile().getRelativePath()={{TARGET_PATH}} and e.getLocation().getStartLine()={{TARGET_LINE}} and e.getLocation().getStartColumn()={{TARGET_COLUMN}} and e.getAPrimaryQlClass()={{TARGET_TYPE}} and e.getLocation().getEndLine()={{TARGET_END_LINE}} and e.getLocation().getEndColumn()={{TARGET_END_COLUMN}} and id(e)={{TARGET_ID}})
}
predicate step(DataFlow::Node a,DataFlow::Node b) { relevant(a) and relevant(b) and (
 DataFlow::localFlowStep(a,b)
 or exists(Call c,Parameter p,int i | a.asExpr()=c.getArgument(i) and p=viableCallable(c).getParameter(i) and b.asParameter()=p and p.getCallable().fromSource())
 or exists(Call c,ReturnStmt ret | a.asExpr()=ret.getExpr() and ret.getEnclosingCallable()=viableCallable(c) and b.asExpr()=c and ret.getEnclosingCallable().fromSource())
 ) }
predicate bounded(DataFlow::Node a,DataFlow::Node b,int depth) {
 sourceNode(a) and targetNode(b) and (
 depth=1 and step(a,b)
 or depth=2 and exists(DataFlow::Node m | step(a,m) and step(m,b))
 or depth=3 and exists(DataFlow::Node m,DataFlow::Node n | step(a,m) and step(m,n) and step(n,b))
 or depth=4 and exists(DataFlow::Node m,DataFlow::Node n,DataFlow::Node p | step(a,m) and step(m,n) and step(n,p) and step(p,b))
 )
}

from DataFlow::Node a,DataFlow::Node b,Element e,int depth
where e=element(a) and sourceNode(a) and targetNode(b) and depth in [1..4] and depth<={{MAX_DEPTH}} and bounded(a,b,depth)
select "DATA_DEPENDENCY",e.getLocation().getFile().getRelativePath(),e.getLocation().getStartLine(),e.getLocation().getEndLine(),e.getLocation().getStartColumn(),e.getLocation().getEndColumn(),"EXACT_ENDPOINT_FLOW","depth="+depth.toString(),"","STATIC_BOUNDED_CONTEXT_FEASIBILITY_UNPROVEN",id(e),id(element(b))
