import java
import semmle.code.java.controlflow.Guards
string id(Element e) { result=e.getAPrimaryQlClass()+"@"+e.getLocation().getFile().getRelativePath()+":"+e.getLocation().getStartLine().toString()+":"+e.getLocation().getStartColumn().toString() }
from ConditionBlock guard,Expr e,boolean outcome
where e.getLocation().getFile().getRelativePath()={{PATH}} and e.getLocation().getStartLine()>={{START_LINE}} and e.getLocation().getStartLine()<={{END_LINE}} and guard.getEnclosingCallable()=e.getEnclosingCallable() and guard.controls(e.getBasicBlock(),outcome)
select "CONTROL_DEPENDENCY",e.getLocation().getFile().getRelativePath(),e.getLocation().getStartLine(),e.getLocation().getEndLine(),e.getLocation().getStartColumn(),e.getLocation().getEndColumn(),e.getEnclosingCallable().getQualifiedName(),e.getEnclosingCallable().getSignature(),e.getEnclosingCallable().getDeclaringType().getQualifiedName(),"GUARD_BRANCH_"+outcome.toString(),id(guard.getCondition()),id(e)
