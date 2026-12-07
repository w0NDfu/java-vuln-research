import java
import semmle.code.java.dispatch.VirtualDispatch
from Call e, Callable callee, string kind
where e.getLocation().getFile().getRelativePath()={{PATH}} and
 ((callee=e.getCallee() and kind="CALL") or (callee=viableCallable(e) and callee!=e.getCallee() and kind="VIRTUAL_DISPATCH"))
select kind,e.getLocation().getFile().getRelativePath(),e.getLocation().getStartLine(),e.getLocation().getEndLine(),e.getLocation().getStartColumn(),e.getLocation().getEndColumn(),callee.getQualifiedName(),callee.getSignature(),e.getEnclosingCallable().getDeclaringType().getQualifiedName(),e.toString(),
 e.getAPrimaryQlClass()+"@"+e.getLocation().getFile().getRelativePath()+":"+e.getLocation().getStartLine().toString()+":"+e.getLocation().getStartColumn().toString(),callee.getQualifiedName()+"#"+callee.getSignature()
