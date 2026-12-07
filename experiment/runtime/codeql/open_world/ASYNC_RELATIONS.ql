import java
from MethodCall e
where e.getLocation().getFile().getRelativePath()={{PATH}} and e.getMethod().getDeclaringType().getQualifiedName().matches("java.util.concurrent.%")
select "ASYNC_HANDOFF",e.getLocation().getFile().getRelativePath(),e.getLocation().getStartLine(),e.getLocation().getEndLine(),e.getLocation().getStartColumn(),e.getLocation().getEndColumn(),e.getMethod().getQualifiedName(),e.getMethod().getSignature(),e.getEnclosingCallable().getDeclaringType().getQualifiedName(),"CALL_SITE_ONLY_ASYNC_EXECUTION_ORDER_UNRESOLVED","MethodCall@"+e.getLocation().getFile().getRelativePath()+":"+e.getLocation().getStartLine().toString()+":"+e.getLocation().getStartColumn().toString(),""
