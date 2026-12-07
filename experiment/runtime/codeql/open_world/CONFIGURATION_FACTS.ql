import java
from MethodCall e
where e.getLocation().getFile().getRelativePath()={{PATH}} and e.getMethod().hasQualifiedName("java.lang","System",["getProperty","getenv"])
select "CONFIG_AFFECTS",e.getLocation().getFile().getRelativePath(),e.getLocation().getStartLine(),e.getLocation().getEndLine(),e.getLocation().getStartColumn(),e.getLocation().getEndColumn(),e.getMethod().getQualifiedName(),e.getMethod().getSignature(),e.getEnclosingCallable().getDeclaringType().getQualifiedName(),"KEY="+e.getArgument(0).toString(),"MethodCall@"+e.getLocation().getFile().getRelativePath()+":"+e.getLocation().getStartLine().toString()+":"+e.getLocation().getStartColumn().toString(),""
