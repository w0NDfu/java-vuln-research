import java
from CatchClause e
where e.getLocation().getFile().getRelativePath()={{PATH}}
select "CONTROL_BRANCH",e.getLocation().getFile().getRelativePath(),e.getLocation().getStartLine(),e.getLocation().getEndLine(),e.getLocation().getStartColumn(),e.getLocation().getEndColumn(),e.getEnclosingCallable().getQualifiedName(),e.getEnclosingCallable().getSignature(),e.getEnclosingCallable().getDeclaringType().getQualifiedName(),"CATCH:"+e.getVariable().getType().toString(),"CatchClause@"+e.getLocation().getFile().getRelativePath()+":"+e.getLocation().getStartLine().toString()+":"+e.getLocation().getStartColumn().toString(),""
